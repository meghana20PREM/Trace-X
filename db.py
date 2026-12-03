"""SQLite database management, schema migrations, and encrypted backup/restore for TRACE-X."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from backend.config import BACKUPS_DIR, DB_PATH, ensure_directories
from backend.security import decrypt_bytes, encrypt_bytes, sha256_bytes


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


@contextmanager
def db_tx(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


MIGRATION_1_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
    role_name TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    privilege_level INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL REFERENCES roles(role_name),
    password_hash TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc TEXT,
    ui_mode TEXT NOT NULL DEFAULT 'beginner',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    reset_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS system_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    incident_category TEXT NOT NULL,
    lead_investigator TEXT NOT NULL,
    assigned_team_json TEXT NOT NULL DEFAULT '[]',
    investigation_start_date TEXT NOT NULL,
    incident_datetime TEXT,
    organization TEXT NOT NULL,
    priority TEXT NOT NULL CHECK(priority IN ('Critical','High','Medium','Low')),
    status TEXT NOT NULL CHECK(status IN ('New','In Progress','Under Review','Evidence Collection','Analysis','Completed','Archived')),
    initial_observations TEXT NOT NULL DEFAULT '',
    additional_notes TEXT NOT NULL DEFAULT '',
    case_password_hash TEXT,
    is_password_protected INTEGER NOT NULL DEFAULT 0,
    current_revision INTEGER NOT NULL DEFAULT 1,
    latest_analysis_version INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL REFERENCES users(user_id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT
);

CREATE TABLE IF NOT EXISTS case_revisions (
    revision_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    revision_number INTEGER NOT NULL,
    changed_by TEXT NOT NULL REFERENCES users(user_id),
    changed_at TEXT NOT NULL,
    change_summary TEXT NOT NULL,
    previous_snapshot_json TEXT NOT NULL,
    new_snapshot_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_permissions (
    permission_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    case_role TEXT NOT NULL CHECK(case_role IN ('Administrator','Senior Investigator','Investigator','Viewer')),
    granted_by TEXT NOT NULL REFERENCES users(user_id),
    granted_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(case_id, user_id)
);

CREATE TABLE IF NOT EXISTS session_case_unlocks (
    unlock_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    unlocked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(session_id, case_id)
);

CREATE TABLE IF NOT EXISTS case_entities (
    entity_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    name TEXT NOT NULL,
    identifier TEXT NOT NULL DEFAULT '',
    authorization_basis TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    added_by TEXT NOT NULL REFERENCES users(user_id),
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    safe_filename TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    file_type TEXT NOT NULL,
    detected_format TEXT NOT NULL,
    source TEXT NOT NULL,
    uploaded_by TEXT NOT NULL REFERENCES users(user_id),
    uploaded_at TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    parser_version TEXT NOT NULL,
    integrity_status TEXT NOT NULL,
    analysis_status TEXT NOT NULL,
    vault_rel_path TEXT NOT NULL,
    is_encrypted INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS evidence_hashes (
    hash_id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    sha256_hash TEXT NOT NULL,
    verification_type TEXT NOT NULL,
    verified_ok INTEGER NOT NULL,
    verified_by TEXT NOT NULL REFERENCES users(user_id),
    verified_at TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    analysis_version INTEGER NOT NULL,
    run_mode TEXT NOT NULL CHECK(run_mode IN ('full','incremental')),
    status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed')),
    current_step INTEGER NOT NULL DEFAULT 0,
    total_steps INTEGER NOT NULL DEFAULT 16,
    step_label TEXT NOT NULL DEFAULT '',
    steps_log_json TEXT NOT NULL DEFAULT '[]',
    triggered_by TEXT NOT NULL REFERENCES users(user_id),
    started_at TEXT NOT NULL,
    completed_at TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id) ON DELETE CASCADE,
    analysis_run_id TEXT REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    artifact_type TEXT NOT NULL,
    timestamp TEXT,
    timezone_info TEXT NOT NULL DEFAULT 'UTC (explicit or unverified)',
    source_location TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_data_json TEXT NOT NULL,
    extracted_indicators_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    ioc_id TEXT PRIMARY KEY,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    threat_label TEXT NOT NULL,
    severity_hint TEXT NOT NULL,
    source_dataset TEXT NOT NULL,
    description TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL DEFAULT 1,
    UNIQUE(indicator_type, indicator_value)
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    analysis_run_id TEXT REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    analysis_version INTEGER NOT NULL DEFAULT 1,
    evidence_id TEXT REFERENCES evidence(evidence_id) ON DELETE SET NULL,
    artifact_id TEXT REFERENCES artifacts(artifact_id) ON DELETE SET NULL,
    finding_category TEXT NOT NULL CHECK(finding_category IN ('Observed Fact','Deterministic Alert','AI Interpretation','Hypothesis','Recommendation')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    why_it_matters TEXT NOT NULL DEFAULT '',
    source_path TEXT NOT NULL DEFAULT '',
    event_timestamp TEXT,
    priority_score INTEGER NOT NULL DEFAULT 0,
    priority_band TEXT NOT NULL CHECK(priority_band IN ('High','Medium','Low')),
    scoring_factors_json TEXT NOT NULL DEFAULT '[]',
    matched_ioc TEXT,
    rule_id TEXT,
    review_status TEXT NOT NULL DEFAULT 'Needs Review' CHECK(review_status IN ('Confirmed','Needs Review','Dismissed','False Positive')),
    review_notes TEXT NOT NULL DEFAULT '',
    reviewed_by TEXT,
    reviewed_at TEXT,
    related_finding_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    note_type TEXT NOT NULL,
    content TEXT NOT NULL,
    related_evidence_id TEXT,
    related_finding_id TEXT,
    added_by TEXT NOT NULL REFERENCES users(user_id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS additional_info_entries (
    entry_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    entry_type TEXT NOT NULL,
    description TEXT NOT NULL,
    uploaded_evidence_id TEXT REFERENCES evidence(evidence_id) ON DELETE SET NULL,
    added_by TEXT NOT NULL REFERENCES users(user_id),
    created_at TEXT NOT NULL,
    source TEXT NOT NULL,
    revision_info TEXT NOT NULL DEFAULT 'Initial entry v1',
    related_finding_id TEXT,
    analysis_action TEXT NOT NULL DEFAULT 'saved_only',
    analysis_run_id TEXT REFERENCES analysis_runs(run_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    analysis_run_id TEXT REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    statement TEXT NOT NULL,
    supporting_refs_json TEXT NOT NULL DEFAULT '[]',
    contradicting_refs_json TEXT NOT NULL DEFAULT '[]',
    missing_evidence_json TEXT NOT NULL DEFAULT '[]',
    assessment_label TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_sessions (
    ai_session_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    title TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'local-grounded',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_messages (
    message_id TEXT PRIMARY KEY,
    ai_session_id TEXT NOT NULL REFERENCES ai_sessions(ai_session_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('user','assistant','system')),
    specialist_module TEXT NOT NULL DEFAULT 'Orchestrator',
    content TEXT NOT NULL,
    citations_json TEXT NOT NULL DEFAULT '[]',
    distinction_tags_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timelines (
    timeline_event_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    analysis_run_id TEXT REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    event_timestamp TEXT,
    sort_key TEXT NOT NULL,
    timezone_status TEXT NOT NULL,
    description TEXT NOT NULL,
    source_evidence_id TEXT REFERENCES evidence(evidence_id) ON DELETE CASCADE,
    artifact_id TEXT REFERENCES artifacts(artifact_id) ON DELETE SET NULL,
    artifact_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    related_finding_id TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
    relationship_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    analysis_run_id TEXT REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    source_node_id TEXT NOT NULL,
    source_node_type TEXT NOT NULL,
    source_label TEXT NOT NULL,
    target_node_id TEXT NOT NULL,
    target_node_type TEXT NOT NULL,
    target_label TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    rationale TEXT NOT NULL,
    supporting_evidence_id TEXT,
    supporting_artifact_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    report_title TEXT NOT NULL,
    report_type TEXT NOT NULL,
    generated_by TEXT NOT NULL REFERENCES users(user_id),
    generated_at TEXT NOT NULL,
    latest_version INTEGER NOT NULL DEFAULT 1,
    included_analysis_version INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS report_versions (
    report_version_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(report_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    file_format TEXT NOT NULL CHECK(file_format IN ('pdf','json','csv')),
    vault_rel_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    included_analysis_version INTEGER NOT NULL,
    selected_finding_ids_json TEXT NOT NULL DEFAULT '[]',
    snapshot_summary_json TEXT NOT NULL DEFAULT '{}',
    generated_by TEXT NOT NULL REFERENCES users(user_id),
    generated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    activity_id TEXT NOT NULL UNIQUE,
    case_id TEXT,
    user_id TEXT,
    username TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    related_entity_type TEXT NOT NULL DEFAULT '',
    related_entity_id TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('success','failure','denied')),
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    sec_event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    user_id TEXT,
    username TEXT NOT NULL DEFAULT '',
    case_id TEXT,
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    details TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_case ON artifacts(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
CREATE INDEX IF NOT EXISTS idx_timelines_case ON timelines(case_id, sort_key);
CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_events(case_id, seq_id);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_events(user_id, seq_id);
CREATE INDEX IF NOT EXISTS idx_reports_case ON reports(case_id);
"""


def run_migrations(db_path: Optional[Path] = None) -> None:
    ensure_directories()
    with db_tx(db_path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
        )
        applied = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        if 1 not in applied:
            conn.executescript(MIGRATION_1_SQL)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (1, "initial_tracex_schema", utc_now_iso()),
            )

        # Seed standard roles idempotently
        roles = [
            ("Administrator", "Full platform administration, user management, backups, and security center", 100),
            ("Senior Investigator", "Manage cases, permissions, evidence, AI analysis, findings review, and reports", 75),
            ("Investigator", "Create/update assigned cases, upload evidence, run analysis, review findings, generate reports", 50),
            ("Viewer", "Read-only access to assigned cases, findings, timelines, and authorized reports", 25),
        ]
        for rname, desc, lvl in roles:
            conn.execute(
                "INSERT OR IGNORE INTO roles (role_name, description, privilege_level) VALUES (?, ?, ?)",
                (rname, desc, lvl),
            )

        # Seed default system settings
        defaults = {
            "registration_enabled": "false",
            "default_ui_mode": "beginner",
            "external_ai_disclosure": "External AI is disabled by default; local evidence-grounded deterministic + heuristic engine is active.",
        }
        now = utc_now_iso()
        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (setting_key, setting_value, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                (k, v, now, "system"),
            )


def create_encrypted_backup(label: str = "manual", db_path: Optional[Path] = None) -> dict:
    """Create an encrypted SQLite hot-backup using sqlite3.backup() + AES-256-GCM."""
    ensure_directories()
    target_db = db_path or DB_PATH
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_label = "".join(c for c in label if c.isalnum() or c in "-_")[:40] or "manual"
    backup_filename = f"tracex-backup-{ts}-{safe_label}.db.enc"
    backup_path = BACKUPS_DIR / backup_filename

    with tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        src = get_connection(target_db)
        dst = sqlite3.connect(str(tmp_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        raw_bytes = tmp_path.read_bytes()
        raw_sha256 = sha256_bytes(raw_bytes)
        enc_bytes = encrypt_bytes(raw_bytes, purpose="backups-at-rest", aad=backup_filename.encode("utf-8"))
        backup_path.write_bytes(enc_bytes)
        try:
            os.chmod(backup_path, 0o600)
        except OSError:
            pass
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    meta = {
        "backup_filename": backup_filename,
        "size_bytes": backup_path.stat().st_size,
        "plaintext_sha256": raw_sha256,
        "encrypted": True,
        "created_at": utc_now_iso(),
    }
    meta_path = BACKUPS_DIR / f"{backup_filename}.meta.json"
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def list_backups() -> list[dict]:
    ensure_directories()
    items = []
    for meta_file in sorted(BACKUPS_DIR.glob("*.meta.json"), reverse=True):
        try:
            items.append(json.loads(meta_file.read_text(encoding="utf-8")))
        except Exception:
            continue
    return items


def restore_encrypted_backup(backup_filename: str, db_path: Optional[Path] = None) -> dict:
    """Decrypt and verify an encrypted backup, then restore into target SQLite DB."""
    ensure_directories()
    target_db = db_path or DB_PATH
    root = BACKUPS_DIR.resolve()
    candidate = (root / backup_filename).resolve()
    if candidate.parent != root or not candidate.exists():
        raise FileNotFoundError("Backup file not found.")

    enc_bytes = candidate.read_bytes()
    raw_bytes = decrypt_bytes(enc_bytes, purpose="backups-at-rest", aad=backup_filename.encode("utf-8"))
    actual_sha = sha256_bytes(raw_bytes)

    meta_file = BACKUPS_DIR / f"{backup_filename}.meta.json"
    if meta_file.exists():
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        expected_sha = meta.get("plaintext_sha256")
        if expected_sha and expected_sha != actual_sha:
            raise ValueError("Backup integrity check failed: SHA-256 mismatch.")

    with tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        tmp_path.write_bytes(raw_bytes)
        # Validate SQLite integrity before replacing active DB
        check_conn = sqlite3.connect(str(tmp_path))
        try:
            res = check_conn.execute("PRAGMA integrity_check;").fetchone()
            if not res or res[0] != "ok":
                raise ValueError("Backup SQLite integrity check failed.")
        finally:
            check_conn.close()

        # Restore via sqlite3 backup API into active DB
        src = sqlite3.connect(str(tmp_path))
        dst = get_connection(target_db)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return {
        "restored_from": backup_filename,
        "verified_sha256": actual_sha,
        "restored_at": utc_now_iso(),
    }
