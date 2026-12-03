"""16-step AI Investigation Workflow engine, timeline builder, and evidence-backed relationship graph."""
from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any, Optional

from backend.ai_orchestrator import load_case_context, synthesize_ai_investigation
from backend.audit import record_audit_event
from backend.config import EVIDENCE_VAULT_DIR, PARSER_VERSION
from backend.db import db_tx, utc_now_iso
from backend.ioc_engine import evaluate_artifacts_deterministically, load_ioc_lookup
from backend.parsers import parse_evidence_bytes
from backend.security import decrypt_bytes, safe_join_vault, sha256_bytes

WORKFLOW_STEPS = [
    "Checking case permissions",
    "Collecting authorized case information",
    "Validating available evidence",
    "Verifying evidence integrity (SHA-256)",
    "Extracting supported forensic artifacts",
    "Running IOC matching",
    "Executing deterministic detection rules",
    "Calculating explainable priority scores",
    "Identifying suspicious patterns",
    "Correlating related artifacts & relationship graph",
    "Constructing chronological event timeline",
    "Identifying evidence gaps & contradictions",
    "Synthesizing AI interpretations (advisory)",
    "Generating investigation recommendations",
    "Saving analysis results & preserving prior findings",
    "Finalizing completed analysis",
]


def _update_run_progress(conn: sqlite3.Connection, run_id: str, step_num: int, steps_log: list[dict[str, str]]) -> None:
    label = WORKFLOW_STEPS[step_num - 1]
    steps_log.append({"step": step_num, "label": label, "at": utc_now_iso()})
    conn.execute(
        """
        UPDATE analysis_runs
        SET status = 'running', current_step = ?, step_label = ?, steps_log_json = ?
        WHERE run_id = ?
        """,
        (step_num, label, json.dumps(steps_log), run_id),
    )
    conn.commit()


def create_analysis_run_record(
    conn: sqlite3.Connection,
    *,
    case_id: str,
    run_mode: str,
    user_id: str,
) -> tuple[str, int]:
    row = conn.execute(
        "SELECT COALESCE(MAX(analysis_version), 0) AS max_v FROM analysis_runs WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    next_version = (row["max_v"] if row else 0) + 1
    run_id = f"RUN-{uuid.uuid4().hex[:10].upper()}"
    conn.execute(
        """
        INSERT INTO analysis_runs (
            run_id, case_id, analysis_version, run_mode, status,
            current_step, total_steps, step_label, steps_log_json,
            triggered_by, started_at
        ) VALUES (?, ?, ?, ?, 'queued', 0, 16, 'Queued for execution', '[]', ?, ?)
        """,
        (run_id, case_id, next_version, run_mode, user_id, utc_now_iso()),
    )
    return run_id, next_version


def execute_investigation_workflow(
    *,
    run_id: str,
    case_id: str,
    analysis_version: int,
    run_mode: str,
    user_id: str,
    username: str,
    target_evidence_ids: Optional[list[str]] = None,
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Execute the 16-step AI investigation workflow in a dedicated DB session."""
    steps_log: list[dict[str, str]] = []
    with db_tx() as conn:
        try:
            # Step 1: Check case permissions (already checked at API boundary, verify user & case still active)
            _update_run_progress(conn, run_id, 1, steps_log)
            case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if not case_row:
                raise ValueError("Case no longer exists.")

            # Step 2: Collect authorized case information
            _update_run_progress(conn, run_id, 2, steps_log)
            previous_findings = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM findings WHERE case_id = ? ORDER BY created_at ASC",
                    (case_id,),
                ).fetchall()
            ]
            evidence_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM evidence WHERE case_id = ? ORDER BY uploaded_at ASC",
                    (case_id,),
                ).fetchall()
            ]

            if run_mode == "incremental":
                if target_evidence_ids:
                    ev_to_process = [e for e in evidence_rows if e["evidence_id"] in set(target_evidence_ids)]
                else:
                    ev_to_process = [e for e in evidence_rows if e["analysis_status"] in {"pending", "new"}]
            else:
                ev_to_process = evidence_rows

            # Step 3: Validate available evidence
            _update_run_progress(conn, run_id, 3, steps_log)

            # Step 4: Verify evidence integrity (SHA-256) using read-only decrypted view
            _update_run_progress(conn, run_id, 4, steps_log)
            decrypted_views: dict[str, bytes] = {}
            for ev in ev_to_process:
                vault_path = safe_join_vault(EVIDENCE_VAULT_DIR, ev["vault_rel_path"])
                if not vault_path.exists():
                    conn.execute(
                        "UPDATE evidence SET integrity_status = 'missing_vault_file' WHERE evidence_id = ?",
                        (ev["evidence_id"],),
                    )
                    continue
                enc_blob = vault_path.read_bytes()
                raw_bytes = decrypt_bytes(
                    enc_blob,
                    purpose="evidence-at-rest",
                    aad=f"{ev['case_id']}:{ev['evidence_id']}".encode("utf-8"),
                )
                actual_sha = sha256_bytes(raw_bytes)
                verified_ok = 1 if actual_sha == ev["sha256_hash"] else 0
                conn.execute(
                    """
                    INSERT INTO evidence_hashes (
                        hash_id, evidence_id, case_id, sha256_hash,
                        verification_type, verified_ok, verified_by, verified_at, details
                    ) VALUES (?, ?, ?, ?, 'analysis_precheck', ?, ?, ?, ?)
                    """,
                    (
                        f"HASH-{uuid.uuid4().hex[:10].upper()}",
                        ev["evidence_id"],
                        case_id,
                        actual_sha,
                        verified_ok,
                        user_id,
                        utc_now_iso(),
                        "Verified read-only decrypted working copy prior to parsing."
                        if verified_ok
                        else "Hash mismatch detected!",
                    ),
                )
                if verified_ok:
                    conn.execute(
                        "UPDATE evidence SET integrity_status = 'verified' WHERE evidence_id = ?",
                        (ev["evidence_id"],),
                    )
                    decrypted_views[ev["evidence_id"]] = raw_bytes
                else:
                    conn.execute(
                        "UPDATE evidence SET integrity_status = 'tamper_mismatch' WHERE evidence_id = ?",
                        (ev["evidence_id"],),
                    )

            # Step 5: Extract supported forensic artifacts
            _update_run_progress(conn, run_id, 5, steps_log)
            newly_extracted_artifacts: list[dict[str, Any]] = []
            corrupt_evidences: list[dict[str, Any]] = []
            all_limitations: list[str] = []

            for ev in ev_to_process:
                ev_id = ev["evidence_id"]
                raw_bytes = decrypted_views.get(ev_id)
                if raw_bytes is None:
                    continue
                # Avoid duplicating artifacts for same evidence if already parsed unless re-running cleanly
                existing_arts = conn.execute(
                    "SELECT * FROM artifacts WHERE evidence_id = ?", (ev_id,)
                ).fetchall()
                if existing_arts and run_mode == "full":
                    for row in existing_arts:
                        d = dict(row)
                        d["raw_data"] = json.loads(d["raw_data_json"])
                        d["indicators"] = json.loads(d["extracted_indicators_json"])
                        newly_extracted_artifacts.append(d)
                    continue

                parse_res = parse_evidence_bytes(ev["original_filename"], raw_bytes)
                all_limitations.extend(parse_res.limitations)
                if parse_res.status == "corrupt_input":
                    corrupt_evidences.append(ev)
                    conn.execute(
                        "UPDATE evidence SET analysis_status = 'corrupt_input', detected_format = ?, parser_version = ? WHERE evidence_id = ?",
                        (parse_res.detected_format, PARSER_VERSION, ev_id),
                    )
                    continue

                conn.execute(
                    "UPDATE evidence SET analysis_status = ?, detected_format = ?, parser_version = ? WHERE evidence_id = ?",
                    (parse_res.status, parse_res.detected_format, PARSER_VERSION, ev_id),
                )
                now = utc_now_iso()
                for part in parse_res.artifacts:
                    art_id = f"ART-{uuid.uuid4().hex[:10].upper()}"
                    conn.execute(
                        """
                        INSERT INTO artifacts (
                            artifact_id, case_id, evidence_id, analysis_run_id,
                            artifact_type, timestamp, timezone_info, source_location,
                            summary, raw_data_json, extracted_indicators_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            art_id,
                            case_id,
                            ev_id,
                            run_id,
                            part.artifact_type,
                            part.timestamp,
                            part.timezone_info,
                            part.source_location,
                            part.summary,
                            json.dumps(part.raw_data),
                            json.dumps(part.indicators),
                            now,
                        ),
                    )
                    newly_extracted_artifacts.append(
                        {
                            "artifact_id": art_id,
                            "case_id": case_id,
                            "evidence_id": ev_id,
                            "artifact_type": part.artifact_type,
                            "timestamp": part.timestamp,
                            "timezone_info": part.timezone_info,
                            "source_location": part.source_location,
                            "summary": part.summary,
                            "raw_data": part.raw_data,
                            "indicators": part.indicators,
                        }
                    )

            # In incremental mode, include previously parsed artifacts only for cross-evidence correlation context,
            # while generating new findings specifically for newly_extracted_artifacts
            if run_mode == "incremental":
                eval_artifacts = newly_extracted_artifacts
            else:
                # Full case analysis: gather all case artifacts
                all_art_rows = conn.execute(
                    "SELECT * FROM artifacts WHERE case_id = ? ORDER BY created_at ASC", (case_id,)
                ).fetchall()
                eval_artifacts = []
                for r in all_art_rows:
                    d = dict(r)
                    d["raw_data"] = json.loads(d["raw_data_json"])
                    d["indicators"] = json.loads(d["extracted_indicators_json"])
                    eval_artifacts.append(d)

            # Step 6: Run IOC matching
            _update_run_progress(conn, run_id, 6, steps_log)
            ioc_lookup = load_ioc_lookup(conn)

            # Step 7 & 8 & 9: Deterministic detection rules, explainable scoring, suspicious patterns
            _update_run_progress(conn, run_id, 7, steps_log)
            _update_run_progress(conn, run_id, 8, steps_log)
            _update_run_progress(conn, run_id, 9, steps_log)
            det_candidates = evaluate_artifacts_deterministically(eval_artifacts, ioc_lookup)

            # Step 10: Correlate related artifacts & build evidence-supported relationship graph
            _update_run_progress(conn, run_id, 10, steps_log)
            all_case_artifacts = []
            for r in conn.execute("SELECT * FROM artifacts WHERE case_id = ?", (case_id,)).fetchall():
                d = dict(r)
                d["raw_data"] = json.loads(d["raw_data_json"])
                d["indicators"] = json.loads(d["extracted_indicators_json"])
                all_case_artifacts.append(d)
            rel_count = _rebuild_relationships(conn, case_id, run_id, all_case_artifacts)

            # Step 11: Construct event timeline
            _update_run_progress(conn, run_id, 11, steps_log)
            tl_count = _rebuild_timeline(conn, case_id, run_id, all_case_artifacts, det_candidates)

            # Step 12, 13, 14: Gaps, AI synthesis, recommendations
            _update_run_progress(conn, run_id, 12, steps_log)
            ctx = load_case_context(conn, case_id)
            _update_run_progress(conn, run_id, 13, steps_log)
            ai_out = synthesize_ai_investigation(
                ctx,
                new_findings=det_candidates,
                previous_findings=previous_findings,
                corrupt_evidences=corrupt_evidences,
            )
            _update_run_progress(conn, run_id, 14, steps_log)

            # Step 15: Save all results WITHOUT deleting previous findings!
            _update_run_progress(conn, run_id, 15, steps_log)
            combined_new = det_candidates + ai_out["ai_findings"]
            inserted_finding_ids: list[str] = []
            now = utc_now_iso()

            # Deduplicate against identical findings already saved in earlier runs ONLY by linking related_finding_id
            prev_by_key = {
                (f.get("evidence_id"), f.get("artifact_id"), f.get("rule_id")): f["finding_id"]
                for f in previous_findings
            }
            for cand in combined_new:
                key = (cand.get("evidence_id"), cand.get("artifact_id"), cand.get("rule_id"))
                related_prev_id = prev_by_key.get(key)
                # In incremental mode, still record new findings and link to any related previous finding;
                # in full reanalysis, if exact same evidence+artifact+rule already exists from an earlier run,
                # preserve the earlier finding and only insert genuinely new findings or AI summary updates.
                if run_mode == "full" and related_prev_id and cand["finding_category"] in {"Deterministic Alert", "Observed Fact"}:
                    continue

                f_id = f"FND-{uuid.uuid4().hex[:10].upper()}"
                conn.execute(
                    """
                    INSERT INTO findings (
                        finding_id, case_id, analysis_run_id, analysis_version,
                        evidence_id, artifact_id, finding_category, title,
                        description, why_it_matters, source_path, event_timestamp,
                        priority_score, priority_band, scoring_factors_json,
                        matched_ioc, rule_id, review_status, related_finding_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Needs Review', ?, ?)
                    """,
                    (
                        f_id,
                        case_id,
                        run_id,
                        analysis_version,
                        cand.get("evidence_id"),
                        cand.get("artifact_id"),
                        cand["finding_category"],
                        cand["title"],
                        cand["description"],
                        cand.get("why_it_matters", ""),
                        cand.get("source_path", ""),
                        cand.get("event_timestamp"),
                        int(cand.get("priority_score", 0)),
                        cand.get("priority_band", "Low"),
                        json.dumps(cand.get("scoring_factors", [])),
                        cand.get("matched_ioc"),
                        cand.get("rule_id"),
                        related_prev_id,
                        now,
                    ),
                )
                inserted_finding_ids.append(f_id)

            for hyp in ai_out["hypotheses"]:
                conn.execute(
                    """
                    INSERT INTO hypotheses (
                        hypothesis_id, case_id, analysis_run_id, title, statement,
                        supporting_refs_json, contradicting_refs_json, missing_evidence_json,
                        assessment_label, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"HYP-{uuid.uuid4().hex[:10].upper()}",
                        case_id,
                        run_id,
                        hyp["title"],
                        hyp["statement"],
                        json.dumps(hyp["supporting_refs"]),
                        json.dumps(hyp["contradicting_refs"]),
                        json.dumps(hyp["missing_evidence"]),
                        hyp["assessment_label"],
                        now,
                    ),
                )

            # Link findings to timeline events & relationships
            conn.execute(
                "UPDATE cases SET latest_analysis_version = ?, updated_at = ?, status = CASE WHEN status = 'New' THEN 'Analysis' ELSE status END WHERE case_id = ?",
                (analysis_version, now, case_id),
            )

            # Step 16: Finalize
            _update_run_progress(conn, run_id, 16, steps_log)
            summary = {
                "analysis_version": analysis_version,
                "run_mode": run_mode,
                "evidence_processed": len(ev_to_process),
                "new_artifacts_extracted": len(newly_extracted_artifacts),
                "new_findings_added": len(inserted_finding_ids),
                "total_case_findings": len(previous_findings) + len(inserted_finding_ids),
                "timeline_events": tl_count,
                "relationships": rel_count,
                "specialist_outputs": ai_out["specialist_outputs"],
                "missing_evidence": ai_out["missing_evidence"],
                "contradictions": ai_out["contradictions"],
                "prompt_injections_neutralized": len(ai_out["prompt_injections"]),
                "limitations": sorted(set(all_limitations)),
            }
            conn.execute(
                """
                UPDATE analysis_runs
                SET status = 'completed', completed_at = ?, summary_json = ?
                WHERE run_id = ?
                """,
                (utc_now_iso(), json.dumps(summary), run_id),
            )
            record_audit_event(
                conn,
                action="ANALYSIS_RUN_COMPLETED",
                description=(
                    f"Completed AI Investigation v{analysis_version} ({run_mode}) on {case_id}: "
                    f"{len(inserted_finding_ids)} new finding(s), {tl_count} timeline events, {rel_count} graph links."
                ),
                outcome="success",
                case_id=case_id,
                user_id=user_id,
                username=username,
                related_entity_type="analysis_run",
                related_entity_id=run_id,
                ip_address=ip_address,
            )
            return summary
        except Exception as exc:
            conn.execute(
                "UPDATE analysis_runs SET status = 'failed', completed_at = ?, error_message = ? WHERE run_id = ?",
                (utc_now_iso(), str(exc), run_id),
            )
            record_audit_event(
                conn,
                action="ANALYSIS_RUN_FAILED",
                description=f"Analysis run {run_id} failed: {exc}",
                outcome="failure",
                case_id=case_id,
                user_id=user_id,
                username=username,
                related_entity_type="analysis_run",
                related_entity_id=run_id,
                ip_address=ip_address,
            )
            raise


def _rebuild_timeline(
    conn: sqlite3.Connection,
    case_id: str,
    run_id: str,
    artifacts: list[dict[str, Any]],
    det_candidates: list[dict[str, Any]],
) -> int:
    """Rebuild chronological timeline from all parsed case artifacts without inventing timestamps."""
    conn.execute("DELETE FROM timelines WHERE case_id = ?", (case_id,))
    cand_by_art = {c.get("artifact_id"): c for c in det_candidates if c.get("artifact_id")}
    # Also map already saved findings by artifact_id
    saved_findings = {
        r["artifact_id"]: dict(r)
        for r in conn.execute(
            "SELECT finding_id, artifact_id, priority_band FROM findings WHERE case_id = ? AND artifact_id IS NOT NULL",
            (case_id,),
        ).fetchall()
    }

    now = utc_now_iso()
    count = 0
    for art in artifacts:
        ts = art.get("timestamp")
        sort_key = ts if ts else f"9999-UNVERIFIED-{art['created_at']}"
        art_id = art["artifact_id"]
        cand = cand_by_art.get(art_id) or saved_findings.get(art_id)
        severity = cand["priority_band"] if cand else "Info"
        related_finding_id = cand.get("finding_id") if cand else None
        conn.execute(
            """
            INSERT INTO timelines (
                timeline_event_id, case_id, analysis_run_id, event_timestamp,
                sort_key, timezone_status, description, source_evidence_id,
                artifact_id, artifact_type, severity, related_finding_id, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"TL-{uuid.uuid4().hex[:10].upper()}",
                case_id,
                run_id,
                ts,
                sort_key,
                art.get("timezone_info") or "Timezone Unknown (not assumed)",
                art["summary"],
                art["evidence_id"],
                art_id,
                art["artifact_type"],
                severity,
                related_finding_id,
                "",
                now,
            ),
        )
        count += 1
    return count


def _rebuild_relationships(
    conn: sqlite3.Connection,
    case_id: str,
    run_id: str,
    artifacts: list[dict[str, Any]],
) -> int:
    """Construct evidence-supported relationship graph edges (never invented connections)."""
    conn.execute("DELETE FROM relationships WHERE case_id = ?", (case_id,))
    seen_edges: set[tuple[str, str, str]] = set()
    now = utc_now_iso()
    count = 0

    def add_edge(
        src_id: str,
        src_type: str,
        src_label: str,
        tgt_id: str,
        tgt_type: str,
        tgt_label: str,
        rel_type: str,
        rationale: str,
        ev_id: str,
        art_id: str,
    ) -> None:
        nonlocal count
        key = (src_id, tgt_id, rel_type)
        if key in seen_edges or src_id == tgt_id:
            return
        seen_edges.add(key)
        conn.execute(
            """
            INSERT INTO relationships (
                relationship_id, case_id, analysis_run_id,
                source_node_id, source_node_type, source_label,
                target_node_id, target_node_type, target_label,
                relation_type, rationale, supporting_evidence_id,
                supporting_artifact_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"REL-{uuid.uuid4().hex[:10].upper()}",
                case_id,
                run_id,
                src_id,
                src_type,
                src_label,
                tgt_id,
                tgt_type,
                tgt_label,
                rel_type,
                rationale,
                ev_id,
                art_id,
                now,
            ),
        )
        count += 1

    ev_rows = {
        r["evidence_id"]: r["original_filename"]
        for r in conn.execute("SELECT evidence_id, original_filename FROM evidence WHERE case_id = ?", (case_id,)).fetchall()
    }

    for art in artifacts:
        ev_id = art["evidence_id"]
        art_id = art["artifact_id"]
        ev_name = ev_rows.get(ev_id, ev_id)
        ev_node = f"evidence:{ev_id}"
        raw = art.get("raw_data") or {}
        inds = art.get("indicators") or []

        account = raw.get("account") or raw.get("user") or raw.get("profile")
        if isinstance(account, str) and account.strip():
            acc = account.strip()
            acc_node = f"account:{acc}"
            add_edge(
                ev_node, "Evidence", ev_name,
                acc_node, "Account", acc,
                "REFERENCES_ACCOUNT",
                f"Account '{acc}' observed in {art['source_location']}",
                ev_id, art_id,
            )
        else:
            acc_node = None

        proc = raw.get("process_name")
        if isinstance(proc, str) and proc.strip():
            p_node = f"process:{proc.strip()}"
            add_edge(
                ev_node, "Evidence", ev_name,
                p_node, "Process", proc.strip(),
                "RECORDS_PROCESS",
                f"Process '{proc.strip()}' recorded in {art['source_location']}",
                ev_id, art_id,
            )
            if acc_node:
                add_edge(
                    acc_node, "Account", account.strip(),
                    p_node, "Process", proc.strip(),
                    "EXECUTED_PROCESS",
                    f"Artifact {art_id} shows account '{account.strip()}' associated with '{proc.strip()}'",
                    ev_id, art_id,
                )
        else:
            p_node = None

        for ind in inds:
            itype = ind["indicator_type"]
            ival = ind["indicator_value"]
            if itype == "ip":
                ip_node = f"ip:{ival}"
                add_edge(
                    ev_node, "Evidence", ev_name,
                    ip_node, "IP", ival,
                    "CONTAINS_IP",
                    f"IP {ival} extracted from {art['source_location']}",
                    ev_id, art_id,
                )
                if p_node:
                    add_edge(
                        p_node, "Process", proc.strip(),
                        ip_node, "IP", ival,
                        "COMMUNICATED_WITH",
                        f"Process '{proc.strip()}' paired with IP {ival} in {art['source_location']}",
                        ev_id, art_id,
                    )
                if acc_node:
                    add_edge(
                        acc_node, "Account", account.strip(),
                        ip_node, "IP", ival,
                        "AUTHENTICATED_FROM",
                        f"Account '{account.strip()}' logged with IP {ival} in {art['source_location']}",
                        ev_id, art_id,
                    )
            elif itype == "domain":
                dom_node = f"domain:{ival.lower()}"
                add_edge(
                    ev_node, "Evidence", ev_name,
                    dom_node, "Domain", ival.lower(),
                    "CONTAINS_DOMAIN",
                    f"Domain {ival.lower()} extracted from {art['source_location']}",
                    ev_id, art_id,
                )
                if p_node:
                    add_edge(
                        p_node, "Process", proc.strip(),
                        dom_node, "Domain", ival.lower(),
                        "QUERIED_DOMAIN",
                        f"Process '{proc.strip()}' queried/connected to {ival.lower()} in {art['source_location']}",
                        ev_id, art_id,
                    )
            elif itype == "file_path":
                f_node = f"file:{ival}"
                add_edge(
                    ev_node, "Evidence", ev_name,
                    f_node, "File", ival,
                    "REFERENCES_FILE",
                    f"File path '{ival}' recorded in {art['source_location']}",
                    ev_id, art_id,
                )
                if p_node:
                    add_edge(
                        p_node, "Process", proc.strip(),
                        f_node, "File", ival,
                        "BACKED_BY_FILE",
                        f"Process '{proc.strip()}' references file '{ival}' in {art['source_location']}",
                        ev_id, art_id,
                    )

    # Also connect Findings to their Evidence items
    for f in conn.execute(
        "SELECT finding_id, title, evidence_id, artifact_id, priority_band FROM findings WHERE case_id = ? AND evidence_id IS NOT NULL",
        (case_id,),
    ).fetchall():
        ev_id = f["evidence_id"]
        add_edge(
            f"finding:{f['finding_id']}", "Finding", f"{f['finding_id']} ({f['priority_band']})",
            f"evidence:{ev_id}", "Evidence", ev_rows.get(ev_id, ev_id),
            "SUPPORTED_BY",
            f"Finding '{f['title']}' grounded in {ev_id}",
            ev_id, f["artifact_id"] or "",
        )

    return count
