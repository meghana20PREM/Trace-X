"""Investigation cases, dashboard, revisions, permissions, continuous info addition, timeline, and graph routes."""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field

from backend.analysis_engine import create_analysis_run_record, execute_investigation_workflow
from backend.audit import record_audit_event, record_security_event
from backend.config import CASE_UNLOCK_TTL_MINUTES, EVIDENCE_VAULT_DIR, PARSER_VERSION, ensure_directories
from backend.db import db_tx, utc_now_iso
from backend.deps import client_ip, get_auth_context, require_min_role, verify_case_access
from backend.parsers import validate_upload_input
from backend.security import (
    encrypt_bytes,
    hash_password,
    safe_join_vault,
    sanitize_filename,
    sha256_bytes,
    verify_password,
)

router = APIRouter(prefix="/api", tags=["cases"])

CASE_STATUSES = [
    "New",
    "In Progress",
    "Under Review",
    "Evidence Collection",
    "Analysis",
    "Completed",
    "Archived",
]


class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=3, max_length=5000)
    incident_category: str = Field(..., min_length=2, max_length=120)
    lead_investigator: str = Field(..., min_length=2, max_length=120)
    assigned_team: list[str] = Field(default_factory=list)
    investigation_start_date: str
    incident_datetime: Optional[str] = None
    organization: str = Field(..., min_length=2, max_length=150)
    priority: str = Field(default="Medium", pattern=r"^(Critical|High|Medium|Low)$")
    status: str = Field(default="New")
    initial_observations: str = Field(default="")
    additional_notes: str = Field(default="")
    case_password: Optional[str] = Field(default=None, max_length=200)


class CaseUpdateRequest(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = None
    incident_category: Optional[str] = None
    lead_investigator: Optional[str] = None
    assigned_team: Optional[list[str]] = None
    investigation_start_date: Optional[str] = None
    incident_datetime: Optional[str] = None
    organization: Optional[str] = None
    priority: Optional[str] = Field(default=None, pattern=r"^(Critical|High|Medium|Low)$")
    status: Optional[str] = None
    initial_observations: Optional[str] = None
    additional_notes: Optional[str] = None
    change_summary: str = Field(default="Case details updated")


class CaseUnlockRequest(BaseModel):
    case_password: str = Field(..., min_length=1, max_length=200)


class SetCasePasswordRequest(BaseModel):
    new_case_password: Optional[str] = Field(default=None, max_length=200)


class CasePermissionRequest(BaseModel):
    username: str
    case_role: str = Field(..., pattern=r"^(Administrator|Senior Investigator|Investigator|Viewer)$")


class CaseEntityRequest(BaseModel):
    entity_type: str = Field(..., min_length=2, max_length=60)
    name: str = Field(..., min_length=1, max_length=150)
    identifier: str = Field(default="", max_length=200)
    authorization_basis: str = Field(default="", max_length=300)
    notes: str = Field(default="", max_length=1000)


class CaseNoteRequest(BaseModel):
    note_type: str = Field(default="Investigation Note", max_length=80)
    content: str = Field(..., min_length=1, max_length=5000)
    related_evidence_id: Optional[str] = None
    related_finding_id: Optional[str] = None


class FindingReviewRequest(BaseModel):
    review_status: str = Field(..., pattern=r"^(Confirmed|Needs Review|Dismissed|False Positive)$")
    review_notes: str = Field(default="", max_length=2000)


class ManualFindingRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=3, max_length=4000)
    why_it_matters: str = Field(default="", max_length=1000)
    evidence_id: Optional[str] = None
    source_path: str = Field(default="investigator_entry")
    priority_score: int = Field(default=50, ge=0, le=100)


def _visible_case_ids(conn, ctx: dict[str, Any]) -> list[str]:
    if ctx["role"] == "Administrator":
        rows = conn.execute("SELECT case_id FROM cases").fetchall()
        return [r["case_id"] for r in rows]
    rows = conn.execute(
        "SELECT case_id FROM case_permissions WHERE user_id = ? AND revoked_at IS NULL",
        (ctx["user_id"],),
    ).fetchall()
    return [r["case_id"] for r in rows]


def _serialize_case_summary(row: Any, unlocked: bool = True) -> dict[str, Any]:
    d = dict(row)
    d.pop("case_password_hash", None)
    d["is_password_protected"] = bool(d.get("is_password_protected"))
    d["assigned_team"] = json.loads(d.pop("assigned_team_json", "[]") or "[]")
    d["unlocked_in_session"] = unlocked or (not d["is_password_protected"])
    return d


@router.get("/dashboard")
def get_dashboard(ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        case_ids = _visible_case_ids(conn, ctx)
        if not case_ids:
            return {
                "metrics": {
                    "total_investigations": 0,
                    "active_investigations": 0,
                    "completed_investigations": 0,
                    "archived_investigations": 0,
                    "total_evidence_items": 0,
                    "total_findings": 0,
                    "high_findings": 0,
                    "medium_findings": 0,
                    "low_findings": 0,
                    "pending_reviews": 0,
                },
                "recent_cases": [],
                "recent_activities": [],
                "pending_review_items": [],
            }

        placeholders = ",".join("?" for _ in case_ids)
        cases = [
            _serialize_case_summary(r)
            for r in conn.execute(
                f"SELECT * FROM cases WHERE case_id IN ({placeholders}) ORDER BY updated_at DESC",
                case_ids,
            ).fetchall()
        ]
        total_cases = len(cases)
        archived_count = sum(1 for c in cases if c["status"] == "Archived")
        completed_count = sum(1 for c in cases if c["status"] == "Completed")
        active_count = sum(1 for c in cases if c["status"] not in {"Completed", "Archived"})

        ev_count = conn.execute(
            f"SELECT COUNT(*) AS c FROM evidence WHERE case_id IN ({placeholders})",
            case_ids,
        ).fetchone()["c"]
        f_rows = conn.execute(
            f"SELECT finding_id, case_id, title, priority_band, priority_score, review_status, created_at FROM findings WHERE case_id IN ({placeholders}) ORDER BY created_at DESC",
            case_ids,
        ).fetchall()
        findings = [dict(r) for r in f_rows]
        high_c = sum(1 for f in findings if f["priority_band"] == "High")
        med_c = sum(1 for f in findings if f["priority_band"] == "Medium")
        low_c = sum(1 for f in findings if f["priority_band"] == "Low")
        pending_items = [f for f in findings if f["review_status"] == "Needs Review"][:10]
        pending_c = sum(1 for f in findings if f["review_status"] == "Needs Review")

        activities = [
            dict(r)
            for r in conn.execute(
                f"SELECT activity_id, case_id, username, action, description, outcome, created_at FROM audit_events WHERE case_id IN ({placeholders}) ORDER BY seq_id DESC LIMIT 15",
                case_ids,
            ).fetchall()
        ]

        return {
            "metrics": {
                "total_investigations": total_cases,
                "active_investigations": active_count,
                "completed_investigations": completed_count,
                "archived_investigations": archived_count,
                "total_evidence_items": ev_count,
                "total_findings": len(findings),
                "high_findings": high_c,
                "medium_findings": med_c,
                "low_findings": low_c,
                "pending_reviews": pending_c,
            },
            "recent_cases": cases[:8],
            "recent_activities": activities,
            "pending_review_items": pending_items,
        }


@router.get("/cases")
def list_cases(
    search: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    sort_by: str = Query(default="updated_at"),
    sort_dir: str = Query(default="desc"),
    ctx: dict = Depends(get_auth_context),
) -> dict:
    allowed_sort = {"updated_at", "created_at", "title", "priority", "status", "case_id"}
    col = sort_by if sort_by in allowed_sort else "updated_at"
    direction = "ASC" if sort_dir.lower() == "asc" else "DESC"

    with db_tx() as conn:
        case_ids = _visible_case_ids(conn, ctx)
        if not case_ids:
            return {"cases": []}
        placeholders = ",".join("?" for _ in case_ids)
        sql = f"SELECT * FROM cases WHERE case_id IN ({placeholders})"
        params: list[Any] = list(case_ids)

        if status:
            sql += " AND status = ?"
            params.append(status)
        if priority:
            sql += " AND priority = ?"
            params.append(priority)
        if search:
            like = f"%{search.strip()}%"
            sql += " AND (case_id LIKE ? OR title LIKE ? OR description LIKE ? OR organization LIKE ? OR lead_investigator LIKE ?)"
            params.extend([like, like, like, like, like])

        sql += f" ORDER BY {col} {direction}"
        rows = conn.execute(sql, params).fetchall()

        unlock_rows = {
            r["case_id"]: r["expires_at"]
            for r in conn.execute(
                "SELECT case_id, expires_at FROM session_case_unlocks WHERE session_id = ?",
                (ctx["session_id"],),
            ).fetchall()
        }
        now_dt = datetime.now(timezone.utc)
        out = []
        for r in rows:
            unlocked = True
            if r["is_password_protected"]:
                exp = unlock_rows.get(r["case_id"])
                unlocked = bool(exp and datetime.fromisoformat(exp) > now_dt)
            item = _serialize_case_summary(r, unlocked=unlocked)
            # Attach quick counts
            item["evidence_count"] = conn.execute(
                "SELECT COUNT(*) AS c FROM evidence WHERE case_id = ?", (r["case_id"],)
            ).fetchone()["c"]
            item["finding_count"] = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE case_id = ?", (r["case_id"],)
            ).fetchone()["c"]
            out.append(item)
        return {"cases": out}


@router.post("/cases")
def create_case(payload: CaseCreateRequest, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    require_min_role(ctx, "Investigator")
    if payload.status not in CASE_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {', '.join(CASE_STATUSES)}")
    if payload.case_password and len(payload.case_password) < 6:
        raise HTTPException(status_code=400, detail="Case password must be at least 6 characters.")

    ip = client_ip(request)
    year = datetime.now(timezone.utc).strftime("%Y")
    case_id = f"CASE-{year}-{uuid.uuid4().hex[:6].upper()}"
    now = utc_now_iso()
    pw_hash = hash_password(payload.case_password) if payload.case_password else None
    is_prot = 1 if pw_hash else 0

    with db_tx() as conn:
        conn.execute(
            """
            INSERT INTO cases (
                case_id, title, description, incident_category, lead_investigator,
                assigned_team_json, investigation_start_date, incident_datetime,
                organization, priority, status, initial_observations, additional_notes,
                case_password_hash, is_password_protected, current_revision,
                latest_analysis_version, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?)
            """,
            (
                case_id,
                payload.title.strip(),
                payload.description.strip(),
                payload.incident_category.strip(),
                payload.lead_investigator.strip(),
                json.dumps(payload.assigned_team),
                payload.investigation_start_date,
                payload.incident_datetime,
                payload.organization.strip(),
                payload.priority,
                payload.status,
                payload.initial_observations.strip(),
                payload.additional_notes.strip(),
                pw_hash,
                is_prot,
                ctx["user_id"],
                now,
                now,
            ),
        )

        # Grant creator Senior Investigator permission on the case
        creator_case_role = "Administrator" if ctx["role"] == "Administrator" else "Senior Investigator"
        conn.execute(
            """
            INSERT INTO case_permissions (permission_id, case_id, user_id, case_role, granted_by, granted_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                f"PERM-{uuid.uuid4().hex[:10].upper()}",
                case_id,
                ctx["user_id"],
                creator_case_role,
                ctx["user_id"],
                now,
            ),
        )

        # Also grant permissions to any valid usernames listed in assigned_team
        for uname in payload.assigned_team:
            u = conn.execute("SELECT user_id FROM users WHERE username = ? AND is_active = 1", (uname.strip(),)).fetchone()
            if u and u["user_id"] != ctx["user_id"]:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO case_permissions (permission_id, case_id, user_id, case_role, granted_by, granted_at)
                    VALUES (?, ?, ?, 'Investigator', ?, ?)
                    """,
                    (f"PERM-{uuid.uuid4().hex[:10].upper()}", case_id, u["user_id"], ctx["user_id"], now),
                )

        # If creator set a case password during creation, unlock for their current session
        if is_prot:
            conn.execute(
                """
                INSERT INTO session_case_unlocks (unlock_id, session_id, case_id, unlocked_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    f"ULK-{uuid.uuid4().hex[:10].upper()}",
                    ctx["session_id"],
                    case_id,
                    now,
                    (datetime.now(timezone.utc) + timedelta(minutes=CASE_UNLOCK_TTL_MINUTES)).isoformat(),
                ),
            )

        snapshot = payload.model_dump(exclude={"case_password"})
        snapshot["case_id"] = case_id
        snapshot["is_password_protected"] = bool(is_prot)
        conn.execute(
            """
            INSERT INTO case_revisions (
                revision_id, case_id, revision_number, changed_by, changed_at,
                change_summary, previous_snapshot_json, new_snapshot_json
            ) VALUES (?, ?, 1, ?, ?, 'Initial case creation', '{}', ?)
            """,
            (f"REV-{uuid.uuid4().hex[:10].upper()}", case_id, ctx["user_id"], now, json.dumps(snapshot)),
        )
        record_audit_event(
            conn,
            action="CASE_CREATED",
            description=f"Created case {case_id} ('{payload.title.strip()}'), priority={payload.priority}, protected={bool(is_prot)}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="case",
            related_entity_id=case_id,
            ip_address=ip,
        )
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        return {"case": _serialize_case_summary(row, unlocked=True)}


@router.post("/cases/{case_id}/unlock")
def unlock_case(
    case_id: str,
    payload: CaseUnlockRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        case = verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=False, ip_address=ip)
        if not case["is_password_protected"]:
            return {"unlocked": True, "case_id": case_id}
        if not verify_password(payload.case_password, case["case_password_hash"]):
            record_audit_event(
                conn,
                action="CASE_UNLOCK_FAILED",
                description=f"Failed case password unlock attempt on {case_id} by {ctx['username']}.",
                outcome="failure",
                case_id=case_id,
                user_id=ctx["user_id"],
                username=ctx["username"],
                related_entity_type="case",
                related_entity_id=case_id,
                ip_address=ip,
            )
            record_security_event(
                conn,
                event_type="CASE_PASSWORD_FAILED",
                severity="High",
                user_id=ctx["user_id"],
                username=ctx["username"],
                case_id=case_id,
                ip_address=ip,
                details=f"Invalid case password entered for {case_id}.",
                outcome="failure",
            )
            conn.commit()
            raise HTTPException(status_code=403, detail="Incorrect case password.")

        now_dt = datetime.now(timezone.utc)
        exp = (now_dt + timedelta(minutes=CASE_UNLOCK_TTL_MINUTES)).isoformat()
        conn.execute(
            """
            INSERT INTO session_case_unlocks (unlock_id, session_id, case_id, unlocked_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(session_id, case_id) DO UPDATE SET unlocked_at = excluded.unlocked_at, expires_at = excluded.expires_at
            """,
            (f"ULK-{uuid.uuid4().hex[:10].upper()}", ctx["session_id"], case_id, now_dt.isoformat(), exp),
        )
        record_audit_event(
            conn,
            action="CASE_UNLOCKED",
            description=f"Case {case_id} unlocked for session {ctx['session_id']}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="case",
            related_entity_id=case_id,
            ip_address=ip,
        )
        return {"unlocked": True, "case_id": case_id, "expires_at": exp}


@router.get("/cases/{case_id}")
def get_case_detail(case_id: str, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        case = verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=ip)
        revisions = [
            dict(r)
            for r in conn.execute(
                """
                SELECT cr.*, u.username AS changed_by_username
                FROM case_revisions cr JOIN users u ON u.user_id = cr.changed_by
                WHERE cr.case_id = ? ORDER BY cr.revision_number DESC
                """,
                (case_id,),
            ).fetchall()
        ]
        permissions = [
            dict(r)
            for r in conn.execute(
                """
                SELECT cp.*, u.username, u.full_name, u.role AS global_role
                FROM case_permissions cp JOIN users u ON u.user_id = cp.user_id
                WHERE cp.case_id = ? ORDER BY cp.granted_at DESC
                """,
                (case_id,),
            ).fetchall()
        ]
        entities = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM case_entities WHERE case_id = ? ORDER BY added_at DESC", (case_id,)
            ).fetchall()
        ]
        notes = [
            dict(r)
            for r in conn.execute(
                """
                SELECT n.*, u.username AS added_by_username
                FROM investigation_notes n JOIN users u ON u.user_id = n.added_by
                WHERE n.case_id = ? ORDER BY n.created_at DESC
                """,
                (case_id,),
            ).fetchall()
        ]
        info_entries = [
            dict(r)
            for r in conn.execute(
                """
                SELECT a.*, u.username AS added_by_username
                FROM additional_info_entries a JOIN users u ON u.user_id = a.added_by
                WHERE a.case_id = ? ORDER BY a.created_at DESC
                """,
                (case_id,),
            ).fetchall()
        ]
        evidence = [
            dict(r)
            for r in conn.execute(
                """
                SELECT e.*, u.username AS uploaded_by_username
                FROM evidence e JOIN users u ON u.user_id = e.uploaded_by
                WHERE e.case_id = ? ORDER BY e.uploaded_at DESC
                """,
                (case_id,),
            ).fetchall()
        ]
        findings = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM findings WHERE case_id = ? ORDER BY priority_score DESC, created_at DESC",
                (case_id,),
            ).fetchall()
        ]
        runs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM analysis_runs WHERE case_id = ? ORDER BY analysis_version DESC",
                (case_id,),
            ).fetchall()
        ]
        hypotheses = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM hypotheses WHERE case_id = ? ORDER BY created_at DESC",
                (case_id,),
            ).fetchall()
        ]

        out_case = _serialize_case_summary(case, unlocked=True)
        out_case["effective_case_role"] = case["effective_case_role"]
        return {
            "case": out_case,
            "revisions": revisions,
            "permissions": permissions,
            "entities": entities,
            "notes": notes,
            "info_entries": info_entries,
            "evidence": evidence,
            "findings": findings,
            "analysis_runs": runs,
            "hypotheses": hypotheses,
        }


@router.patch("/cases/{case_id}")
def update_case(
    case_id: str,
    payload: CaseUpdateRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    if payload.status is not None and payload.status not in CASE_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {', '.join(CASE_STATUSES)}")

    with db_tx() as conn:
        case = verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        prev_snapshot = _serialize_case_summary(case)

        fields = {
            "title": payload.title.strip() if payload.title is not None else case["title"],
            "description": payload.description.strip() if payload.description is not None else case["description"],
            "incident_category": payload.incident_category.strip() if payload.incident_category is not None else case["incident_category"],
            "lead_investigator": payload.lead_investigator.strip() if payload.lead_investigator is not None else case["lead_investigator"],
            "assigned_team_json": json.dumps(payload.assigned_team) if payload.assigned_team is not None else case["assigned_team_json"],
            "investigation_start_date": payload.investigation_start_date if payload.investigation_start_date is not None else case["investigation_start_date"],
            "incident_datetime": payload.incident_datetime if payload.incident_datetime is not None else case["incident_datetime"],
            "organization": payload.organization.strip() if payload.organization is not None else case["organization"],
            "priority": payload.priority if payload.priority is not None else case["priority"],
            "status": payload.status if payload.status is not None else case["status"],
            "initial_observations": payload.initial_observations.strip() if payload.initial_observations is not None else case["initial_observations"],
            "additional_notes": payload.additional_notes.strip() if payload.additional_notes is not None else case["additional_notes"],
        }

        now = utc_now_iso()
        new_rev = case["current_revision"] + 1
        archived_at = case["archived_at"]
        action = "CASE_UPDATED"
        if payload.status == "Archived" and case["status"] != "Archived":
            archived_at = now
            action = "CASE_ARCHIVED"
        elif payload.status and payload.status != "Archived" and case["status"] == "Archived":
            archived_at = None
            action = "CASE_RESTORED"

        conn.execute(
            """
            UPDATE cases SET
                title = ?, description = ?, incident_category = ?, lead_investigator = ?,
                assigned_team_json = ?, investigation_start_date = ?, incident_datetime = ?,
                organization = ?, priority = ?, status = ?, initial_observations = ?,
                additional_notes = ?, current_revision = ?, updated_at = ?, archived_at = ?
            WHERE case_id = ?
            """,
            (
                fields["title"],
                fields["description"],
                fields["incident_category"],
                fields["lead_investigator"],
                fields["assigned_team_json"],
                fields["investigation_start_date"],
                fields["incident_datetime"],
                fields["organization"],
                fields["priority"],
                fields["status"],
                fields["initial_observations"],
                fields["additional_notes"],
                new_rev,
                now,
                archived_at,
                case_id,
            ),
        )
        updated_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        new_snapshot = _serialize_case_summary(updated_row)

        conn.execute(
            """
            INSERT INTO case_revisions (
                revision_id, case_id, revision_number, changed_by, changed_at,
                change_summary, previous_snapshot_json, new_snapshot_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"REV-{uuid.uuid4().hex[:10].upper()}",
                case_id,
                new_rev,
                ctx["user_id"],
                now,
                payload.change_summary,
                json.dumps(prev_snapshot),
                json.dumps(new_snapshot),
            ),
        )
        record_audit_event(
            conn,
            action=action,
            description=f"Case {case_id} updated (rev {new_rev}): {payload.change_summary}",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="case",
            related_entity_id=case_id,
            ip_address=ip,
        )
        return {"case": new_snapshot, "revision_number": new_rev}


@router.post("/cases/{case_id}/password")
def set_case_password(
    case_id: str,
    payload: SetCasePasswordRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Senior Investigator", require_unlock=True, ip_address=ip)
        now = utc_now_iso()
        if payload.new_case_password:
            if len(payload.new_case_password) < 6:
                raise HTTPException(status_code=400, detail="Case password must be at least 6 characters.")
            conn.execute(
                "UPDATE cases SET case_password_hash = ?, is_password_protected = 1, updated_at = ? WHERE case_id = ?",
                (hash_password(payload.new_case_password), now, case_id),
            )
            # Clear other sessions' unlocks for this case and keep current session unlocked
            conn.execute("DELETE FROM session_case_unlocks WHERE case_id = ? AND session_id != ?", (case_id, ctx["session_id"]))
            conn.execute(
                """
                INSERT INTO session_case_unlocks (unlock_id, session_id, case_id, unlocked_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id, case_id) DO UPDATE SET unlocked_at = excluded.unlocked_at, expires_at = excluded.expires_at
                """,
                (
                    f"ULK-{uuid.uuid4().hex[:10].upper()}",
                    ctx["session_id"],
                    case_id,
                    now,
                    (datetime.now(timezone.utc) + timedelta(minutes=CASE_UNLOCK_TTL_MINUTES)).isoformat(),
                ),
            )
            msg = "Case password protection enabled/updated."
        else:
            conn.execute(
                "UPDATE cases SET case_password_hash = NULL, is_password_protected = 0, updated_at = ? WHERE case_id = ?",
                (now, case_id),
            )
            conn.execute("DELETE FROM session_case_unlocks WHERE case_id = ?", (case_id,))
            msg = "Case password protection removed."

        record_audit_event(
            conn,
            action="CASE_PASSWORD_UPDATED",
            description=f"{msg} ({case_id})",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="case",
            related_entity_id=case_id,
            ip_address=ip,
        )
        return {"status": "ok", "message": msg}


@router.post("/cases/{case_id}/permissions")
def assign_case_permission(
    case_id: str,
    payload: CasePermissionRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Senior Investigator", require_unlock=True, ip_address=ip)
        target = conn.execute(
            "SELECT user_id, username FROM users WHERE username = ? AND is_active = 1",
            (payload.username.strip(),),
        ).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail=f"User '{payload.username}' not found or inactive.")
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO case_permissions (permission_id, case_id, user_id, case_role, granted_by, granted_at, revoked_at)
            VALUES (?, ?, ?, ?, ?, ?, NULL)
            ON CONFLICT(case_id, user_id) DO UPDATE SET
                case_role = excluded.case_role,
                granted_by = excluded.granted_by,
                granted_at = excluded.granted_at,
                revoked_at = NULL
            """,
            (f"PERM-{uuid.uuid4().hex[:10].upper()}", case_id, target["user_id"], payload.case_role, ctx["user_id"], now),
        )
        record_audit_event(
            conn,
            action="CASE_PERMISSION_GRANTED",
            description=f"Granted {payload.case_role} on {case_id} to {target['username']}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="user",
            related_entity_id=target["user_id"],
            ip_address=ip,
        )
        record_security_event(
            conn,
            event_type="CASE_ACCESS_CHANGED",
            severity="Info",
            user_id=ctx["user_id"],
            username=ctx["username"],
            case_id=case_id,
            ip_address=ip,
            details=f"Assigned {target['username']} as {payload.case_role} on {case_id}.",
            outcome="success",
        )
        return {"status": "granted", "username": target["username"], "case_role": payload.case_role}


@router.delete("/cases/{case_id}/permissions/{target_user_id}")
def revoke_case_permission(
    case_id: str,
    target_user_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Senior Investigator", require_unlock=True, ip_address=ip)
        now = utc_now_iso()
        conn.execute(
            "UPDATE case_permissions SET revoked_at = ? WHERE case_id = ? AND user_id = ? AND revoked_at IS NULL",
            (now, case_id, target_user_id),
        )
        record_audit_event(
            conn,
            action="CASE_PERMISSION_REVOKED",
            description=f"Revoked case access on {case_id} for user_id {target_user_id}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="user",
            related_entity_id=target_user_id,
            ip_address=ip,
        )
        record_security_event(
            conn,
            event_type="CASE_ACCESS_REVOKED",
            severity="Medium",
            user_id=ctx["user_id"],
            username=ctx["username"],
            case_id=case_id,
            ip_address=ip,
            details=f"Revoked access for user_id={target_user_id} on {case_id}.",
            outcome="success",
        )
        return {"status": "revoked"}


@router.post("/cases/{case_id}/entities")
def add_case_entity(
    case_id: str,
    payload: CaseEntityRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        ent_id = f"ENT-{uuid.uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO case_entities (entity_id, case_id, entity_type, name, identifier, authorization_basis, notes, added_by, added_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ent_id, case_id, payload.entity_type, payload.name, payload.identifier, payload.authorization_basis, payload.notes, ctx["user_id"], now),
        )
        record_audit_event(
            conn,
            action="ENTITY_ADDED",
            description=f"Added authorized entity/suspect '{payload.name}' ({payload.entity_type}) to {case_id}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="entity",
            related_entity_id=ent_id,
            ip_address=ip,
        )
        return {"entity_id": ent_id}


@router.post("/cases/{case_id}/notes")
def add_case_note(
    case_id: str,
    payload: CaseNoteRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        note_id = f"NOTE-{uuid.uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO investigation_notes (note_id, case_id, note_type, content, related_evidence_id, related_finding_id, added_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (note_id, case_id, payload.note_type, payload.content.strip(), payload.related_evidence_id, payload.related_finding_id, ctx["user_id"], now),
        )
        conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))
        record_audit_event(
            conn,
            action="NOTE_ADDED",
            description=f"Added {payload.note_type} ({note_id}) to {case_id}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="note",
            related_entity_id=note_id,
            ip_address=ip,
        )
        return {"note_id": note_id, "created_at": now}


@router.post("/cases/{case_id}/add-info")
async def add_continuous_information(
    case_id: str,
    request: Request,
    background_tasks: BackgroundTasks,
    entry_type: str = Form(...),
    description: str = Form(...),
    source: str = Form(default="Investigator Submission"),
    related_finding_id: Optional[str] = Form(default=None),
    analysis_action: str = Form(default="save_only"),
    file: Optional[UploadFile] = File(default=None),
    ctx: dict = Depends(get_auth_context),
) -> dict:
    """Continuous Information Addition endpoint supporting optional evidence file + immediate analysis choices."""
    ip = client_ip(request)
    if analysis_action not in {"save_only", "analyze_new", "analyze_all"}:
        raise HTTPException(status_code=400, detail="analysis_action must be save_only, analyze_new, or analyze_all.")

    uploaded_ev_id: Optional[str] = None
    file_bytes: Optional[bytes] = None
    orig_name: Optional[str] = None
    safe_name: Optional[str] = None
    ext: Optional[str] = None
    prelim_type: Optional[str] = None

    if file and file.filename:
        file_bytes = await file.read()
        try:
            safe_name = sanitize_filename(file.filename)
            ext, prelim_type = validate_upload_input(safe_name, file_bytes)
            orig_name = file.filename
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    ensure_directories()
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        now = utc_now_iso()

        if file_bytes is not None and safe_name and orig_name:
            uploaded_ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
            digest = sha256_bytes(file_bytes)
            rel_path = f"{case_id}_{uploaded_ev_id}_{safe_name}.enc"
            vault_path = safe_join_vault(EVIDENCE_VAULT_DIR, rel_path)
            enc_blob = encrypt_bytes(
                file_bytes,
                purpose="evidence-at-rest",
                aad=f"{case_id}:{uploaded_ev_id}".encode("utf-8"),
            )
            vault_path.write_bytes(enc_blob)
            try:
                os.chmod(vault_path, 0o444)
            except OSError:
                pass
            conn.execute(
                """
                INSERT INTO evidence (
                    evidence_id, case_id, original_filename, safe_filename, file_size,
                    file_type, detected_format, source, uploaded_by, uploaded_at,
                    sha256_hash, parser_version, integrity_status, analysis_status,
                    vault_rel_path, is_encrypted, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified', 'pending', ?, 1, ?)
                """,
                (
                    uploaded_ev_id, case_id, orig_name, safe_name, len(file_bytes),
                    prelim_type or "unknown", "pending_parse", source, ctx["user_id"], now,
                    digest, PARSER_VERSION, rel_path, description[:300],
                ),
            )
            conn.execute(
                """
                INSERT INTO evidence_hashes (
                    hash_id, evidence_id, case_id, sha256_hash, verification_type,
                    verified_ok, verified_by, verified_at, details
                ) VALUES (?, ?, ?, ?, 'initial_ingest', 1, ?, ?, 'SHA-256 recorded during continuous information addition.')
                """,
                (f"HASH-{uuid.uuid4().hex[:10].upper()}", uploaded_ev_id, case_id, digest, ctx["user_id"], now),
            )
            record_audit_event(
                conn,
                action="EVIDENCE_UPLOADED",
                description=f"Uploaded evidence {uploaded_ev_id} ({orig_name}, SHA-256={digest[:16]}...) via Add Information.",
                outcome="success",
                case_id=case_id,
                user_id=ctx["user_id"],
                username=ctx["username"],
                related_entity_type="evidence",
                related_entity_id=uploaded_ev_id,
                ip_address=ip,
            )

        entry_id = f"INFO-{uuid.uuid4().hex[:10].upper()}"
        run_id: Optional[str] = None
        analysis_ver: Optional[int] = None

        if analysis_action in {"analyze_new", "analyze_all"}:
            mode = "incremental" if analysis_action == "analyze_new" else "full"
            run_id, analysis_ver = create_analysis_run_record(
                conn, case_id=case_id, run_mode=mode, user_id=ctx["user_id"]
            )

        conn.execute(
            """
            INSERT INTO additional_info_entries (
                entry_id, case_id, entry_type, description, uploaded_evidence_id,
                added_by, created_at, source, revision_info, related_finding_id,
                analysis_action, analysis_run_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'v1 (append-only entry)', ?, ?, ?)
            """,
            (
                entry_id, case_id, entry_type.strip(), description.strip(), uploaded_ev_id,
                ctx["user_id"], now, source.strip(), related_finding_id, analysis_action, run_id,
            ),
        )
        conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))
        record_audit_event(
            conn,
            action="INFO_ENTRY_ADDED",
            description=f"Added '{entry_type}' entry {entry_id} to {case_id} (action={analysis_action}).",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="additional_info",
            related_entity_id=entry_id,
            ip_address=ip,
        )

    if run_id and analysis_ver is not None:
        target_ids = [uploaded_ev_id] if (analysis_action == "analyze_new" and uploaded_ev_id) else None
        mode = "incremental" if analysis_action == "analyze_new" else "full"
        background_tasks.add_task(
            execute_investigation_workflow,
            run_id=run_id,
            case_id=case_id,
            analysis_version=analysis_ver,
            run_mode=mode,
            user_id=ctx["user_id"],
            username=ctx["username"],
            target_evidence_ids=target_ids,
            ip_address=ip,
        )

    return {
        "entry_id": entry_id,
        "uploaded_evidence_id": uploaded_ev_id,
        "analysis_action": analysis_action,
        "analysis_run_id": run_id,
        "analysis_version": analysis_ver,
    }


@router.patch("/cases/{case_id}/findings/{finding_id}/review")
def review_finding(
    case_id: str,
    finding_id: str,
    payload: FindingReviewRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        row = conn.execute(
            "SELECT * FROM findings WHERE finding_id = ? AND case_id = ?", (finding_id, case_id)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found in this case.")
        now = utc_now_iso()
        conn.execute(
            """
            UPDATE findings SET review_status = ?, review_notes = ?, reviewed_by = ?, reviewed_at = ?
            WHERE finding_id = ?
            """,
            (payload.review_status, payload.review_notes.strip(), ctx["username"], now, finding_id),
        )
        record_audit_event(
            conn,
            action="FINDING_REVIEWED",
            description=f"Finding {finding_id} marked '{payload.review_status}' by {ctx['username']}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="finding",
            related_entity_id=finding_id,
            ip_address=ip,
        )
        updated = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        return {"finding": dict(updated)}


@router.post("/cases/{case_id}/findings")
def add_manual_finding(
    case_id: str,
    payload: ManualFindingRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        f_id = f"FND-{uuid.uuid4().hex[:10].upper()}"
        band = "High" if payload.priority_score >= 70 else ("Medium" if payload.priority_score >= 40 else "Low")
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO findings (
                finding_id, case_id, analysis_version, evidence_id, finding_category,
                title, description, why_it_matters, source_path, priority_score,
                priority_band, scoring_factors_json, review_status, reviewed_by, reviewed_at, created_at
            ) VALUES (?, ?, 0, ?, 'Observed Fact', ?, ?, ?, ?, ?, ?, ?, 'Confirmed', ?, ?, ?)
            """,
            (
                f_id, case_id, payload.evidence_id, payload.title.strip(),
                payload.description.strip(), payload.why_it_matters.strip(),
                payload.source_path, payload.priority_score, band,
                json.dumps([{"factor": "Investigator Manual Entry", "points": payload.priority_score, "detail": "Entered directly by human investigator."}]),
                ctx["username"], now, now,
            ),
        )
        record_audit_event(
            conn,
            action="FINDING_ADDED_MANUAL",
            description=f"Investigator added finding {f_id}: {payload.title.strip()}",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="finding",
            related_entity_id=f_id,
            ip_address=ip,
        )
        return {"finding_id": f_id}


@router.get("/cases/{case_id}/timeline")
def get_case_timeline(
    case_id: str,
    request: Request,
    evidence_id: Optional[str] = Query(default=None),
    artifact_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    review_status: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    ctx: dict = Depends(get_auth_context),
) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        sql = """
            SELECT t.*, e.original_filename AS evidence_filename, f.review_status AS finding_review_status
            FROM timelines t
            LEFT JOIN evidence e ON e.evidence_id = t.source_evidence_id
            LEFT JOIN findings f ON f.finding_id = t.related_finding_id
            WHERE t.case_id = ?
        """
        params: list[Any] = [case_id]
        if evidence_id:
            sql += " AND t.source_evidence_id = ?"
            params.append(evidence_id)
        if artifact_type:
            sql += " AND t.artifact_type = ?"
            params.append(artifact_type)
        if severity:
            sql += " AND t.severity = ?"
            params.append(severity)
        if review_status:
            sql += " AND f.review_status = ?"
            params.append(review_status)
        if date_from:
            sql += " AND (t.event_timestamp IS NOT NULL AND t.event_timestamp >= ?)"
            params.append(date_from)
        if date_to:
            sql += " AND (t.event_timestamp IS NOT NULL AND t.event_timestamp <= ?)"
            params.append(date_to)
        sql += " ORDER BY t.sort_key ASC"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        return {"timeline": rows}


@router.get("/cases/{case_id}/graph")
def get_case_relationship_graph(
    case_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        edges = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM relationships WHERE case_id = ? ORDER BY created_at ASC", (case_id,)
            ).fetchall()
        ]
        nodes_map: dict[str, dict[str, str]] = {}
        for e in edges:
            nodes_map[e["source_node_id"]] = {
                "id": e["source_node_id"],
                "type": e["source_node_type"],
                "label": e["source_label"],
            }
            nodes_map[e["target_node_id"]] = {
                "id": e["target_node_id"],
                "type": e["target_node_type"],
                "label": e["target_label"],
            }
        return {"nodes": list(nodes_map.values()), "edges": edges}


@router.get("/history")
def get_investigation_history(
    case_id: Optional[str] = Query(default=None),
    action: Optional[str] = Query(default=None),
    username: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    ctx: dict = Depends(get_auth_context),
) -> dict:
    """Return case-authorized chronological investigation activity history."""
    with db_tx() as conn:
        visible = _visible_case_ids(conn, ctx)
        if case_id:
            if case_id not in visible and ctx["role"] != "Administrator":
                raise HTTPException(status_code=403, detail="Not authorized for this case's history.")
            target_cases = [case_id]
        else:
            target_cases = visible

        if not target_cases and ctx["role"] != "Administrator":
            return {"history": []}

        if case_id:
            sql = "SELECT * FROM audit_events WHERE case_id = ?"
            params: list[Any] = [case_id]
        elif ctx["role"] == "Administrator":
            sql = "SELECT * FROM audit_events WHERE 1=1"
            params = []
        else:
            ph = ",".join("?" for _ in target_cases)
            sql = f"SELECT * FROM audit_events WHERE (case_id IN ({ph}) OR user_id = ?)"
            params = list(target_cases) + [ctx["user_id"]]

        if action:
            sql += " AND action = ?"
            params.append(action)
        if username:
            sql += " AND username LIKE ?"
            params.append(f"%{username.strip()}%")
        if date_from:
            sql += " AND created_at >= ?"
            params.append(date_from)
        if date_to:
            sql += " AND created_at <= ?"
            params.append(date_to)
        if search:
            like = f"%{search.strip()}%"
            sql += " AND (description LIKE ? OR action LIKE ? OR related_entity_id LIKE ?)"
            params.extend([like, like, like])

        sql += " ORDER BY seq_id DESC LIMIT 300"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        return {"history": rows}
