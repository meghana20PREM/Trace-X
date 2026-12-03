"""Shared authentication, CSRF, RBAC, and case-level authorization dependencies."""
from __future__ import annotations

import hmac
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import Cookie, Header, HTTPException, Request

from backend.audit import record_audit_event, record_security_event
from backend.db import db_tx, get_connection, utc_now_iso
from backend.security import hash_token

ROLE_LEVELS = {
    "Viewer": 25,
    "Investigator": 50,
    "Senior Investigator": 75,
    "Administrator": 100,
}


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "127.0.0.1")[:64]


def _extract_raw_token(
    tracex_session: Optional[str] = None,
    authorization: Optional[str] = None,
) -> tuple[Optional[str], bool]:
    """Return (raw_token, from_cookie)."""
    if tracex_session:
        return tracex_session, True
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip(), False
    return None, False


def get_auth_context(
    request: Request,
    tracex_session: Optional[str] = Cookie(default=None),
    authorization: Optional[str] = Header(default=None),
    x_csrf_token: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    raw_token, from_cookie = _extract_raw_token(tracex_session, authorization)
    if not raw_token:
        raise HTTPException(status_code=401, detail="Authentication required.")

    token_h = hash_token(raw_token)
    with db_tx() as conn:
        row = conn.execute(
            """
            SELECT s.*, u.username, u.email, u.full_name, u.role, u.mfa_enabled, u.ui_mode, u.is_active
            FROM sessions s
            JOIN users u ON u.user_id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_h,),
        ).fetchone()

        if not row or row["revoked_at"] is not None or not row["is_active"]:
            raise HTTPException(status_code=401, detail="Session is invalid or revoked.")

        expires_dt = datetime.fromisoformat(row["expires_at"])
        if expires_dt <= datetime.now(timezone.utc):
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE session_id = ?",
                (utc_now_iso(), row["session_id"]),
            )
            raise HTTPException(status_code=401, detail="Session expired. Please log in again.")

        if from_cookie and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not x_csrf_token or not hmac.compare_digest(x_csrf_token, row["csrf_token"]):
                record_security_event(
                    conn,
                    event_type="CSRF_VALIDATION_FAILED",
                    severity="High",
                    user_id=row["user_id"],
                    username=row["username"],
                    ip_address=client_ip(request),
                    details=f"Missing or invalid CSRF token on {request.method} {request.url.path}",
                    outcome="denied",
                )
                raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")

        conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE session_id = ?",
            (utc_now_iso(), row["session_id"]),
        )
        return dict(row)


def require_min_role(ctx: dict[str, Any], min_role: str) -> None:
    user_lvl = ROLE_LEVELS.get(ctx["role"], 0)
    req_lvl = ROLE_LEVELS.get(min_role, 100)
    if user_lvl < req_lvl:
        raise HTTPException(status_code=403, detail=f"Requires {min_role} role or higher.")


def verify_case_access(
    conn: sqlite3.Connection,
    ctx: dict[str, Any],
    case_id: str,
    *,
    min_case_role: str = "Viewer",
    require_unlock: bool = True,
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Enforce backend case-level RBAC and optional additional case password unlock."""
    case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if not case_row:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")

    effective_role: Optional[str] = None
    if ctx["role"] == "Administrator":
        effective_role = "Administrator"
    else:
        perm = conn.execute(
            """
            SELECT case_role FROM case_permissions
            WHERE case_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (case_id, ctx["user_id"]),
        ).fetchone()
        if perm:
            effective_role = perm["case_role"]

    if not effective_role or ROLE_LEVELS.get(effective_role, 0) < ROLE_LEVELS.get(min_case_role, 100):
        record_audit_event(
            conn,
            action="CASE_ACCESS_DENIED",
            description=f"User {ctx['username']} denied {min_case_role} access to {case_id}.",
            outcome="denied",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="case",
            related_entity_id=case_id,
            ip_address=ip_address,
        )
        record_security_event(
            conn,
            event_type="UNAUTHORIZED_CASE_ACCESS",
            severity="High",
            user_id=ctx["user_id"],
            username=ctx["username"],
            case_id=case_id,
            ip_address=ip_address,
            details=f"Denied {min_case_role} access to case {case_id}",
            outcome="denied",
        )
        conn.commit()
        raise HTTPException(status_code=403, detail="You do not have permission for this case action.")

    if require_unlock and case_row["is_password_protected"]:
        unlock = conn.execute(
            """
            SELECT expires_at FROM session_case_unlocks
            WHERE session_id = ? AND case_id = ?
            """,
            (ctx["session_id"], case_id),
        ).fetchone()
        unlocked = False
        if unlock:
            if datetime.fromisoformat(unlock["expires_at"]) > datetime.now(timezone.utc):
                unlocked = True
            else:
                conn.execute(
                    "DELETE FROM session_case_unlocks WHERE session_id = ? AND case_id = ?",
                    (ctx["session_id"], case_id),
                )
        if not unlocked:
            raise HTTPException(
                status_code=423,
                detail="This sensitive case is protected by an additional case password. Unlock it first.",
            )

    case_dict = dict(case_row)
    case_dict["effective_case_role"] = effective_role
    return case_dict
