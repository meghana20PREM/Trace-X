"""Append-only hash-chained audit trail and security event logging for TRACE-X."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from typing import Optional

from backend.db import utc_now_iso


def _compute_event_hash(
    activity_id: str,
    case_id: Optional[str],
    user_id: Optional[str],
    username: str,
    action: str,
    related_entity_type: str,
    related_entity_id: str,
    description: str,
    outcome: str,
    ip_address: str,
    created_at: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "activity_id": activity_id,
            "case_id": case_id,
            "user_id": user_id,
            "username": username,
            "action": action,
            "related_entity_type": related_entity_type,
            "related_entity_id": related_entity_id,
            "description": description,
            "outcome": outcome,
            "ip_address": ip_address,
            "created_at": created_at,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    action: str,
    description: str,
    outcome: str = "success",
    case_id: Optional[str] = None,
    user_id: Optional[str] = None,
    username: str = "system",
    related_entity_type: str = "",
    related_entity_id: str = "",
    ip_address: str = "127.0.0.1",
) -> str:
    """Append an immutable hash-chained audit event inside an open DB transaction."""
    activity_id = f"ACT-{uuid.uuid4().hex[:12].upper()}"
    created_at = utc_now_iso()
    last = conn.execute(
        "SELECT event_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["event_hash"] if last else ("0" * 64)
    event_hash = _compute_event_hash(
        activity_id=activity_id,
        case_id=case_id,
        user_id=user_id,
        username=username,
        action=action,
        related_entity_type=related_entity_type,
        related_entity_id=related_entity_id,
        description=description,
        outcome=outcome,
        ip_address=ip_address,
        created_at=created_at,
        prev_hash=prev_hash,
    )
    conn.execute(
        """
        INSERT INTO audit_events (
            activity_id, case_id, user_id, username, action,
            related_entity_type, related_entity_id, description,
            outcome, ip_address, created_at, prev_hash, event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            activity_id,
            case_id,
            user_id,
            username,
            action,
            related_entity_type,
            related_entity_id,
            description,
            outcome,
            ip_address,
            created_at,
            prev_hash,
            event_hash,
        ),
    )
    return activity_id


def record_security_event(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    severity: str,
    details: str,
    outcome: str,
    user_id: Optional[str] = None,
    username: str = "",
    case_id: Optional[str] = None,
    ip_address: str = "127.0.0.1",
) -> str:
    sec_event_id = f"SEC-{uuid.uuid4().hex[:12].upper()}"
    conn.execute(
        """
        INSERT INTO security_events (
            sec_event_id, event_type, severity, user_id, username,
            case_id, ip_address, details, outcome, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sec_event_id,
            event_type,
            severity,
            user_id,
            username,
            case_id,
            ip_address,
            details,
            outcome,
            utc_now_iso(),
        ),
    )
    return sec_event_id


def verify_audit_chain(conn: sqlite3.Connection) -> dict:
    """Verify the cryptographic hash chain of every audit_events row."""
    rows = conn.execute(
        "SELECT * FROM audit_events ORDER BY seq_id ASC"
    ).fetchall()
    expected_prev = "0" * 64
    checked = 0
    for row in rows:
        checked += 1
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "checked_events": checked,
                "broken_at_activity_id": row["activity_id"],
                "reason": "prev_hash chain mismatch",
            }
        recomputed = _compute_event_hash(
            activity_id=row["activity_id"],
            case_id=row["case_id"],
            user_id=row["user_id"],
            username=row["username"],
            action=row["action"],
            related_entity_type=row["related_entity_type"],
            related_entity_id=row["related_entity_id"],
            description=row["description"],
            outcome=row["outcome"],
            ip_address=row["ip_address"],
            created_at=row["created_at"],
            prev_hash=row["prev_hash"],
        )
        if recomputed != row["event_hash"]:
            return {
                "valid": False,
                "checked_events": checked,
                "broken_at_activity_id": row["activity_id"],
                "reason": "event_hash tamper detected",
            }
        expected_prev = row["event_hash"]
    return {
        "valid": True,
        "checked_events": checked,
        "head_hash": expected_prev,
        "verified_at": utc_now_iso(),
    }
