"""Forensic evidence upload, SHA-256 verification, read-only preview, and artifact inspection routes."""
from __future__ import annotations

import os
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from backend.audit import record_audit_event, record_security_event
from backend.config import EVIDENCE_VAULT_DIR, PARSER_VERSION, ensure_directories
from backend.db import db_tx, utc_now_iso
from backend.deps import client_ip, get_auth_context, verify_case_access
from backend.parsers import SUPPORTED_EXTENSIONS, validate_upload_input
from backend.security import (
    decrypt_bytes,
    encrypt_bytes,
    safe_join_vault,
    sanitize_filename,
    sha256_bytes,
)

router = APIRouter(prefix="/api", tags=["evidence"])


@router.get("/evidence/supported-formats")
def supported_formats() -> dict:
    return {
        "supported_extensions": sorted(SUPPORTED_EXTENSIONS),
        "notes": "Executables, shell scripts, and unsafe archives (.exe, .zip, .bat, .ps1, .sh, etc.) are rejected.",
    }


@router.post("/cases/{case_id}/evidence")
async def upload_evidence(
    case_id: str,
    request: Request,
    file: UploadFile = File(...),
    source: str = Form(default="Investigator Upload"),
    notes: str = Form(default=""),
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    raw_name = file.filename or ""
    content = await file.read()

    try:
        safe_name = sanitize_filename(raw_name)
        _, prelim_type = validate_upload_input(safe_name, content)
    except ValueError as exc:
        with db_tx() as conn:
            record_security_event(
                conn,
                event_type="EVIDENCE_UPLOAD_REJECTED",
                severity="Medium",
                user_id=ctx["user_id"],
                username=ctx["username"],
                case_id=case_id,
                ip_address=ip,
                details=f"Rejected upload '{raw_name}': {exc}",
                outcome="denied",
            )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    ensure_directories()
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        digest = sha256_bytes(content)
        rel_path = f"{case_id}_{ev_id}_{safe_name}.enc"
        vault_path = safe_join_vault(EVIDENCE_VAULT_DIR, rel_path)
        enc_blob = encrypt_bytes(
            content,
            purpose="evidence-at-rest",
            aad=f"{case_id}:{ev_id}".encode("utf-8"),
        )
        vault_path.write_bytes(enc_blob)
        try:
            os.chmod(vault_path, 0o444)
        except OSError:
            pass

        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO evidence (
                evidence_id, case_id, original_filename, safe_filename, file_size,
                file_type, detected_format, source, uploaded_by, uploaded_at,
                sha256_hash, parser_version, integrity_status, analysis_status,
                vault_rel_path, is_encrypted, notes
            ) VALUES (?, ?, ?, ?, ?, ?, 'pending_parse', ?, ?, ?, ?, ?, 'verified', 'pending', ?, 1, ?)
            """,
            (
                ev_id,
                case_id,
                raw_name,
                safe_name,
                len(content),
                prelim_type,
                source.strip(),
                ctx["user_id"],
                now,
                digest,
                PARSER_VERSION,
                rel_path,
                notes.strip(),
            ),
        )
        conn.execute(
            """
            INSERT INTO evidence_hashes (
                hash_id, evidence_id, case_id, sha256_hash, verification_type,
                verified_ok, verified_by, verified_at, details
            ) VALUES (?, ?, ?, ?, 'initial_ingest', 1, ?, ?, ?)
            """,
            (
                f"HASH-{uuid.uuid4().hex[:10].upper()}",
                ev_id,
                case_id,
                digest,
                ctx["user_id"],
                now,
                f"Initial SHA-256 computed on ingest; encrypted read-only vault copy stored ({rel_path}).",
            ),
        )
        conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))
        record_audit_event(
            conn,
            action="EVIDENCE_UPLOADED",
            description=f"Uploaded evidence {ev_id} ({raw_name}, {len(content)} bytes, SHA-256={digest}).",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="evidence",
            related_entity_id=ev_id,
            ip_address=ip,
        )
        row = conn.execute("SELECT * FROM evidence WHERE evidence_id = ?", (ev_id,)).fetchone()
        return {"evidence": dict(row)}


@router.get("/cases/{case_id}/evidence")
def list_case_evidence(case_id: str, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        items = [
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
        hashes = [
            dict(r)
            for r in conn.execute(
                """
                SELECT eh.*, u.username AS verified_by_username
                FROM evidence_hashes eh JOIN users u ON u.user_id = eh.verified_by
                WHERE eh.case_id = ? ORDER BY eh.verified_at DESC
                """,
                (case_id,),
            ).fetchall()
        ]
        return {"evidence": items, "chain_of_custody": hashes}


@router.post("/cases/{case_id}/evidence/{evidence_id}/verify")
def verify_evidence_integrity(
    case_id: str,
    evidence_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=ip)
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ? AND case_id = ?", (evidence_id, case_id)
        ).fetchone()
        if not ev:
            raise HTTPException(status_code=404, detail="Evidence item not found.")

        vault_path = safe_join_vault(EVIDENCE_VAULT_DIR, ev["vault_rel_path"])
        if not vault_path.exists():
            raise HTTPException(status_code=404, detail="Encrypted vault file not found.")

        enc_blob = vault_path.read_bytes()
        raw_bytes = decrypt_bytes(
            enc_blob,
            purpose="evidence-at-rest",
            aad=f"{case_id}:{evidence_id}".encode("utf-8"),
        )
        recalculated = sha256_bytes(raw_bytes)
        verified_ok = recalculated == ev["sha256_hash"]
        now = utc_now_iso()
        status_str = "verified" if verified_ok else "tamper_mismatch"
        conn.execute(
            "UPDATE evidence SET integrity_status = ? WHERE evidence_id = ?",
            (status_str, evidence_id),
        )
        conn.execute(
            """
            INSERT INTO evidence_hashes (
                hash_id, evidence_id, case_id, sha256_hash, verification_type,
                verified_ok, verified_by, verified_at, details
            ) VALUES (?, ?, ?, ?, 'manual_reverify', ?, ?, ?, ?)
            """,
            (
                f"HASH-{uuid.uuid4().hex[:10].upper()}",
                evidence_id,
                case_id,
                recalculated,
                1 if verified_ok else 0,
                ctx["user_id"],
                now,
                "Manual integrity verification matched original SHA-256."
                if verified_ok
                else "ALERT: Hash mismatch against original ingest SHA-256!",
            ),
        )
        record_audit_event(
            conn,
            action="EVIDENCE_HASH_VERIFIED",
            description=f"Verified SHA-256 for {evidence_id} ({ev['original_filename']}): match={verified_ok}.",
            outcome="success" if verified_ok else "failure",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="evidence",
            related_entity_id=evidence_id,
            ip_address=ip,
        )
        return {
            "evidence_id": evidence_id,
            "expected_sha256": ev["sha256_hash"],
            "recalculated_sha256": recalculated,
            "verified_ok": verified_ok,
            "integrity_status": status_str,
            "read_only_vault_preserved": True,
            "verified_at": now,
        }


@router.get("/cases/{case_id}/evidence/{evidence_id}/artifacts")
def list_evidence_artifacts(
    case_id: str,
    evidence_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM artifacts WHERE case_id = ? AND evidence_id = ? ORDER BY created_at ASC",
                (case_id, evidence_id),
            ).fetchall()
        ]
        return {"artifacts": rows}


@router.get("/cases/{case_id}/evidence/{evidence_id}/preview")
def preview_evidence_readonly(
    case_id: str,
    evidence_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=ip)
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ? AND case_id = ?", (evidence_id, case_id)
        ).fetchone()
        if not ev:
            raise HTTPException(status_code=404, detail="Evidence item not found.")

        vault_path = safe_join_vault(EVIDENCE_VAULT_DIR, ev["vault_rel_path"])
        enc_blob = vault_path.read_bytes()
        raw_bytes = decrypt_bytes(
            enc_blob,
            purpose="evidence-at-rest",
            aad=f"{case_id}:{evidence_id}".encode("utf-8"),
        )
        record_security_event(
            conn,
            event_type="EVIDENCE_ACCESSED",
            severity="Info",
            user_id=ctx["user_id"],
            username=ctx["username"],
            case_id=case_id,
            ip_address=ip,
            details=f"Read-only preview opened for {evidence_id} ({ev['original_filename']}).",
            outcome="success",
        )
        if ev["file_type"] in {"raw_forensic_image", "screenshot_image", "document"} and not ev["original_filename"].lower().endswith(".md"):
            return {
                "evidence_id": evidence_id,
                "preview_mode": "binary_metadata",
                "preview_text": f"Binary / media evidence ({ev['file_size']} bytes). SHA-256: {ev['sha256_hash']}. Hex prefix: {raw_bytes[:32].hex()}",
            }
        text_preview = raw_bytes[:12000].decode("utf-8", errors="replace")
        return {
            "evidence_id": evidence_id,
            "preview_mode": "text_readonly",
            "truncated": len(raw_bytes) > 12000,
            "preview_text": text_preview,
        }
