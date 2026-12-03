"""Authentication, MFA, password reset, registration, and session management routes."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from backend.audit import record_audit_event, record_security_event
from backend.config import COOKIE_SECURE, SESSION_TTL_HOURS
from backend.db import db_tx, utc_now_iso
from backend.deps import client_ip, get_auth_context
from backend.security import (
    check_password_complexity,
    decrypt_text,
    encrypt_text,
    generate_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    login_rate_limiter,
    totp_provisioning_uri,
    verify_password,
    verify_totp,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=200)
    mfa_code: Optional[str] = Field(default=None, max_length=16)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=48, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=8, max_length=200)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=200)


class RequestResetRequest(BaseModel):
    username_or_email: str


class CompleteResetRequest(BaseModel):
    reset_token: str
    new_password: str = Field(..., min_length=8, max_length=200)


class VerifyMfaSetupRequest(BaseModel):
    code: str


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    ui_mode: Optional[str] = Field(default=None, pattern=r"^(beginner|advanced)$")


@router.get("/config")
def auth_public_config() -> dict:
    with db_tx() as conn:
        row = conn.execute(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'registration_enabled'"
        ).fetchone()
        reg_enabled = (row["setting_value"].lower() == "true") if row else False
    return {"registration_enabled": reg_enabled}


@router.post("/register")
def register_user(payload: RegisterRequest, request: Request) -> dict:
    ip = client_ip(request)
    pw_err = check_password_complexity(payload.password)
    if pw_err:
        raise HTTPException(status_code=400, detail=pw_err)

    with db_tx() as conn:
        setting = conn.execute(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'registration_enabled'"
        ).fetchone()
        if not setting or setting["setting_value"].lower() != "true":
            record_security_event(
                conn,
                event_type="REGISTRATION_BLOCKED",
                severity="Low",
                username=payload.username,
                ip_address=ip,
                details="Self-registration attempted while disabled by administrator.",
                outcome="denied",
            )
            raise HTTPException(status_code=403, detail="Self-registration is disabled by the administrator.")

        existing = conn.execute(
            "SELECT user_id FROM users WHERE username = ? OR email = ?",
            (payload.username.strip(), payload.email.strip().lower()),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Username or email already registered.")

        user_id = f"USR-{uuid.uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO users (
                user_id, username, email, full_name, role, password_hash,
                mfa_enabled, ui_mode, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'Investigator', ?, 0, 'beginner', 1, ?, ?)
            """,
            (
                user_id,
                payload.username.strip(),
                payload.email.strip().lower(),
                payload.full_name.strip(),
                hash_password(payload.password),
                now,
                now,
            ),
        )
        record_audit_event(
            conn,
            action="USER_REGISTERED",
            description=f"New investigator account registered: {payload.username.strip()}",
            outcome="success",
            user_id=user_id,
            username=payload.username.strip(),
            related_entity_type="user",
            related_entity_id=user_id,
            ip_address=ip,
        )
        return {"user_id": user_id, "username": payload.username.strip(), "role": "Investigator"}


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict:
    ip = client_ip(request)
    rate_key = f"{ip}:{payload.username.lower().strip()}"
    blocked, retry_after = login_rate_limiter.is_blocked(rate_key)
    if blocked:
        with db_tx() as conn:
            record_security_event(
                conn,
                event_type="LOGIN_RATE_LIMITED",
                severity="Medium",
                username=payload.username,
                ip_address=ip,
                details=f"Rate limit triggered; retry after {retry_after}s",
                outcome="denied",
            )
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
        )

    with db_tx() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (payload.username.strip(),),
        ).fetchone()

        if not user or not user["is_active"] or not verify_password(payload.password, user["password_hash"]):
            login_rate_limiter.record_failure(rate_key)
            record_security_event(
                conn,
                event_type="LOGIN_FAILED",
                severity="Medium",
                user_id=user["user_id"] if user else None,
                username=payload.username,
                ip_address=ip,
                details="Invalid username or password.",
                outcome="failure",
            )
            record_audit_event(
                conn,
                action="LOGIN_FAILED",
                description=f"Failed login attempt for username '{payload.username}'.",
                outcome="failure",
                user_id=user["user_id"] if user else None,
                username=payload.username,
                ip_address=ip,
            )
            raise HTTPException(status_code=401, detail="Invalid username or password.")

        # Verify optional MFA if enabled
        if user["mfa_enabled"]:
            if not payload.mfa_code:
                raise HTTPException(
                    status_code=401,
                    detail="MFA_REQUIRED",
                    headers={"X-MFA-Required": "true"},
                )
            secret = decrypt_text(user["mfa_secret_enc"], purpose="mfa-secrets", aad=user["user_id"].encode("utf-8"))
            if not verify_totp(secret, payload.mfa_code):
                login_rate_limiter.record_failure(rate_key)
                record_security_event(
                    conn,
                    event_type="MFA_FAILED",
                    severity="High",
                    user_id=user["user_id"],
                    username=user["username"],
                    ip_address=ip,
                    details="Invalid TOTP MFA code.",
                    outcome="failure",
                )
                raise HTTPException(status_code=401, detail="Invalid MFA verification code.")

        login_rate_limiter.reset(rate_key)
        raw_token = generate_token(32)
        csrf_token = generate_token(24)
        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
        now_dt = datetime.now(timezone.utc)
        expires_dt = now_dt + timedelta(hours=SESSION_TTL_HOURS)
        now = now_dt.isoformat()

        conn.execute(
            """
            INSERT INTO sessions (
                session_id, token_hash, csrf_token, user_id, ip_address,
                user_agent, created_at, expires_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                hash_token(raw_token),
                csrf_token,
                user["user_id"],
                ip,
                (request.headers.get("user-agent") or "")[:200],
                now,
                expires_dt.isoformat(),
                now,
            ),
        )
        conn.execute(
            "UPDATE users SET last_login_at = ?, updated_at = ? WHERE user_id = ?",
            (now, now, user["user_id"]),
        )
        record_audit_event(
            conn,
            action="USER_LOGIN",
            description=f"User {user['username']} ({user['role']}) logged in.",
            outcome="success",
            user_id=user["user_id"],
            username=user["username"],
            related_entity_type="session",
            related_entity_id=session_id,
            ip_address=ip,
        )
        record_security_event(
            conn,
            event_type="LOGIN_SUCCESS",
            severity="Info",
            user_id=user["user_id"],
            username=user["username"],
            ip_address=ip,
            details=f"Session {session_id} established (MFA={'on' if user['mfa_enabled'] else 'off'}).",
            outcome="success",
        )

    response.set_cookie(
        key="tracex_session",
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        max_age=SESSION_TTL_HOURS * 3600,
        path="/",
    )
    return {
        "session_id": session_id,
        "csrf_token": csrf_token,
        "user": {
            "user_id": user["user_id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "mfa_enabled": bool(user["mfa_enabled"]),
            "ui_mode": user["ui_mode"],
        },
    }


@router.post("/logout")
def logout(request: Request, response: Response, ctx: dict = Depends(get_auth_context)) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE session_id = ?",
            (utc_now_iso(), ctx["session_id"]),
        )
        record_audit_event(
            conn,
            action="USER_LOGOUT",
            description=f"User {ctx['username']} logged out (session {ctx['session_id']}).",
            outcome="success",
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="session",
            related_entity_id=ctx["session_id"],
            ip_address=ip,
        )
    response.delete_cookie("tracex_session", path="/")
    return {"status": "logged_out"}


@router.get("/me")
def me(ctx: dict = Depends(get_auth_context)) -> dict:
    return {
        "session_id": ctx["session_id"],
        "csrf_token": ctx["csrf_token"],
        "user": {
            "user_id": ctx["user_id"],
            "username": ctx["username"],
            "email": ctx["email"],
            "full_name": ctx["full_name"],
            "role": ctx["role"],
            "mfa_enabled": bool(ctx["mfa_enabled"]),
            "ui_mode": ctx["ui_mode"],
        },
    }


@router.patch("/profile")
def update_profile(payload: ProfileUpdateRequest, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        updates = []
        params = []
        if payload.full_name is not None:
            updates.append("full_name = ?")
            params.append(payload.full_name.strip())
        if payload.ui_mode is not None:
            updates.append("ui_mode = ?")
            params.append(payload.ui_mode)
        if updates:
            updates.append("updated_at = ?")
            params.append(utc_now_iso())
            params.append(ctx["user_id"])
            conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE user_id = ?", params)
            record_audit_event(
                conn,
                action="PROFILE_UPDATED",
                description=f"User {ctx['username']} updated profile/preferences.",
                outcome="success",
                user_id=ctx["user_id"],
                username=ctx["username"],
                ip_address=client_ip(request),
            )
        row = conn.execute(
            "SELECT user_id, username, email, full_name, role, mfa_enabled, ui_mode FROM users WHERE user_id = ?",
            (ctx["user_id"],),
        ).fetchone()
        return {"user": dict(row)}


@router.post("/change-password")
def change_password(payload: ChangePasswordRequest, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    pw_err = check_password_complexity(payload.new_password)
    if pw_err:
        raise HTTPException(status_code=400, detail=pw_err)
    ip = client_ip(request)
    with db_tx() as conn:
        user = conn.execute("SELECT password_hash FROM users WHERE user_id = ?", (ctx["user_id"],)).fetchone()
        if not verify_password(payload.current_password, user["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect.")
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
            (hash_password(payload.new_password), utc_now_iso(), ctx["user_id"]),
        )
        # Revoke other active sessions on password change
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND session_id != ? AND revoked_at IS NULL",
            (utc_now_iso(), ctx["user_id"], ctx["session_id"]),
        )
        record_audit_event(
            conn,
            action="PASSWORD_CHANGED",
            description=f"User {ctx['username']} changed password and revoked other sessions.",
            outcome="success",
            user_id=ctx["user_id"],
            username=ctx["username"],
            ip_address=ip,
        )
        return {"status": "password_updated"}


@router.post("/password-reset/request")
def request_password_reset(payload: RequestResetRequest, request: Request) -> dict:
    """Issue a time-limited reset token (returned in local MVP response when no SMTP configured; hashed in DB)."""
    ip = client_ip(request)
    with db_tx() as conn:
        user = conn.execute(
            "SELECT user_id, username, email FROM users WHERE username = ? OR email = ?",
            (payload.username_or_email.strip(), payload.username_or_email.strip().lower()),
        ).fetchone()
        if not user:
            return {"status": "accepted", "message": "If the account exists, a reset token has been generated."}
        raw_reset = generate_token(24)
        now_dt = datetime.now(timezone.utc)
        conn.execute(
            """
            INSERT INTO password_reset_tokens (reset_id, user_id, token_hash, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                f"RST-{uuid.uuid4().hex[:10].upper()}",
                user["user_id"],
                hash_token(raw_reset),
                now_dt.isoformat(),
                (now_dt + timedelta(minutes=20)).isoformat(),
            ),
        )
        record_security_event(
            conn,
            event_type="PASSWORD_RESET_REQUESTED",
            severity="Medium",
            user_id=user["user_id"],
            username=user["username"],
            ip_address=ip,
            details="Password reset token generated (20 min expiry).",
            outcome="success",
        )
        # In an offline/local hackathon MVP without SMTP server, return token explicitly in dev notice
        return {
            "status": "accepted",
            "message": "Reset token generated (20-minute expiry). In production this is delivered via out-of-band email.",
            "dev_reset_token": raw_reset,
        }


@router.post("/password-reset/complete")
def complete_password_reset(payload: CompleteResetRequest, request: Request) -> dict:
    pw_err = check_password_complexity(payload.new_password)
    if pw_err:
        raise HTTPException(status_code=400, detail=pw_err)
    ip = client_ip(request)
    with db_tx() as conn:
        row = conn.execute(
            "SELECT * FROM password_reset_tokens WHERE token_hash = ? AND used_at IS NULL",
            (hash_token(payload.reset_token.strip()),),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="Invalid or already used reset token.")
        if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="Reset token has expired.")
        now = utc_now_iso()
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
            (hash_password(payload.new_password), now, row["user_id"]),
        )
        conn.execute("UPDATE password_reset_tokens SET used_at = ? WHERE reset_id = ?", (now, row["reset_id"]))
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now, row["user_id"]))
        record_security_event(
            conn,
            event_type="PASSWORD_RESET_COMPLETED",
            severity="Medium",
            user_id=row["user_id"],
            ip_address=ip,
            details="Password reset completed and active sessions revoked.",
            outcome="success",
        )
        return {"status": "password_reset_complete"}


@router.post("/mfa/setup")
def mfa_setup(ctx: dict = Depends(get_auth_context)) -> dict:
    secret = generate_totp_secret()
    enc_secret = encrypt_text(secret, purpose="mfa-secrets", aad=ctx["user_id"].encode("utf-8"))
    with db_tx() as conn:
        conn.execute(
            "UPDATE users SET mfa_secret_enc = ?, updated_at = ? WHERE user_id = ?",
            (enc_secret, utc_now_iso(), ctx["user_id"]),
        )
    return {
        "secret": secret,
        "provisioning_uri": totp_provisioning_uri(secret, ctx["username"]),
        "note": "Verify a 6-digit TOTP code via /api/auth/mfa/enable to activate MFA.",
    }


@router.post("/mfa/enable")
def mfa_enable(payload: VerifyMfaSetupRequest, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        user = conn.execute("SELECT mfa_secret_enc FROM users WHERE user_id = ?", (ctx["user_id"],)).fetchone()
        if not user or not user["mfa_secret_enc"]:
            raise HTTPException(status_code=400, detail="Run MFA setup before enabling.")
        secret = decrypt_text(user["mfa_secret_enc"], purpose="mfa-secrets", aad=ctx["user_id"].encode("utf-8"))
        if not verify_totp(secret, payload.code):
            raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code.")
        conn.execute("UPDATE users SET mfa_enabled = 1, updated_at = ? WHERE user_id = ?", (utc_now_iso(), ctx["user_id"]))
        record_audit_event(
            conn,
            action="MFA_ENABLED",
            description=f"User {ctx['username']} enabled TOTP MFA.",
            outcome="success",
            user_id=ctx["user_id"],
            username=ctx["username"],
            ip_address=client_ip(request),
        )
        return {"mfa_enabled": True}


@router.post("/mfa/disable")
def mfa_disable(request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        conn.execute(
            "UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL, updated_at = ? WHERE user_id = ?",
            (utc_now_iso(), ctx["user_id"]),
        )
        record_audit_event(
            conn,
            action="MFA_DISABLED",
            description=f"User {ctx['username']} disabled TOTP MFA.",
            outcome="success",
            user_id=ctx["user_id"],
            username=ctx["username"],
            ip_address=client_ip(request),
        )
        return {"mfa_enabled": False}


@router.get("/sessions")
def list_my_sessions(ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        rows = conn.execute(
            """
            SELECT session_id, ip_address, user_agent, created_at, expires_at, last_seen_at, revoked_at
            FROM sessions WHERE user_id = ? ORDER BY created_at DESC
            """,
            (ctx["user_id"],),
        ).fetchall()
        return {"sessions": [dict(r) for r in rows], "current_session_id": ctx["session_id"]}


@router.post("/sessions/{session_id}/revoke")
def revoke_session(session_id: str, request: Request, ctx: dict = Depends(get_auth_context)) -> dict:
    with db_tx() as conn:
        row = conn.execute("SELECT user_id FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Session not found.")
        if row["user_id"] != ctx["user_id"] and ctx["role"] != "Administrator":
            raise HTTPException(status_code=403, detail="Cannot revoke another user's session.")
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE session_id = ?", (utc_now_iso(), session_id))
        record_audit_event(
            conn,
            action="SESSION_REVOKED",
            description=f"Session {session_id} revoked by {ctx['username']}.",
            outcome="success",
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="session",
            related_entity_id=session_id,
            ip_address=client_ip(request),
        )
        return {"status": "revoked", "session_id": session_id}
