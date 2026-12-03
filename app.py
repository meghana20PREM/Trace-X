"""TRACE-X FastAPI application entrypoint, middleware, and startup initialization."""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.analysis_routes import router as analysis_router
from backend.audit import record_audit_event
from backend.auth_routes import router as auth_router
from backend.case_routes import router as case_router
from backend.config import APP_NAME, APP_VERSION, FRONTEND_DIR, ensure_directories
from backend.db import db_tx, run_migrations, utc_now_iso
from backend.evidence_routes import router as evidence_router
from backend.ioc_engine import seed_ioc_dataset
from backend.report_routes import router as report_router
from backend.security import hash_password
from backend.security_routes import router as security_router


def seed_synthetic_demo_users() -> None:
    """Create synthetic demo user accounts if they do not yet exist."""
    demo_accounts = [
        ("USR-DEMO-ADMIN", "admin", "admin@tracex.local", "Elena Vance (Demo Admin)", "Administrator", "TraceX!Admin2026"),
        ("USR-DEMO-SENIOR", "lead.investigator", "lead@tracex.local", "Marcus Cole (Demo Senior)", "Senior Investigator", "TraceX!Senior2026"),
        ("USR-DEMO-INV", "investigator", "investigator@tracex.local", "Aria Patel (Demo Investigator)", "Investigator", "TraceX!Invest2026"),
        ("USR-DEMO-VIEW", "viewer", "viewer@tracex.local", "Devon Brooks (Demo Viewer)", "Viewer", "TraceX!Viewer2026"),
    ]
    now = utc_now_iso()
    with db_tx() as conn:
        for uid, uname, email, full_name, role, pw in demo_accounts:
            existing = conn.execute("SELECT user_id FROM users WHERE username = ?", (uname,)).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO users (
                        user_id, username, email, full_name, role, password_hash,
                        mfa_enabled, ui_mode, is_active, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, 'beginner', 1, ?, ?)
                    """,
                    (uid, uname, email, full_name, role, hash_password(pw), now, now),
                )
        seed_ioc_dataset(conn)
        # Ensure at least one initial audit record exists on fresh DB
        cnt = conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()["c"]
        if cnt == 0:
            record_audit_event(
                conn,
                action="PLATFORM_INITIALIZED",
                description=f"{APP_NAME} v{APP_VERSION} initialized with synthetic demo accounts and synthetic IOC dataset.",
                outcome="success",
                username="system",
            )


def init_platform() -> None:
    ensure_directories()
    run_migrations()
    seed_synthetic_demo_users()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_platform()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="TRACE-X AI-Powered Digital Forensic Investigation and Case Management Platform",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    try:
        response = await call_next(request)
    except Exception:
        # Secure error handling: do not leak stack traces or internal paths to HTTP clients
        return JSONResponse(status_code=500, content={"detail": "Internal server error occurred."})

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';"
    )
    return response


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "app": APP_NAME, "version": APP_VERSION}


app.include_router(auth_router)
app.include_router(case_router)
app.include_router(evidence_router)
app.include_router(analysis_router)
app.include_router(report_router)
app.include_router(security_router)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        return JSONResponse(status_code=404, content={"detail": "API endpoint not found."})
    index_file = FRONTEND_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return JSONResponse(status_code=404, content={"detail": "Frontend assets not found."})
