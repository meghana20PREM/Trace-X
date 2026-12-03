"""AI Investigation Workflow, status polling, AI Q&A chat, specialist modules, and run comparison routes."""
from __future__ import annotations

import json
import uuid
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from backend.ai_orchestrator import (
    SPECIALIST_MODULES,
    answer_case_question,
    answer_platform_or_case_guidance,
    compute_guided_next_steps,
    get_ai_engine_status,
)
from backend.analysis_engine import create_analysis_run_record, execute_investigation_workflow
from backend.audit import record_audit_event
from backend.db import db_tx, utc_now_iso
from backend.deps import client_ip, get_auth_context, verify_case_access

router = APIRouter(prefix="/api", tags=["analysis"])


class StartInvestigationRequest(BaseModel):
    run_mode: str = Field(default="full", pattern=r"^(full|incremental)$")
    run_async: bool = Field(default=True)


class AskAiRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)
    ai_session_id: Optional[str] = None


class GuideAskRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)
    case_id: Optional[str] = None
    current_view: str = Field(default="dashboard", max_length=40)


def _check_optional_case_for_guide(conn, ctx: dict, case_id: Optional[str], ip: str) -> tuple[Optional[str], bool]:
    if not case_id:
        return None, True
    try:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=ip)
        return case_id, True
    except HTTPException as exc:
        if exc.status_code == 423:
            return case_id, False
        return None, True


@router.get("/ai/next-steps")
def get_guided_next_steps(
    request: Request,
    case_id: Optional[str] = Query(default=None),
    current_view: str = Query(default="dashboard"),
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        scoped_cid, unlocked = _check_optional_case_for_guide(conn, ctx, case_id, ip)
        return compute_guided_next_steps(
            conn,
            user_id=ctx["user_id"],
            role=ctx["role"],
            case_id=scoped_cid,
            current_view=current_view,
            case_unlocked=unlocked,
        )


@router.post("/ai/guide")
def ask_ai_guide(
    payload: GuideAskRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        scoped_cid, unlocked = _check_optional_case_for_guide(conn, ctx, payload.case_id, ip)
        return answer_platform_or_case_guidance(
            conn,
            user_id=ctx["user_id"],
            role=ctx["role"],
            question=payload.question.strip(),
            case_id=scoped_cid,
            current_view=payload.current_view,
            case_unlocked=unlocked,
        )


@router.get("/ai/status")
def ai_status(ctx: dict = Depends(get_auth_context)) -> dict:
    return {
        "engine": get_ai_engine_status(),
        "specialist_modules": SPECIALIST_MODULES,
    }


@router.post("/cases/{case_id}/investigate")
def start_ai_investigation(
    case_id: str,
    payload: StartInvestigationRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Investigator", require_unlock=True, ip_address=ip)
        run_id, analysis_ver = create_analysis_run_record(
            conn, case_id=case_id, run_mode=payload.run_mode, user_id=ctx["user_id"]
        )
        record_audit_event(
            conn,
            action="AI_INVESTIGATION_STARTED",
            description=f"Started AI Investigation v{analysis_ver} ({payload.run_mode}) on {case_id}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="analysis_run",
            related_entity_id=run_id,
            ip_address=ip,
        )

    if payload.run_async:
        background_tasks.add_task(
            execute_investigation_workflow,
            run_id=run_id,
            case_id=case_id,
            analysis_version=analysis_ver,
            run_mode=payload.run_mode,
            user_id=ctx["user_id"],
            username=ctx["username"],
            ip_address=ip,
        )
        return {
            "run_id": run_id,
            "analysis_version": analysis_ver,
            "status": "queued",
        }

    summary = execute_investigation_workflow(
        run_id=run_id,
        case_id=case_id,
        analysis_version=analysis_ver,
        run_mode=payload.run_mode,
        user_id=ctx["user_id"],
        username=ctx["username"],
        ip_address=ip,
    )
    return {
        "run_id": run_id,
        "analysis_version": analysis_ver,
        "status": "completed",
        "summary": summary,
    }


@router.get("/cases/{case_id}/runs/{run_id}")
def get_analysis_run(
    case_id: str,
    run_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        row = conn.execute(
            "SELECT * FROM analysis_runs WHERE run_id = ? AND case_id = ?", (run_id, case_id)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Analysis run not found.")
        return {"run": dict(row)}


@router.get("/cases/{case_id}/runs/compare/latest")
def compare_latest_runs(
    case_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        runs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM analysis_runs WHERE case_id = ? AND status = 'completed' ORDER BY analysis_version DESC",
                (case_id,),
            ).fetchall()
        ]
        if not runs:
            return {"comparison_available": False, "reason": "No completed analysis runs yet."}
        latest = runs[0]
        prev = runs[1] if len(runs) > 1 else None
        latest_findings = [
            dict(r)
            for r in conn.execute(
                "SELECT finding_id, title, finding_category, priority_band, priority_score, evidence_id, related_finding_id FROM findings WHERE case_id = ? AND analysis_version = ?",
                (case_id, latest["analysis_version"]),
            ).fetchall()
        ]
        prev_findings = (
            [
                dict(r)
                for r in conn.execute(
                    "SELECT finding_id, title, finding_category, priority_band, priority_score, evidence_id FROM findings WHERE case_id = ? AND analysis_version = ?",
                    (case_id, prev["analysis_version"]),
                ).fetchall()
            ]
            if prev
            else []
        )
        return {
            "comparison_available": True,
            "latest_run": latest,
            "previous_run": prev,
            "latest_findings": latest_findings,
            "previous_findings": prev_findings,
        }


@router.get("/cases/{case_id}/ai/messages")
def get_ai_messages(
    case_id: str,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=client_ip(request))
        msgs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ai_messages WHERE case_id = ? ORDER BY created_at ASC", (case_id,)
            ).fetchall()
        ]
        sessions = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ai_sessions WHERE case_id = ? ORDER BY updated_at DESC", (case_id,)
            ).fetchall()
        ]
        return {"sessions": sessions, "messages": msgs}


@router.post("/cases/{case_id}/ai/ask")
def ask_ai_investigator(
    case_id: str,
    payload: AskAiRequest,
    request: Request,
    ctx: dict = Depends(get_auth_context),
) -> dict:
    ip = client_ip(request)
    with db_tx() as conn:
        verify_case_access(conn, ctx, case_id, min_case_role="Viewer", require_unlock=True, ip_address=ip)
        now = utc_now_iso()
        session_id = payload.ai_session_id
        if session_id:
            s_row = conn.execute(
                "SELECT ai_session_id FROM ai_sessions WHERE ai_session_id = ? AND case_id = ?",
                (session_id, case_id),
            ).fetchone()
            if not s_row:
                session_id = None
        if not session_id:
            existing = conn.execute(
                "SELECT ai_session_id FROM ai_sessions WHERE case_id = ? AND user_id = ? ORDER BY updated_at DESC LIMIT 1",
                (case_id, ctx["user_id"]),
            ).fetchone()
            if existing:
                session_id = existing["ai_session_id"]
            else:
                session_id = f"AIS-{uuid.uuid4().hex[:10].upper()}"
                conn.execute(
                    """
                    INSERT INTO ai_sessions (ai_session_id, case_id, user_id, title, mode, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'local-grounded', ?, ?)
                    """,
                    (session_id, case_id, ctx["user_id"], f"Investigation Session ({case_id})", now, now),
                )

        user_msg_id = f"AIM-{uuid.uuid4().hex[:10].upper()}"
        conn.execute(
            """
            INSERT INTO ai_messages (message_id, ai_session_id, case_id, role, specialist_module, content, created_at)
            VALUES (?, ?, ?, 'user', 'Investigator', ?, ?)
            """,
            (user_msg_id, session_id, case_id, payload.question.strip(), now),
        )

        reply = answer_case_question(conn, case_id, payload.question.strip())
        ast_msg_id = f"AIM-{uuid.uuid4().hex[:10].upper()}"
        ast_now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO ai_messages (
                message_id, ai_session_id, case_id, role, specialist_module,
                content, citations_json, distinction_tags_json, created_at
            ) VALUES (?, ?, ?, 'assistant', ?, ?, ?, ?, ?)
            """,
            (
                ast_msg_id,
                session_id,
                case_id,
                reply["specialist_module"],
                reply["content"],
                json.dumps(reply["citations"]),
                json.dumps(reply["distinction_tags"]),
                ast_now,
            ),
        )
        conn.execute("UPDATE ai_sessions SET updated_at = ? WHERE ai_session_id = ?", (ast_now, session_id))
        record_audit_event(
            conn,
            action="AI_QUESTION_ASKED",
            description=f"Investigator queried AI ({reply['specialist_module']}) on {case_id}.",
            outcome="success",
            case_id=case_id,
            user_id=ctx["user_id"],
            username=ctx["username"],
            related_entity_type="ai_session",
            related_entity_id=session_id,
            ip_address=ip,
        )
        return {
            "ai_session_id": session_id,
            "reply": {
                "message_id": ast_msg_id,
                "specialist_module": reply["specialist_module"],
                "content": reply["content"],
                "citations": reply["citations"],
                "distinction_tags": reply["distinction_tags"],
                "created_at": ast_now,
            },
        }
