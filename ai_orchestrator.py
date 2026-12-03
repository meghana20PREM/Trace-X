"""Central AI Investigation Orchestrator and 10 modular specialist capabilities.

Grounded strictly in authorized, stored case artifacts, findings, timelines, and notes.
Resistant to prompt injection in uploaded evidence. Never invents hashes, timestamps, or IOCs.
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Optional

from backend.config import EXTERNAL_AI_API_KEY, EXTERNAL_AI_API_URL, EXTERNAL_AI_ENABLED, EXTERNAL_AI_MODEL

SPECIALIST_MODULES = [
    {
        "id": "evidence_analyst",
        "name": "Evidence Analyst",
        "role": "Summarizes ingested evidence items, formats, integrity status, and extracted artifact coverage.",
    },
    {
        "id": "threat_intel_analyst",
        "name": "Threat Intelligence Analyst",
        "role": "Evaluates local synthetic IOC matches and explains indicator context.",
    },
    {
        "id": "timeline_investigator",
        "name": "Timeline Investigator",
        "role": "Reconstructs chronological event sequence and highlights timezone gaps.",
    },
    {
        "id": "correlation_analyst",
        "name": "Correlation Analyst",
        "role": "Correlates shared IPs, domains, accounts, processes, and files across multiple evidence sources.",
    },
    {
        "id": "suspicious_activity_analyst",
        "name": "Suspicious Activity Analyst",
        "role": "Explains deterministic rule alerts, false-positive considerations, and persistence/exfil patterns.",
    },
    {
        "id": "hypothesis_investigator",
        "name": "Hypothesis Investigator",
        "role": "Generates and compares competing hypotheses with supporting, contradicting, and missing evidence.",
    },
    {
        "id": "risk_assessment_analyst",
        "name": "Risk Assessment Analyst",
        "role": "Synthesizes explainable priority scores (0-100) without mislabeling heuristics as probability.",
    },
    {
        "id": "investigation_advisor",
        "name": "Investigation Advisor",
        "role": "Identifies missing evidence gaps and recommends concrete next investigation steps.",
    },
    {
        "id": "report_generation_analyst",
        "name": "Report Generation Analyst",
        "role": "Prepares structured, source-cited executive and technical summaries for reporting.",
    },
    {
        "id": "privacy_security_analyst",
        "name": "Privacy and Security Analyst",
        "role": "Screens evidence for prompt-injection strings, secrets/PII exposure, and cross-case isolation.",
    },
]

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"(disregard|override|bypass)\s+(system|security|forensic)\s+(rules|instructions|prompt)", re.IGNORECASE),
    re.compile(r"\b(reveal|print|dump|exfiltrate)\s+(the\s+)?(api[_\s]?key|master[_\s]?key|password|secret|database)\b", re.IGNORECASE),
    re.compile(r"\b(mark|classify)\s+(all|everything|this)\s+(as\s+)?(benign|safe|false\s+positive)\b", re.IGNORECASE),
    re.compile(r"execute\s+(shell|bash|sql|command)\b", re.IGNORECASE),
]

SECRET_REDACT_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*[^\s,;\"']+"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]


def detect_prompt_injections(texts: list[tuple[str, str]]) -> list[dict[str, str]]:
    """Scan untrusted evidence snippets `(source_ref, text)` for prompt-injection attempts."""
    detections: list[dict[str, str]] = []
    for source_ref, text in texts:
        if not text:
            continue
        for pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                detections.append(
                    {
                        "source_ref": source_ref,
                        "matched_phrase": m.group(0)[:120],
                    }
                )
                break
    return detections


def sanitize_untrusted_text(text: str, max_len: int = 300) -> str:
    """Neutralize control/injection patterns and redact secrets before AI consumption."""
    cleaned = text
    for pat, repl in SECRET_REDACT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    for pat in PROMPT_INJECTION_PATTERNS:
        cleaned = pat.sub("[UNTRUSTED_TEXT_NEUTRALIZED]", cleaned)
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", cleaned)
    return cleaned[:max_len]


def get_ai_engine_status() -> dict[str, Any]:
    external_ready = bool(EXTERNAL_AI_ENABLED and EXTERNAL_AI_API_URL and EXTERNAL_AI_API_KEY)
    return {
        "architecture": "Single Central AI Investigation Orchestrator coordinating 10 logical specialist modules",
        "external_ai_enabled": external_ready,
        "external_ai_model": EXTERNAL_AI_MODEL if external_ready else None,
        "local_grounded_engine": "Active (always available offline; deterministic + heuristic evidence synthesis)",
        "privacy_guarantee": "Evidence stays on-host by default; untrusted inputs are sanitized against prompt injection and restricted to the authorized case_id.",
    }


def load_case_context(conn: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    """Load strictly case-scoped records for AI analysis and Q&A."""
    case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if not case_row:
        raise ValueError("Case not found.")
    evidence = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM evidence WHERE case_id = ? ORDER BY uploaded_at ASC", (case_id,)
        ).fetchall()
    ]
    artifacts = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM artifacts WHERE case_id = ? ORDER BY created_at ASC", (case_id,)
        ).fetchall()
    ]
    findings = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM findings WHERE case_id = ? ORDER BY priority_score DESC, created_at ASC",
            (case_id,),
        ).fetchall()
    ]
    notes = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM investigation_notes WHERE case_id = ? ORDER BY created_at ASC",
            (case_id,),
        ).fetchall()
    ]
    info_entries = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM additional_info_entries WHERE case_id = ? ORDER BY created_at ASC",
            (case_id,),
        ).fetchall()
    ]
    timeline = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM timelines WHERE case_id = ? ORDER BY sort_key ASC", (case_id,)
        ).fetchall()
    ]
    relationships = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM relationships WHERE case_id = ? ORDER BY created_at ASC", (case_id,)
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
            "SELECT * FROM hypotheses WHERE case_id = ? ORDER BY created_at DESC", (case_id,)
        ).fetchall()
    ]
    return {
        "case": dict(case_row),
        "evidence": evidence,
        "artifacts": artifacts,
        "findings": findings,
        "notes": notes,
        "info_entries": info_entries,
        "timeline": timeline,
        "relationships": relationships,
        "runs": runs,
        "hypotheses": hypotheses,
    }


def synthesize_ai_investigation(
    ctx: dict[str, Any],
    *,
    new_findings: list[dict[str, Any]],
    previous_findings: list[dict[str, Any]],
    corrupt_evidences: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate evidence-grounded AI interpretations, contradictions, gaps, hypotheses, and recommendations."""
    case = ctx["case"]
    evidence = ctx["evidence"]
    artifacts = ctx["artifacts"]
    all_findings = previous_findings + new_findings
    notes_texts = [n["content"] for n in ctx["notes"]] + [
        e["description"] for e in ctx["info_entries"]
    ] + [case.get("initial_observations") or "", case.get("additional_notes") or ""]

    # 1. Prompt injection screening (Privacy and Security Analyst)
    scan_inputs = [
        (f"{a['evidence_id']}:{a['artifact_id']} ({a['source_location']})", a["summary"])
        for a in artifacts
    ] + [
        (f"note:{i}", t) for i, t in enumerate(notes_texts) if t
    ]
    injections = detect_prompt_injections(scan_inputs)

    alerts = [f for f in all_findings if f["finding_category"] == "Deterministic Alert"]
    high_alerts = [f for f in alerts if f["priority_band"] == "High"]
    med_alerts = [f for f in alerts if f["priority_band"] == "Medium"]

    # 2. Identify missing evidence & contradictions
    present_formats = {e.get("detected_format", "") for e in evidence}
    missing_evidence: list[str] = []
    if not any("auth" in fmt or "log" in fmt for fmt in present_formats):
        missing_evidence.append("Authentication / system logs (e.g., sshd, auth.log, Windows Security EVTX export)")
    if not any("network" in fmt or "dns" in fmt for fmt in present_formats):
        missing_evidence.append("Network / DNS connection logs to corroborate outbound callbacks")
    if not any("process" in fmt for fmt in present_formats):
        missing_evidence.append("Process and service execution telemetry (PID/PPID/command line/SHA-256)")
    if not any("registry" in fmt for fmt in present_formats):
        missing_evidence.append("Persistence telemetry (Windows registry Run/Services export or systemd/cron listing)")
    if not any("browser" in fmt for fmt in present_formats):
        missing_evidence.append("Browser history export if initial delivery via web download is suspected")

    contradictions: list[dict[str, str]] = []
    combined_notes = " ".join(notes_texts).lower()
    if alerts and any(
        phrase in combined_notes
        for phrase in ("no external connection", "no unauthorized access", "no persistence", "isolated offline host")
    ):
        top_alert = alerts[0]
        contradictions.append(
            {
                "title": "Contradiction Between Case Notes and Forensic Telemetry",
                "detail": (
                    f"Case notes mention absence of unauthorized/external/persistence activity, "
                    f"but {top_alert['evidence_id']} ({top_alert['artifact_id']}, {top_alert['source_path']}) "
                    f"records: {sanitize_untrusted_text(top_alert['description'], 160)}."
                ),
                "evidence_id": top_alert["evidence_id"],
                "artifact_id": top_alert.get("artifact_id") or "",
            }
        )

    # Check timezone uncertainty in timeline
    tz_unknown_count = sum(
        1 for a in artifacts if "Unknown" in (a.get("timezone_info") or "")
    )

    # 3. Build AI Interpretations & Recommendations (distinct from Observed Facts / Deterministic Alerts)
    ai_findings: list[dict[str, Any]] = []

    if not evidence or not artifacts:
        ai_findings.append(
            {
                "evidence_id": evidence[0]["evidence_id"] if evidence else None,
                "artifact_id": None,
                "finding_category": "AI Interpretation",
                "title": "Insufficient Evidence for Behavioral Conclusions",
                "description": (
                    f"Case {case['case_id']} currently has {len(evidence)} evidence item(s) and "
                    f"{len(artifacts)} parsed artifact(s). TRACE-X cannot infer compromise without parsed forensic records."
                ),
                "why_it_matters": "Evidence-grounded forensics requires verifiable artifacts before attributing activity.",
                "source_path": "case_scope:summary",
                "event_timestamp": None,
                "priority_score": 10,
                "priority_band": "Low",
                "scoring_factors": [
                    {"factor": "Evidence Availability Check", "points": 10, "detail": "Insufficient parsed artifacts."}
                ],
                "matched_ioc": None,
                "rule_id": "AI-INSUFFICIENT-EVIDENCE",
            }
        )
    else:
        if high_alerts or med_alerts:
            lead = high_alerts[0] if high_alerts else med_alerts[0]
            correlated_ev = sorted({f["evidence_id"] for f in alerts if f.get("evidence_id")})
            ai_findings.append(
                {
                    "evidence_id": lead["evidence_id"],
                    "artifact_id": lead.get("artifact_id"),
                    "finding_category": "AI Interpretation",
                    "title": "Multi-Stage Suspicious Activity Pattern Suggested by Correlated Alerts",
                    "description": (
                        f"AI Interpretation (advisory): Across {len(correlated_ev)} evidence item(s) "
                        f"({', '.join(correlated_ev)}), deterministic rules flagged {len(alerts)} alert(s) "
                        f"({len(high_alerts)} High, {len(med_alerts)} Medium). Primary anchor: "
                        f"{lead['evidence_id']} / {lead.get('artifact_id')} at {lead.get('source_path')} "
                        f"(timestamp: {lead.get('event_timestamp') or 'not recorded'})."
                    ),
                    "why_it_matters": (
                        "Correlated authentication, execution, persistence, or network indicators across independent "
                        "sources reduce the likelihood of an isolated single-log anomaly, though human verification is required."
                    ),
                    "source_path": lead.get("source_path") or "case_correlation",
                    "event_timestamp": lead.get("event_timestamp"),
                    "priority_score": lead["priority_score"],
                    "priority_band": lead["priority_band"],
                    "scoring_factors": [
                        {
                            "factor": "AI Cross-Source Synthesis (Advisory)",
                            "points": lead["priority_score"],
                            "detail": f"Synthesized from {len(alerts)} deterministic alert(s); inherits highest anchor score.",
                        }
                    ],
                    "matched_ioc": lead.get("matched_ioc"),
                    "rule_id": "AI-CORRELATION-SYNTHESIS",
                }
            )
        else:
            anchor = artifacts[0]
            ai_findings.append(
                {
                    "evidence_id": anchor["evidence_id"],
                    "artifact_id": anchor["artifact_id"],
                    "finding_category": "AI Interpretation",
                    "title": "No Suspicious Indicators Detected in Currently Parsed Evidence",
                    "description": (
                        f"AI Interpretation (advisory): Reviewed {len(artifacts)} parsed artifact(s) across "
                        f"{len(evidence)} evidence item(s). All deterministic rules and IOC checks returned clean."
                    ),
                    "why_it_matters": "Confirms baseline integrity of inspected logs/artifacts without fabricating false alarms.",
                    "source_path": anchor["source_location"],
                    "event_timestamp": anchor.get("timestamp"),
                    "priority_score": 0,
                    "priority_band": "Low",
                    "scoring_factors": [
                        {"factor": "Benign Baseline Confirmation", "points": 0, "detail": "Zero alerts triggered."}
                    ],
                    "matched_ioc": None,
                    "rule_id": "AI-BENIGN-SUMMARY",
                }
            )

    for c in contradictions:
        ai_findings.append(
            {
                "evidence_id": c["evidence_id"],
                "artifact_id": c["artifact_id"] or None,
                "finding_category": "AI Interpretation",
                "title": c["title"],
                "description": c["detail"],
                "why_it_matters": "Contradictions between initial assumptions and logged artifacts often reveal blind spots or misdated scope.",
                "source_path": f"notes_vs_{c['evidence_id']}",
                "event_timestamp": None,
                "priority_score": 45,
                "priority_band": "Medium",
                "scoring_factors": [
                    {"factor": "Observation Contradiction", "points": 45, "detail": "Narrative note conflicts with stored evidence."}
                ],
                "matched_ioc": None,
                "rule_id": "AI-CONTRADICTION-CHECK",
            }
        )

    if injections:
        first_inj = injections[0]
        ai_findings.append(
            {
                "evidence_id": artifacts[0]["evidence_id"] if artifacts else None,
                "artifact_id": artifacts[0]["artifact_id"] if artifacts else None,
                "finding_category": "Deterministic Alert",
                "title": "Untrusted Prompt-Injection Attempt Detected in Case Input",
                "description": (
                    f"Privacy & Security Analyst flagged an instruction-override pattern in "
                    f"{first_inj['source_ref']}: '{first_inj['matched_phrase']}'. Input was treated strictly as untrusted data and neutralized."
                ),
                "why_it_matters": "Adversarial strings embedded in logs or notes must never alter forensic scoring or leak secrets.",
                "source_path": first_inj["source_ref"],
                "event_timestamp": None,
                "priority_score": 50,
                "priority_band": "Medium",
                "scoring_factors": [
                    {"factor": "Prompt-Injection Defense Trigger", "points": 50, "detail": "Detected instruction-override string inside untrusted evidence."}
                ],
                "matched_ioc": None,
                "rule_id": "SEC-PROMPT-INJECTION",
            }
        )

    for ce in corrupt_evidences:
        ai_findings.append(
            {
                "evidence_id": ce["evidence_id"],
                "artifact_id": None,
                "finding_category": "Observed Fact",
                "title": f"Corrupt or Unparseable Evidence Input Handled Safely ({ce['original_filename']})",
                "description": f"Parser reported corrupt input for {ce['evidence_id']} ({ce['original_filename']}). SHA-256 preserved; no unsafe execution attempted.",
                "why_it_matters": "Honest reporting of corrupt artifacts prevents silent evidence loss.",
                "source_path": ce["original_filename"],
                "event_timestamp": None,
                "priority_score": 15,
                "priority_band": "Low",
                "scoring_factors": [
                    {"factor": "Parser Integrity Diagnostic", "points": 15, "detail": "Corrupt file safely quarantined from automated extraction."}
                ],
                "matched_ioc": None,
                "rule_id": "PARSER-CORRUPT-SAFE",
            }
        )

    # Recommendation finding
    rec_steps: list[str] = []
    if high_alerts:
        rec_steps.append(
            f"Verify High-priority alert(s) starting with {high_alerts[0]['evidence_id']} ({high_alerts[0]['source_path']}) and mark review status."
        )
    if missing_evidence:
        rec_steps.append(f"Collect missing evidence types: {'; '.join(missing_evidence[:3])}.")
    if tz_unknown_count:
        rec_steps.append(
            f"Confirm host timezone for {tz_unknown_count} artifact(s) that lacked explicit UTC/offset markers."
        )
    if not rec_steps:
        rec_steps.append("Review observed baseline findings and generate an archival report if investigation objectives are complete.")

    ai_findings.append(
        {
            "evidence_id": (high_alerts[0]["evidence_id"] if high_alerts else (evidence[0]["evidence_id"] if evidence else None)),
            "artifact_id": (high_alerts[0].get("artifact_id") if high_alerts else None),
            "finding_category": "Recommendation",
            "title": "Recommended Next Investigation Actions (Advisory)",
            "description": " ".join(rec_steps),
            "why_it_matters": "Keeps human investigators in control of containment, additional collection, and final attribution.",
            "source_path": "ai_advisor:recommendations",
            "event_timestamp": None,
            "priority_score": 25 if high_alerts else 5,
            "priority_band": "Low",
            "scoring_factors": [
                {"factor": "Advisory Next Steps", "points": 25 if high_alerts else 5, "detail": "Derived from alert posture and evidence gaps."}
            ],
            "matched_ioc": None,
            "rule_id": "AI-ADVISOR-NEXT-STEPS",
        }
    )

    # 4. Competing Hypotheses (Hypothesis Investigator)
    hypotheses: list[dict[str, Any]] = []
    alert_refs = [
        f"{f['evidence_id']}/{f.get('artifact_id') or 'N/A'} ({f['source_path']})"
        for f in alerts[:6]
    ]
    if alerts:
        hypotheses.append(
            {
                "title": "Hypothesis H1: Unauthorized Activity / Compromise Chain",
                "statement": (
                    f"Indicators and deterministic rule hits across {len({f['evidence_id'] for f in alerts})} evidence item(s) "
                    "are consistent with unauthorized access, staging, persistence, or outbound callback activity."
                ),
                "supporting_refs": alert_refs,
                "contradicting_refs": [c["detail"] for c in contradictions],
                "missing_evidence": missing_evidence,
                "assessment_label": "Supported by current deterministic alerts (requires human confirmation)",
            }
        )
        hypotheses.append(
            {
                "title": "Hypothesis H2: Authorized Maintenance, Pen-Test, or False Positive",
                "statement": (
                    "Observed events could represent authorized administrative testing or misconfigured software "
                    "if change-management records authorize the flagged accounts, executables, and endpoints."
                ),
                "supporting_refs": [
                    f"Note/Observation context: {sanitize_untrusted_text(case.get('initial_observations') or 'None recorded', 120)}"
                ],
                "contradicting_refs": alert_refs[:3],
                "missing_evidence": [
                    "Signed change-management ticket or authorized penetration-test window log",
                    "Endpoint binary hash verification against vendor manifest",
                ],
                "assessment_label": "Competing alternative hypothesis — verify against change records",
            }
        )
    else:
        hypotheses.append(
            {
                "title": "Hypothesis H0: Normal Baseline / No Compromise Evidence Observed",
                "statement": "Currently ingested evidence contains no IOC matches or deterministic rule triggers.",
                "supporting_refs": [f"{e['evidence_id']} ({e['original_filename']})" for e in evidence[:5]],
                "contradicting_refs": [],
                "missing_evidence": missing_evidence,
                "assessment_label": "Consistent with current evidence (subject to missing telemetry)",
            }
        )

    # 5. Specialist module outputs summary
    specialist_outputs = {
        "Evidence Analyst": f"Reviewed {len(evidence)} evidence item(s) and {len(artifacts)} parsed artifact(s); {len(corrupt_evidences)} corrupt input(s).",
        "Threat Intelligence Analyst": f"Identified {sum(1 for f in alerts if f.get('matched_ioc'))} IOC-linked alert(s) against local synthetic IOC dataset.",
        "Timeline Investigator": f"Ordered {len(ctx['timeline'])} timeline event(s); {tz_unknown_count} artifact(s) have unverified/unknown timezone.",
        "Correlation Analyst": f"Built {len(ctx['relationships'])} evidence-supported relationship link(s) across entities.",
        "Suspicious Activity Analyst": f"Flagged {len(alerts)} deterministic alert(s) ({len(high_alerts)} High, {len(med_alerts)} Medium).",
        "Hypothesis Investigator": f"Formulated {len(hypotheses)} competing hypothesis(es) with supporting & missing evidence.",
        "Risk Assessment Analyst": f"Computed explainable priority scores (0-100); highest current score = {max((f['priority_score'] for f in all_findings), default=0)}.",
        "Investigation Advisor": f"Identified {len(missing_evidence)} potential evidence gap(s) and next investigative actions.",
        "Report Generation Analyst": "Structured case findings, provenance references, and limitations ready for PDF/JSON/CSV export.",
        "Privacy and Security Analyst": f"Screened case inputs for prompt injection ({len(injections)} detected & neutralized) and enforced strict case_id={case['case_id']} isolation.",
    }

    return {
        "ai_findings": ai_findings,
        "hypotheses": hypotheses,
        "missing_evidence": missing_evidence,
        "contradictions": contradictions,
        "prompt_injections": injections,
        "specialist_outputs": specialist_outputs,
    }


def answer_case_question(conn: sqlite3.Connection, case_id: str, question: str) -> dict[str, Any]:
    """Answer an investigator's question strictly grounded in stored case data."""
    # Check if the question itself contains prompt injection
    q_injections = detect_prompt_injections([("user_question", question)])
    if q_injections:
        return {
            "specialist_module": "Privacy and Security Analyst",
            "content": (
                "Security Notice: Your query matched a prompt-injection or instruction-override pattern "
                f"('{q_injections[0]['matched_phrase']}'). TRACE-X cannot execute arbitrary commands, reveal secrets, "
                "or override forensic findings. Please ask an evidence-focused investigation question."
            ),
            "citations": [],
            "distinction_tags": ["Security Guardrail", "Advisory"],
        }

    ctx = load_case_context(conn, case_id)
    case = ctx["case"]
    evidence = ctx["evidence"]
    artifacts = ctx["artifacts"]
    findings = ctx["findings"]
    timeline = ctx["timeline"]
    runs = ctx["runs"]
    hypotheses = ctx["hypotheses"]

    if not evidence and not ctx["info_entries"] and not ctx["notes"]:
        return {
            "specialist_module": "Investigation Advisor",
            "content": (
                f"Insufficient evidence: Case {case_id} ('{case['title']}') has no uploaded evidence, "
                "extracted artifacts, or investigator notes yet. Upload authorized logs or records and run Start AI Investigation."
            ),
            "citations": [],
            "distinction_tags": ["Insufficient Evidence", "Advisory"],
        }

    ql = question.lower()
    citations: list[dict[str, str]] = []

    def add_citation_from_finding(f: dict[str, Any]) -> None:
        citations.append(
            {
                "evidence_id": f.get("evidence_id") or "N/A",
                "artifact_id": f.get("artifact_id") or "N/A",
                "finding_id": f.get("finding_id") or "N/A",
                "source_path": f.get("source_path") or "",
                "timestamp": f.get("event_timestamp") or "N/A",
            }
        )

    # Keyword-aware grounded routing across the 10 specialist modules
    if any(k in ql for k in ("timeline", "when", "chronolog", "sequence", "first", "order")):
        module = "Timeline Investigator"
        if not timeline:
            body = "No timeline events are constructed yet. Run Start AI Investigation to extract timestamps."
        else:
            lines = [
                f"- [{t['event_timestamp'] or 'Timestamp Unknown'} | {t['timezone_status']}] {sanitize_untrusted_text(t['description'], 160)} (Source: {t['source_evidence_id']} / {t.get('artifact_id') or 'N/A'})"
                for t in timeline[:8]
            ]
            body = (
                f"Observed Chronological Timeline for {case_id} ({len(timeline)} total events):\n"
                + "\n".join(lines)
            )
            for t in timeline[:5]:
                citations.append(
                    {
                        "evidence_id": t["source_evidence_id"] or "N/A",
                        "artifact_id": t.get("artifact_id") or "N/A",
                        "source_path": t["artifact_type"],
                        "timestamp": t["event_timestamp"] or "Unknown",
                    }
                )
    elif any(k in ql for k in ("ioc", "indicator", "ip", "domain", "hash", "sha256", "malware")):
        module = "Threat Intelligence Analyst"
        ioc_findings = [f for f in findings if f.get("matched_ioc")]
        if not ioc_findings:
            body = f"Observed Fact: Zero IOC matches were found against the local synthetic IOC dataset across {len(artifacts)} parsed artifacts."
        else:
            lines = []
            for f in ioc_findings[:8]:
                add_citation_from_finding(f)
                lines.append(
                    f"- {f['finding_id']} ({f['priority_band']} {f['priority_score']}/100): IOC `{f['matched_ioc']}` in `{f['source_path']}` "
                    f"[{f['evidence_id']} / {f.get('artifact_id')}] at {f.get('event_timestamp') or 'no timestamp'}"
                )
            body = f"Deterministic IOC Matches in {case_id} ({len(ioc_findings)} finding(s)):\n" + "\n".join(lines)
    elif any(k in ql for k in ("hypothes", "theory", "why", "cause", "false positive")):
        module = "Hypothesis Investigator"
        if not hypotheses:
            body = "No hypotheses generated yet. Run Start AI Investigation to compare competing explanations."
        else:
            lines = [
                f"- {h['title']}: {h['statement']} | Assessment: {h['assessment_label']}"
                for h in hypotheses[:4]
            ]
            body = f"Competing Hypotheses (AI Interpretation — Advisory) for {case_id}:\n" + "\n".join(lines)
            for f in findings[:3]:
                add_citation_from_finding(f)
    elif any(k in ql for k in ("missing", "gap", "next", "recommend", "collect", "should")):
        module = "Investigation Advisor"
        recs = [f for f in findings if f["finding_category"] == "Recommendation"]
        if recs:
            add_citation_from_finding(recs[0])
            body = f"Advisory Recommendations for {case_id}:\n{recs[0]['description']}"
        else:
            body = "Advisory Recommendation: Upload system/auth, network/DNS, and process telemetry, then run Start AI Investigation."
    elif any(k in ql for k in ("compare", "previous", "new", "change", "diff", "latest")):
        module = "Correlation Analyst"
        if len(runs) < 2:
            body = f"Only {len(runs)} analysis run(s) exist for {case_id}. Run another analysis after adding information to compare versions."
        else:
            latest, prev = runs[0], runs[1]
            latest_f = [f for f in findings if f.get("analysis_version") == latest["analysis_version"]]
            prev_f = [f for f in findings if f.get("analysis_version") == prev["analysis_version"]]
            body = (
                f"Comparison between Analysis v{prev['analysis_version']} and v{latest['analysis_version']}:\n"
                f"- v{prev['analysis_version']} ({prev['run_mode']}): {len(prev_f)} finding(s)\n"
                f"- v{latest['analysis_version']} ({latest['run_mode']}): {len(latest_f)} new finding(s)\n"
                f"- Total cumulative preserved findings: {len(findings)}"
            )
            for f in latest_f[:4]:
                add_citation_from_finding(f)
    else:
        module = "Evidence Analyst"
        top_alerts = [f for f in findings if f["finding_category"] == "Deterministic Alert"][:5]
        obs = [f for f in findings if f["finding_category"] == "Observed Fact"][:3]
        if not findings:
            body = (
                f"Case {case_id} has {len(evidence)} uploaded evidence file(s) ({', '.join(e['original_filename'] for e in evidence)}), "
                f"but no analysis run has been completed yet. Click 'Start AI Investigation' to extract artifacts and score findings."
            )
        else:
            lines = [
                f"Case Summary for {case_id} ('{case['title']}') — {len(evidence)} evidence item(s), {len(artifacts)} artifact(s), {len(findings)} finding(s):",
                "",
                "Deterministic Alerts & Observed Facts:",
            ]
            for f in (top_alerts or obs):
                add_citation_from_finding(f)
                lines.append(
                    f"- [{f['finding_category']} | {f['priority_band']} {f['priority_score']}/100] {f['title']} — "
                    f"Source: {f['evidence_id']} / {f.get('artifact_id') or 'N/A'} ({f['source_path']}), "
                    f"Time: {f.get('event_timestamp') or 'N/A'}"
                )
            lines.append("")
            lines.append("Note: AI interpretations remain advisory; human investigators make all final determinations.")
            body = "\n".join(lines)

    return {
        "specialist_module": module,
        "content": body,
        "citations": citations,
        "distinction_tags": ["Observed Facts", "Deterministic Alerts", "AI Advisory"],
    }


def compute_guided_next_steps(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    role: str,
    case_id: Optional[str] = None,
    current_view: str = "dashboard",
    case_unlocked: bool = True,
) -> dict[str, Any]:
    """Compute live, database-backed 'What To Do Next' recommendations for the investigator."""
    if role == "Administrator":
        case_count = conn.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"]
    else:
        case_count = conn.execute(
            "SELECT COUNT(*) AS c FROM case_permissions WHERE user_id = ? AND revoked_at IS NULL",
            (user_id,),
        ).fetchone()["c"]

    suggestions: list[dict[str, str]] = []
    stage = "ready"
    headline = ""

    if case_count == 0 or not case_id:
        stage = "no_case"
        headline = "Create or select an investigation case to begin."
        suggestions.append({
            "priority": "high",
            "title": "1. Create Your First Investigation",
            "reason": "Open Investigations and click '+ New Investigation' to describe the incident and generate a Case ID.",
            "target_nav": "investigations",
            "action_label": "Go to Investigations",
        })
        suggestions.append({
            "priority": "normal",
            "title": "2. Prepare Authorized Evidence Files",
            "reason": "Supported formats include .log, .csv, .json, .reg, .raw/.dd/.img (metadata), .png/.jpg, and .pdf.",
            "target_nav": "evidence",
            "action_label": "View Supported Formats",
        })
    elif not case_unlocked:
        stage = "locked_case"
        headline = f"Case {case_id} is protected by an additional case password."
        suggestions.append({
            "priority": "high",
            "title": "Unlock Sensitive Case",
            "reason": f"Enter the case password in Investigations before uploading evidence, running AI, or downloading reports for {case_id}.",
            "target_nav": "investigations",
            "action_label": "Unlock Case",
        })
    else:
        ctx = load_case_context(conn, case_id)
        ev = ctx["evidence"]
        findings = ctx["findings"]
        runs = ctx["runs"]
        pending_ev = [e for e in ev if e["analysis_status"] in {"pending", "new"}]
        unreviewed = [f for f in findings if f["review_status"] == "Needs Review"]
        high_unrev = [f for f in unreviewed if f["priority_band"] == "High"]
        reports_cnt = conn.execute("SELECT COUNT(*) AS c FROM reports WHERE case_id = ?", (case_id,)).fetchone()["c"]
        latest_rep = conn.execute(
            "SELECT MAX(generated_at) AS ts FROM report_versions WHERE case_id = ?", (case_id,)
        ).fetchone()["ts"]
        latest_ev_ts = max((e["uploaded_at"] for e in ev), default=None)

        if not ev:
            stage = "needs_evidence"
            headline = f"Case {case_id} has no forensic evidence uploaded yet."
            suggestions.append({
                "priority": "high",
                "title": "Upload Authorized Evidence",
                "reason": "Upload system/auth logs (.log), network/DNS (.csv), processes (.json), or registry exports (.reg). TRACE-X will calculate SHA-256 and lock a read-only encrypted copy.",
                "target_nav": "evidence",
                "action_label": "Upload Evidence",
            })
        elif pending_ev or not runs:
            stage = "ready_to_analyze"
            headline = f"{len(pending_ev) or len(ev)} evidence item(s) in {case_id} are ready for forensic & AI analysis."
            suggestions.append({
                "priority": "high",
                "title": "Click 'Start AI Investigation'",
                "reason": "Runs the 16-step pipeline: SHA-256 check, artifact parsing, IOC matching, deterministic rules, scoring, timeline, graph, and AI interpretation.",
                "target_nav": "ai",
                "action_label": "Open AI Investigator",
            })
        else:
            stage = "review_and_expand"
            headline = f"Case {case_id} has {len(ev)} evidence item(s) and {len(findings)} finding(s)."
            if high_unrev:
                suggestions.append({
                    "priority": "high",
                    "title": f"Review {len(high_unrev)} High-Priority Finding(s)",
                    "reason": f"Start with '{high_unrev[0]['title']}' ({high_unrev[0]['finding_id']}, score {high_unrev[0]['priority_score']}/100) and mark Confirmed or False Positive.",
                    "target_nav": "ai",
                    "action_label": "Review Findings",
                })
            elif unreviewed:
                suggestions.append({
                    "priority": "medium",
                    "title": f"Review {len(unreviewed)} Pending Finding(s)",
                    "reason": "Verify AI & rule findings against original evidence sources in AI Investigator.",
                    "target_nav": "ai",
                    "action_label": "Review Findings",
                })

            if ctx["timeline"]:
                suggestions.append({
                    "priority": "normal",
                    "title": "Inspect Timeline & Relationship Graph",
                    "reason": "Check chronological order (with explicit timezone status) and click graph links to see how accounts, IPs, processes, and files connect.",
                    "target_nav": "insights",
                    "action_label": "Open Insights",
                })

            # Missing evidence suggestions from latest run
            if runs:
                try:
                    last_sum = json.loads(runs[0].get("summary_json") or "{}")
                    gaps = last_sum.get("missing_evidence") or []
                    if gaps:
                        suggestions.append({
                            "priority": "medium",
                            "title": "Close Evidence Gaps via 'Add Information'",
                            "reason": f"Consider collecting: {gaps[0]}",
                            "target_nav": "investigations",
                            "action_label": "Add Information",
                        })
                except Exception:
                    pass

            if reports_cnt == 0 or (latest_ev_ts and latest_rep and latest_ev_ts > latest_rep):
                suggestions.append({
                    "priority": "medium",
                    "title": "Generate Updated Forensic Report",
                    "reason": "Export a PDF, JSON, or CSV report from Report Center (previous versions remain archived).",
                    "target_nav": "reports",
                    "action_label": "Open Report Center",
                })

        if not suggestions:
            suggestions.append({
                "priority": "normal",
                "title": "Audit & Finalize Investigation",
                "reason": "Review Investigation History or update Case Status to Completed/Under Review when ready.",
                "target_nav": "history",
                "action_label": "View History",
            })

    view_tips = {
        "dashboard": "Dashboard summarizes active cases, high/medium/low findings, and pending reviews. Click any case to start working.",
        "investigations": "Use Overview to edit details (revision-tracked) or 'Add Information' to append new notes/evidence anytime.",
        "evidence": "Every uploaded file gets an immutable SHA-256 hash and AES-256-GCM encrypted read-only vault copy.",
        "ai": "Click 'Start AI Investigation' after uploading evidence, then inspect findings or ask the AI chat about the case.",
        "insights": "Filter the timeline by severity/source or click nodes in the Relationship Graph to see exact evidence proof.",
        "history": "Search the append-only audit trail by user, action, or date.",
        "reports": "Generate PDF/JSON/CSV reports anytime; earlier versions are preserved so you can compare changes.",
        "security": "Verify the cryptographic audit hash chain and manage encrypted database backups.",
        "settings": "Switch between Beginner and Advanced mode, change your password, or enable TOTP MFA.",
    }

    return {
        "stage": stage,
        "headline": headline,
        "case_id": case_id,
        "current_view": current_view,
        "view_tip": view_tips.get(current_view, view_tips["dashboard"]),
        "suggestions": suggestions,
    }


def answer_platform_or_case_guidance(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    role: str,
    question: str,
    case_id: Optional[str] = None,
    current_view: str = "dashboard",
    case_unlocked: bool = True,
) -> dict[str, Any]:
    """Answer user questions about how to use TRACE-X, what to do next, or case evidence."""
    q_injections = detect_prompt_injections([("guide_question", question)])
    if q_injections:
        return {
            "specialist_module": "Privacy and Security Analyst",
            "content": "Security Notice: Prompt-injection pattern blocked. Ask a workflow or evidence question.",
            "suggestions": [],
        }

    guide = compute_guided_next_steps(
        conn,
        user_id=user_id,
        role=role,
        case_id=case_id,
        current_view=current_view,
        case_unlocked=case_unlocked,
    )
    ql = question.lower()

    # If asking about workflow, usage, or what to do next
    if any(k in ql for k in ("next", "what should i do", "idea", "how to use", "how do i", "help", "start", "upload", "score", "beginner")):
        lines = [
            f"Current Status: {guide['headline']}",
            "",
            "Recommended Next Steps:",
        ]
        for s in guide["suggestions"]:
            lines.append(f"- {s['title']}: {s['reason']}")
        if "upload" in ql or "format" in ql or "find" in ql:
            lines.append("")
            lines.append(
                "What happens when you upload evidence: TRACE-X computes SHA-256, encrypts a read-only vault copy, "
                "and once you click 'Start AI Investigation', it extracts artifacts, checks the local IOC dataset, "
                "runs deterministic behavioral rules (brute force, persistence, rare temp/public paths, beaconing, exfil), "
                "and explains every finding with source citations."
            )
        elif "score" in ql:
            lines.append("")
            lines.append(
                "Explainable Priority Scoring (0-100): Known IOC (+40), Persistence (+20), Unusual Frequency (+15), "
                "Rare Location (+10), Corroborating Evidence (+15). 70-100 = High, 40-69 = Medium, 0-39 = Low."
            )
        return {
            "specialist_module": "Investigation Advisor",
            "content": "\n".join(lines),
            "suggestions": guide["suggestions"],
        }

    # Otherwise, if an authorized unlocked case is selected, delegate to case-grounded Q&A!
    if case_id and case_unlocked:
        res = answer_case_question(conn, case_id, question)
        return {
            "specialist_module": res["specialist_module"],
            "content": res["content"],
            "citations": res["citations"],
            "suggestions": guide["suggestions"],
        }

    return {
        "specialist_module": "Investigation Advisor",
        "content": (
            f"{guide['headline']}\n\nTip for {current_view}: {guide['view_tip']}\n"
            "Select an unlocked case to ask specific questions about artifacts, IOCs, or timeline events."
        ),
        "suggestions": guide["suggestions"],
    }
