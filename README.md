# TRACE-X — AI-Powered Digital Forensic Investigation & Case Management Platform

TRACE-X is a persistent, security-first digital forensic investigation platform built with **FastAPI**, **SQLite** (with schema migrations & encrypted hot-backups), **AES-256-GCM** encrypted evidence/report vaults, **Argon2id** password hashing, **RFC 6238 TOTP MFA**, and a zero-build dark-navy **SPA** frontend.

---

## 1. Architecture & Data Flow

```text
[Browser SPA (frontend/)]
   │  HttpOnly Cookie + X-CSRF-Token + CSP/XSS Headers
   ▼
[FastAPI Application (backend/app.py)]
   ├── Auth & RBAC (auth_routes.py, deps.py) ──────────► Argon2id + TOTP MFA + Rate Limiter
   ├── Case Management (case_routes.py) ─────────────────► Revisions, Permissions, Case Password, Add-Info
   ├── Evidence Vault (evidence_routes.py) ──────────────► SHA-256 + AES-256-GCM Read-Only Files (0444)
   ├── Forensic Parsers (parsers.py) ────────────────────► Logs, CSV/TSV, JSON, .reg, RAW metadata, Images, PDF
   ├── IOC & Rule Engine (ioc_engine.py) ────────────────► Synthetic IOC Dataset + Explainable 0-100 Scoring
   ├── AI Investigation Orchestrator (ai_orchestrator.py)► 10 Specialist Modules + Prompt-Injection Defense
   ├── Workflow Engine (analysis_engine.py) ─────────────► 16-Step Pipeline, Timeline, Relationship Graph
   ├── Report Center (reports.py, report_routes.py) ─────► 10 Report Types, PDF/JSON/CSV, Versioning & Diff
   └── Security & Audit (audit.py, security_routes.py) ──► Hash-Chained Audit Trail + Encrypted DB Backups
```

### Key Separation & Storage Layout
- **Database**: `storage/db/tracex.sqlite3` (SQLite WAL mode, foreign keys enforced, `schema_migrations` table).
- **Evidence Vault**: `storage/evidence_vault/*.enc` (AES-256-GCM encrypted with HKDF-derived `evidence-at-rest` key, `chmod 0444` read-only).
- **Reports Vault**: `storage/reports_vault/*.enc` (AES-256-GCM encrypted with HKDF-derived `reports-at-rest` key).
- **Encrypted Backups**: `storage/backups/*.db.enc` (AES-256-GCM encrypted SQLite hot-backups with SHA-256 verification).
- **Master Key Separation**: Loaded from `TRACEX_MASTER_KEY` environment variable in production, or `~/.tracex_keystore/master.key` (`0600`) outside the `storage/` vault directories.

---

## 2. Startup Instructions

```bash
cd /Users/haridevi/.gemini/antigravity/scratch/trace-x
.venv/bin/python3 run.py
```

Open **http://127.0.0.1:8080** in your browser.

---

## 3. Environment Variables

See `.env.example`:
- `TRACEX_MASTER_KEY`: Base64-encoded 32-byte key (recommended in production).
- `TRACEX_DATA_DIR`: Storage root (default `./storage`).
- `TRACEX_HOST`: Bind host (default `127.0.0.1`).
- `TRACEX_PORT`: Bind port (default `8080`).
- `TRACEX_COOKIE_SECURE`: Set `true` behind HTTPS/TLS in production.
- `TRACEX_EXTERNAL_AI_ENABLED`: `false` by default (local evidence-grounded engine runs offline).

---

## 4. Synthetic Demo Accounts (For Lab / Hackathon Demo Only)

| Role | Username | Password |
|------|----------|----------|
| Administrator | `admin` | `TraceX!Admin2026` |
| Senior Investigator | `lead.investigator` | `TraceX!Senior2026` |
| Investigator | `investigator` | `TraceX!Invest2026` |
| Viewer | `viewer` | `TraceX!Viewer2026` |

Sample synthetic evidence files are located in `data/sample_evidence/`.

---

## 5. Running Automated Tests

```bash
cd /Users/haridevi/.gemini/antigravity/scratch/trace-x
.venv/bin/pytest -v
```

---

## 6. Supported Formats, Known Limitations & Security Notes

- **Supported Formats**: `.log`, `.txt`, `.syslog`, `.authlog`, `.csv`, `.tsv`, `.json`, `.reg`, `.raw`, `.dd`, `.img`, `.e01` (metadata & SHA-256 only), `.png`, `.jpg`, `.jpeg`, `.webp`, `.pdf`, `.md`.
- **Rejected / Unsupported Formats**: Executables (`.exe`, `.dll`, `.elf`, `.bat`, `.ps1`, `.sh`), archives (`.zip`, `.tar`, `.gz`, `.7z`, `.rar`), empty files, and files exceeding `TRACEX_MAX_UPLOAD_BYTES` (default 25 MB).
- **Known Limitations**:
  - Frontend uses zero-build ES modules + custom SVG charts/graphs rather than a Node/React build pipeline because Node.js/npm are not installed on this host.
  - RAW disk images (`.raw`/`.dd`/`.img`/`.e01`), PNG/JPEG screenshots, and PDFs perform cryptographic hashing and header metadata inspection only (no deep filesystem carving or OCR).
  - External LLM calls are disabled by default; the 10 specialist AI modules run via the local evidence-grounded deterministic + heuristic orchestrator.
  - In production, terminate TLS (HTTPS) at a reverse proxy and inject `TRACEX_MASTER_KEY` from a secrets manager/KMS.
