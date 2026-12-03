"""TRACE-X configuration and separated key management."""
from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path

APP_NAME = "TRACE-X"
APP_VERSION = "1.0.0"
PARSER_VERSION = "tracex-parsers/1.0.0"

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("TRACEX_DATA_DIR", str(BASE_DIR / "storage")))
DB_PATH = Path(os.environ.get("TRACEX_DB_PATH", str(DATA_DIR / "db" / "tracex.sqlite3")))
EVIDENCE_VAULT_DIR = Path(os.environ.get("TRACEX_EVIDENCE_DIR", str(DATA_DIR / "evidence_vault")))
REPORTS_VAULT_DIR = Path(os.environ.get("TRACEX_REPORTS_DIR", str(DATA_DIR / "reports_vault")))
BACKUPS_DIR = Path(os.environ.get("TRACEX_BACKUPS_DIR", str(DATA_DIR / "backups")))
IOC_DATASET_PATH = BASE_DIR / "data" / "ioc_dataset.json"
FRONTEND_DIR = BASE_DIR / "frontend"

# Key separation: keystore lives outside storage/evidence_vault/db unless provided via env var.
DEFAULT_KEYSTORE_PATH = Path(
    os.environ.get(
        "TRACEX_KEYSTORE_PATH",
        str(Path.home() / ".tracex_keystore" / "master.key"),
    )
)

MAX_UPLOAD_BYTES = int(os.environ.get("TRACEX_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))  # 25 MB
SESSION_TTL_HOURS = int(os.environ.get("TRACEX_SESSION_TTL_HOURS", "12"))
CASE_UNLOCK_TTL_MINUTES = int(os.environ.get("TRACEX_CASE_UNLOCK_TTL_MINUTES", "60"))
LOGIN_RATE_LIMIT_MAX = int(os.environ.get("TRACEX_LOGIN_RATE_LIMIT_MAX", "8"))
LOGIN_RATE_LIMIT_WINDOW_SEC = int(os.environ.get("TRACEX_LOGIN_RATE_LIMIT_WINDOW_SEC", "300"))
COOKIE_SECURE = os.environ.get("TRACEX_COOKIE_SECURE", "false").lower() == "true"

# Optional external AI configuration (disabled by default for privacy)
EXTERNAL_AI_ENABLED = os.environ.get("TRACEX_EXTERNAL_AI_ENABLED", "false").lower() == "true"
EXTERNAL_AI_API_URL = os.environ.get("TRACEX_EXTERNAL_AI_URL", "")
EXTERNAL_AI_API_KEY = os.environ.get("TRACEX_EXTERNAL_AI_API_KEY", "")
EXTERNAL_AI_MODEL = os.environ.get("TRACEX_EXTERNAL_AI_MODEL", "")


def ensure_directories() -> None:
    """Create separated storage directories if they do not exist."""
    for d in (
        DB_PATH.parent,
        EVIDENCE_VAULT_DIR,
        REPORTS_VAULT_DIR,
        BACKUPS_DIR,
        DEFAULT_KEYSTORE_PATH.parent,
    ):
        d.mkdir(parents=True, exist_ok=True)


def load_master_key() -> tuple[bytes, str]:
    """Load 32-byte master key from environment or separated keystore.

    Returns (key_bytes, source_description).
    """
    env_key = os.environ.get("TRACEX_MASTER_KEY", "").strip()
    if env_key:
        try:
            raw = base64.urlsafe_b64decode(env_key.encode("ascii"))
            if len(raw) >= 32:
                return raw[:32], "environment:TRACEX_MASTER_KEY"
        except Exception:
            pass
        # Allow hex or arbitrary passphrase-derived fallback via SHA-256 if env string provided
        import hashlib

        return hashlib.sha256(env_key.encode("utf-8")).digest(), "environment:TRACEX_MASTER_KEY(derived)"

    ensure_directories()
    if DEFAULT_KEYSTORE_PATH.exists():
        raw_text = DEFAULT_KEYSTORE_PATH.read_text(encoding="utf-8").strip()
        raw = base64.urlsafe_b64decode(raw_text.encode("ascii"))
        if len(raw) >= 32:
            return raw[:32], f"separated-keystore:{DEFAULT_KEYSTORE_PATH}"

    new_key = secrets.token_bytes(32)
    DEFAULT_KEYSTORE_PATH.write_text(
        base64.urlsafe_b64encode(new_key).decode("ascii"), encoding="utf-8"
    )
    try:
        os.chmod(DEFAULT_KEYSTORE_PATH, 0o600)
    except OSError:
        pass
    return new_key, f"separated-keystore:{DEFAULT_KEYSTORE_PATH}"
