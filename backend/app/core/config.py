"""OfferTrust application configuration loaded from environment variables."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]  # backend/
PROJECT_ROOT = BASE_DIR.parent
STORAGE_DIR = Path(os.getenv("OFFERTRUST_STORAGE_DIR", str(BASE_DIR / "storage")))
UPLOAD_DIR = STORAGE_DIR / "uploads"
QUARANTINE_DIR = STORAGE_DIR / "quarantine"
GENERATED_DIR = STORAGE_DIR / "generated"
KEYS_DIR = STORAGE_DIR / "keys"

for d in (STORAGE_DIR, UPLOAD_DIR, QUARANTINE_DIR, GENERATED_DIR, KEYS_DIR):
    d.mkdir(parents=True, exist_ok=True)

DATABASE_PATH = Path(os.getenv("OFFERTRUST_DB_PATH", str(STORAGE_DIR / "offertrust.db")))
APP_ENV = os.getenv("OFFERTRUST_ENV", "development")
APP_HOST = os.getenv("OFFERTRUST_HOST", "127.0.0.1")
APP_PORT = int(os.getenv("OFFERTRUST_PORT", os.getenv("PORT", "8000")))
PUBLIC_BASE_URL = (
    os.getenv("OFFERTRUST_PUBLIC_URL")
    or os.getenv("RENDER_EXTERNAL_URL")
    or f"http://{APP_HOST}:{APP_PORT}"
)

# Session & Security Settings
SESSION_COOKIE_NAME = "offertrust_session"
CSRF_COOKIE_NAME = "offertrust_csrf"
SESSION_TTL_HOURS = int(os.getenv("OFFERTRUST_SESSION_TTL_HOURS", "24"))
MAX_LOGIN_ATTEMPTS = int(os.getenv("OFFERTRUST_MAX_LOGIN_ATTEMPTS", "5"))
LOGIN_LOCKOUT_MINUTES = int(os.getenv("OFFERTRUST_LOGIN_LOCKOUT_MINUTES", "15"))

# Upload limits
MAX_UPLOAD_BYTES = int(os.getenv("OFFERTRUST_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))  # 10 MB
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
ALLOWED_MIME_TYPES = {"application/pdf", "image/png", "image/jpeg"}

# Minimum cohort size for anonymized salary intelligence (privacy protection)
MIN_SALARY_COHORT_SIZE = int(os.getenv("OFFERTRUST_MIN_COHORT_SIZE", "3"))

# Master encryption key (stored outside source control in storage/keys/master.key if not in env)
def get_or_create_master_key() -> bytes:
    """Retrieve or generate 256-bit symmetric Fernet master encryption key."""
    env_key = os.getenv("OFFERTRUST_MASTER_KEY")
    if env_key:
        return env_key.encode("utf-8")
    key_file = KEYS_DIR / "master.key"
    if key_file.exists():
        return key_file.read_bytes().strip()
    from cryptography.fernet import Fernet
    key = Fernet.generate_key()
    key_file.write_bytes(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key
