"""Central configuration. Every secret comes from the environment; nothing is hard-coded."""
import os
import secrets
import sys


ENV_FILE = os.environ.get("SDMS_ENV_FILE",
                          os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))


def _load_env_file(path: str):
    """Minimal KEY=VALUE loader (avoids a python-dotenv dependency). Real environment
    variables take precedence over the file."""
    if not os.path.exists(path):
        return
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _bootstrap_dev_secrets(path: str):
    """First run in development: create .env with fresh random secrets (mode 0600).
    The file lives OUTSIDE the data directory, so stealing the DB + blob storage does
    not reveal the JWT key or the audit-anchor HMAC key."""
    if os.environ.get("SDMS_ENV", "development") == "production" or os.path.exists(path):
        return
    if os.environ.get("SDMS_JWT_SECRET") and os.environ.get("SDMS_AUDIT_HMAC_KEY"):
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("# Auto-generated development secrets. Never commit this file.\n")
        fh.write(f"SDMS_JWT_SECRET={secrets.token_urlsafe(48)}\n")
        fh.write(f"SDMS_AUDIT_HMAC_KEY={secrets.token_urlsafe(48)}\n")
    print(f"[config] generated development secrets in {path}", file=sys.stderr)


_bootstrap_dev_secrets(ENV_FILE)
_load_env_file(ENV_FILE)


def _bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _secret(name: str) -> bytes:
    """Load a 256-bit+ secret from the environment.

    In development, a missing secret is replaced by a random per-process value
    (sessions and audit anchors then do not survive a restart). In production a
    missing or short secret is a fatal configuration error (fail closed).
    """
    val = os.environ.get(name, "")
    if len(val) >= 43:  # >= 32 bytes of entropy when base64/hex encoded
        return val.encode()
    if os.environ.get("SDMS_ENV", "development") == "production":
        sys.exit(f"FATAL: {name} must be set to a random value of at least 32 bytes")
    print(f"[config] WARNING: {name} not set - using an ephemeral random value (dev only)",
          file=sys.stderr)
    return secrets.token_urlsafe(48).encode()


class Config:
    ENV = os.environ.get("SDMS_ENV", "development")
    DATA_DIR = os.path.abspath(os.environ.get("SDMS_DATA_DIR", "./data"))
    DB_PATH = os.path.join(DATA_DIR, "sdms.db")
    # Ciphertext blobs live in a separate, isolated directory (separation of duties).
    STORAGE_DIR = os.path.abspath(os.environ.get("SDMS_STORAGE_DIR",
                                                 os.path.join(DATA_DIR, "secure_storage")))
    # External audit anchor lives OUTSIDE the database (detects truncation / recomputation).
    AUDIT_ANCHOR_PATH = os.path.abspath(os.environ.get(
        "SDMS_AUDIT_ANCHOR", os.path.join(DATA_DIR, "audit_anchor.json")))

    JWT_SECRET = _secret("SDMS_JWT_SECRET")
    AUDIT_HMAC_KEY = _secret("SDMS_AUDIT_HMAC_KEY")
    JWT_ISSUER = "sdms-api"
    JWT_AUDIENCE = "sdms-web"

    ACCESS_TOKEN_TTL = int(os.environ.get("SDMS_ACCESS_TTL_SECONDS", 15 * 60))   # 15 minutes
    SESSION_MAX_AGE = int(os.environ.get("SDMS_SESSION_MAX_SECONDS", 8 * 3600))  # 8 hours absolute
    RENEW_WINDOW = 5 * 60  # re-issue the JWT when < 5 min remain (sliding session)

    # Browsers treat http://localhost as a secure context, so Secure cookies work locally.
    COOKIE_SECURE = _bool("SDMS_COOKIE_SECURE", True)

    MAX_CONTENT_LENGTH = int(os.environ.get("SDMS_MAX_UPLOAD_BYTES", 20 * 1024 * 1024))
    LOGIN_MAX_FAILURES = 5
    LOGIN_LOCKOUT_SECONDS = 5 * 60
    PASSWORD_MIN_LENGTH = 12
