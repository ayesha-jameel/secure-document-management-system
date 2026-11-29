"""SQLite metadata store: users, sessions, documents (encrypted metadata), ACLs,
wrapped keys and the append-only audit log. No document plaintext is ever stored here."""
import sqlite3
from contextlib import contextmanager

from flask import current_app, g

SCHEMA = r"""
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id                 TEXT PRIMARY KEY,               -- UUIDv4
    username           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash      TEXT NOT NULL,                  -- Argon2id PHC string
    role               TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    public_key_pem     TEXT NOT NULL,                  -- RSA-3072 public key
    enc_private_key    BLOB NOT NULL,                  -- AES-256-GCM(KEK_pw, PKCS8 private key)
    pk_kdf_salt        BLOB NOT NULL,                  -- salt for Argon2id -> KEK_pw
    pk_nonce           BLOB NOT NULL,
    key_version        INTEGER NOT NULL DEFAULT 1,
    is_active          INTEGER NOT NULL DEFAULT 1,
    failed_logins      INTEGER NOT NULL DEFAULT 0,
    locked_until       REAL NOT NULL DEFAULT 0,
    created_at         REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id                 TEXT PRIMARY KEY,               -- also the JWT 'sid' claim
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    enc_private_key    BLOB NOT NULL,                  -- private key re-wrapped under session key
    nonce              BLOB NOT NULL,
    created_at         REAL NOT NULL,
    expires_at         REAL NOT NULL,
    last_seen          REAL NOT NULL,
    ip                 TEXT
);

CREATE TABLE IF NOT EXISTS documents (
    id                 TEXT PRIMARY KEY,               -- UUIDv4 exposed in the API
    owner_id           TEXT NOT NULL REFERENCES users(id),
    blob_id            TEXT NOT NULL UNIQUE,           -- different random UUID used on disk
    enc_metadata       BLOB NOT NULL,                  -- AES-GCM(DEK, {filename, type, sha256, size})
    meta_nonce         BLOB NOT NULL,
    ciphertext_sha256  TEXT NOT NULL,                  -- detects out-of-band blob tampering
    ciphertext_size    INTEGER NOT NULL,
    version            INTEGER NOT NULL DEFAULT 1,
    dek_version        INTEGER NOT NULL DEFAULT 1,
    needs_rotation     INTEGER NOT NULL DEFAULT 0,
    created_at         REAL NOT NULL,
    updated_at         REAL NOT NULL,
    updated_by         TEXT
);

CREATE TABLE IF NOT EXISTS acl (
    document_id        TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role               TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    granted_by         TEXT NOT NULL,
    granted_at         REAL NOT NULL,
    expires_at         REAL,                           -- NULL = no expiry
    PRIMARY KEY (document_id, user_id)
);

CREATE TABLE IF NOT EXISTS document_keys (
    document_id        TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_dek        BLOB NOT NULL,                  -- RSA-OAEP(user public key, DEK)
    dek_version        INTEGER NOT NULL,
    PRIMARY KEY (document_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq                INTEGER PRIMARY KEY,            -- contiguous; gaps reveal deletion
    timestamp          TEXT NOT NULL,                  -- ISO-8601 UTC
    actor_id           TEXT,
    actor_username     TEXT,
    action             TEXT NOT NULL,
    target_type        TEXT,
    target_id          TEXT,
    outcome            TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    ip                 TEXT,
    details            TEXT NOT NULL DEFAULT '{}',     -- JSON, never secrets/content
    previous_hash      TEXT NOT NULL,
    current_hash       TEXT NOT NULL
);

-- Append-only enforcement at the database layer (first line of defence).
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE INDEX IF NOT EXISTS idx_acl_user ON acl(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)  # explicit transactions
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path: str):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.close()


@contextmanager
def transaction():
    """BEGIN IMMEDIATE ... COMMIT. Audit events raised inside are queued and written
    only after a successful commit (the audit log uses its own connection, so writing it
    while holding the write lock would deadlock, and a rolled-back action must not be
    recorded as a success)."""
    from .audit import log_event  # local import avoids a cycle
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    g.in_tx, g.audit_queue = True, []
    try:
        yield db
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        g.in_tx, g.audit_queue = False, []
        raise
    queued, g.in_tx, g.audit_queue = g.audit_queue, False, []
    for event in queued:
        log_event(**event)
