"""Document-level authorization (discretionary ACL / relationship-based).

Every document route calls `authorize(doc_id, action)` server-side. The UI hiding a
button is never relied upon. System admins get NO implicit document rights.
"""
import time
import uuid

from flask import abort, g

from .audit import log_event
from .db import get_db

PERMISSIONS = {
    "owner":  {"read", "download", "verify", "update", "rename", "share", "revoke",
               "list_shares", "delete", "rotate"},
    "editor": {"read", "download", "verify", "update", "rename"},
    "viewer": {"read", "download", "verify"},
}


def valid_uuid4(value: str) -> bool:
    try:
        return uuid.UUID(value).version == 4 and str(uuid.UUID(value)) == value.lower()
    except (ValueError, AttributeError, TypeError):
        return False


def _deny_not_found(doc_id, action, reason):
    log_event("access_denied", "denied", target_type="document", target_id=doc_id,
              details={"attempted": action, "reason": reason})
    # 404 (not 403) for documents the caller has no relationship with: does not
    # confirm that the identifier exists (prevents enumeration oracles).
    abort(404, "Document not found")


def authorize(doc_id: str, action: str):
    """Return (document_row, acl_row) or abort. Logs every denial."""
    if not valid_uuid4(doc_id):
        _deny_not_found(doc_id[:64] if isinstance(doc_id, str) else None, action, "malformed_id")
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    if doc is None:
        _deny_not_found(doc_id, action, "no_such_document")
    entry = db.execute("SELECT * FROM acl WHERE document_id=? AND user_id=?",
                       (doc_id, g.user["id"])).fetchone()
    if entry is None:
        _deny_not_found(doc_id, action, "no_acl_entry")
    if entry["expires_at"] is not None and entry["expires_at"] <= time.time():
        expire_grant(doc_id, g.user["id"])
        _deny_not_found(doc_id, action, "grant_expired")
    if action not in PERMISSIONS[entry["role"]]:
        log_event("access_denied", "denied", target_type="document", target_id=doc_id,
                  details={"attempted": action, "role": entry["role"],
                           "reason": "insufficient_document_role"})
        abort(403, f"Your role ({entry['role']}) does not permit '{action}'")
    return doc, entry


def expire_grant(doc_id: str, user_id: str):
    """Remove an expired grant and its wrapped key; flag the DEK for rotation by the owner."""
    db = get_db()
    db.execute("DELETE FROM acl WHERE document_id=? AND user_id=? AND role<>'owner'",
               (doc_id, user_id))
    db.execute("DELETE FROM document_keys WHERE document_id=? AND user_id=?", (doc_id, user_id))
    db.execute("UPDATE documents SET needs_rotation=1 WHERE id=?", (doc_id,))
    log_event("share_expired", "success", target_type="document", target_id=doc_id,
              details={"grantee_id": user_id})


def purge_expired_grants():
    db = get_db()
    rows = db.execute("SELECT document_id, user_id FROM acl WHERE expires_at IS NOT NULL "
                      "AND expires_at <= ? AND role<>'owner'", (time.time(),)).fetchall()
    for r in rows:
        expire_grant(r["document_id"], r["user_id"])
