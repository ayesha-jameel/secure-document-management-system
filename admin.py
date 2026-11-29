"""System administration. Admins manage accounts and investigate the audit trail.
They have NO route that returns document content or decrypted metadata, and hold no
key that could unwrap another user's DEK (least privilege + separation of duties)."""
import time

from flask import Blueprint, abort, g, jsonify, request

from .. import crypto_service as cs
from ..acl import valid_uuid4
from ..audit import log_event, verify_chain
from ..auth import revoke_sessions, role_required
from ..db import get_db, transaction
from ..documents_service import store

bp = Blueprint("admin", __name__, url_prefix="/api/admin")


@bp.get("/users")
@role_required("admin")
def users():
    rows = get_db().execute(
        "SELECT u.id, u.username, u.role, u.is_active, u.failed_logins, u.locked_until, "
        "u.created_at, u.key_version, (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id) "
        "AS active_sessions, (SELECT COUNT(*) FROM documents d WHERE d.owner_id=u.id) AS owned_docs "
        "FROM users u ORDER BY u.username").fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


@bp.post("/users/<user_id>/<action>")
@role_required("admin")
def set_active(user_id, action):
    if action not in ("disable", "enable") or not valid_uuid4(user_id):
        abort(404, "Not found")
    if user_id == g.user["id"]:
        abort(400, "Admins cannot disable themselves")
    with transaction() as db:
        cur = db.execute("UPDATE users SET is_active=?, failed_logins=0, locked_until=0 WHERE id=?",
                         (1 if action == "enable" else 0, user_id))
        if cur.rowcount == 0:
            abort(404, "User not found")
        if action == "disable":
            revoke_sessions(user_id)  # compromise response: kill sessions immediately
        log_event(f"user_{action}", "success", target_type="user", target_id=user_id)
    return jsonify({"ok": True})


@bp.get("/audit")
@role_required("admin")
def audit():
    limit = min(max(int(request.args.get("limit", 200)), 1), 1000)
    clauses, params = [], []
    for field in ("action", "outcome", "actor_username", "target_id"):
        v = request.args.get(field)
        if v:
            clauses.append(f"{field}=?")
            params.append(v)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = get_db().execute(f"SELECT * FROM audit_log {where} ORDER BY seq DESC LIMIT ?",
                            (*params, limit)).fetchall()
    log_event("audit_view", "success", details={"filters": dict(request.args)})
    return jsonify({"entries": [dict(r) for r in rows]})


@bp.get("/audit/verify")
@role_required("admin")
def audit_verify():
    result = verify_chain()
    log_event("audit_verify", "success" if result["valid"] else "failure",
              details={"valid": result["valid"], "issues": len(result["issues"]),
                       "entries": result["total_entries"]})
    return jsonify(result)


@bp.get("/audit/suspicious")
@role_required("admin")
def suspicious():
    """Simple detection heuristics to help an investigator separate normal from suspicious."""
    since = time.time() - 24 * 3600
    db = get_db()
    from datetime import datetime, timezone
    since_iso = datetime.fromtimestamp(since, timezone.utc).isoformat()
    denied = db.execute(
        "SELECT actor_username, COUNT(*) AS n, COUNT(DISTINCT target_id) AS distinct_targets "
        "FROM audit_log WHERE outcome='denied' AND action='access_denied' AND timestamp>=? "
        "GROUP BY actor_username HAVING n>=3 ORDER BY n DESC", (since_iso,)).fetchall()
    failed = db.execute(
        "SELECT json_extract(details,'$.username') AS username, COUNT(*) AS n FROM audit_log "
        "WHERE action='login' AND outcome IN ('failure','denied') AND timestamp>=? "
        "GROUP BY username HAVING n>=3 ORDER BY n DESC", (since_iso,)).fetchall()
    integrity = db.execute(
        "SELECT target_id, COUNT(*) AS n FROM audit_log WHERE action='integrity_violation' "
        "AND timestamp>=? GROUP BY target_id", (since_iso,)).fetchall()
    return jsonify({"window_hours": 24,
                    "repeated_access_denials": [dict(r) for r in denied],
                    "repeated_login_failures": [dict(r) for r in failed],
                    "integrity_violations": [dict(r) for r in integrity]})


@bp.get("/documents")
@role_required("admin")
def documents_inventory():
    """Metadata-only inventory: no filenames (they are encrypted), no content."""
    rows = get_db().execute(
        "SELECT d.id, u.username AS owner, d.ciphertext_size, d.ciphertext_sha256, d.version, "
        "d.dek_version, d.created_at, d.updated_at, (SELECT COUNT(*) FROM acl a WHERE "
        "a.document_id=d.id) AS principals FROM documents d JOIN users u ON u.id=d.owner_id "
        "ORDER BY d.created_at").fetchall()
    return jsonify({"documents": [dict(r) for r in rows]})


@bp.post("/storage/verify")
@role_required("admin")
def storage_verify():
    """Keyless integrity scan: SHA-256 of each ciphertext blob vs. the DB record.
    Admin can detect tampering WITHOUT being able to decrypt anything."""
    db = get_db()
    docs = db.execute("SELECT id, blob_id, ciphertext_sha256 FROM documents").fetchall()
    known = {d["blob_id"] for d in docs}
    results = []
    for d in docs:
        try:
            ok = cs.constant_time_eq(cs.sha256_hex(store().read(d["blob_id"])), d["ciphertext_sha256"])
            status = "ok" if ok else "TAMPERED"
        except FileNotFoundError:
            status = "MISSING"
        results.append({"document_id": d["id"], "status": status})
    orphans = [b for b in store().list_ids() if b not in known]
    bad = [r for r in results if r["status"] != "ok"]
    log_event("storage_verify", "success" if not bad else "failure",
              details={"checked": len(results), "problems": len(bad), "orphans": len(orphans)})
    return jsonify({"checked": len(results), "problems": bad, "orphan_blobs": len(orphans),
                    "results": results})
