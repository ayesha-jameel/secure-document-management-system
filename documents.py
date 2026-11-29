import time
import unicodedata
import uuid
from urllib.parse import quote

from flask import Blueprint, Response, abort, g, jsonify, request

from .. import crypto_service as cs
from ..acl import authorize, purge_expired_grants, valid_uuid4
from ..audit import log_event
from ..auth import current_private_key, login_required
from ..db import get_db, transaction
from ..documents_service import (check_integrity, get_dek, is_intact, store, write_new_version)

bp = Blueprint("documents", __name__, url_prefix="/api/documents")


def clean_filename(name: str) -> str:
    name = unicodedata.normalize("NFKC", name or "").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*').strip(" .")
    return (name or "unnamed")[:200]


def _read_upload():
    f = request.files.get("file")
    if f is None:
        abort(400, "multipart field 'file' is required")
    data = f.read()
    if not data:
        abort(400, "Empty file")
    return f, data


def _summary(doc, role, meta, acl_entry=None):
    out = {"id": doc["id"], "role": role, "version": doc["version"],
           "dek_version": doc["dek_version"], "ciphertext_sha256": doc["ciphertext_sha256"],
           "ciphertext_size": doc["ciphertext_size"], "created_at": doc["created_at"],
           "updated_at": doc["updated_at"], "needs_rotation": bool(doc["needs_rotation"])}
    if meta:
        out.update({"filename": meta["filename"], "content_type": meta["content_type"],
                    "size": meta["size"], "plaintext_sha256": meta["sha256"]})
    else:
        out.update({"filename": None, "key_unavailable": True})
    if acl_entry is not None:
        out["expires_at"] = acl_entry["expires_at"]
    return out


def _decrypt_meta(doc, priv):
    try:
        dek = get_dek(doc["id"], g.user["id"], priv)
        return cs.decrypt_metadata(dek, doc["meta_nonce"], doc["enc_metadata"], doc["id"],
                                   doc["version"])
    except Exception:
        return None


# ------------------------------------------------------------------ list / create
@bp.get("")
@login_required
def list_documents():
    purge_expired_grants()
    priv = current_private_key()
    rows = get_db().execute(
        "SELECT d.*, a.role AS my_role, a.expires_at AS my_expiry, o.username AS owner_name "
        "FROM acl a JOIN documents d ON d.id=a.document_id JOIN users o ON o.id=d.owner_id "
        "WHERE a.user_id=? ORDER BY d.updated_at DESC", (g.user["id"],)).fetchall()
    owned, shared = [], []
    for d in rows:
        item = _summary(d, d["my_role"], _decrypt_meta(d, priv))
        item["owner"] = d["owner_name"]
        item["expires_at"] = d["my_expiry"]
        (owned if d["my_role"] == "owner" else shared).append(item)
    return jsonify({"owned": owned, "shared": shared})


@bp.post("")
@login_required
def upload():
    f, data = _read_upload()
    doc_id = str(uuid.uuid4())
    meta = {"filename": clean_filename(f.filename), "size": len(data),
            "content_type": (f.mimetype or "application/octet-stream")[:100],
            "sha256": cs.sha256_hex(data)}
    now = time.time()
    with transaction() as db:
        # placeholder row so the ACL foreign key exists; overwritten by write_new_version
        db.execute("INSERT INTO documents (id, owner_id, blob_id, enc_metadata, meta_nonce, "
                   "ciphertext_sha256, ciphertext_size, created_at, updated_at, updated_by) "
                   "VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (doc_id, g.user["id"], str(uuid.uuid4()), b"", b"", "", 0, now, now,
                    g.user["id"]))
        db.execute("INSERT INTO acl (document_id, user_id, role, granted_by, granted_at) "
                   "VALUES (?,?,?,?,?)", (doc_id, g.user["id"], "owner", g.user["id"], now))
        info = write_new_version(doc_id, data, meta, version=1, dek_version=1,
                                 actor_id=g.user["id"])
        log_event("upload", "success", target_type="document", target_id=doc_id,
                  details={"size": len(data), "ciphertext_sha256": info["blob_sha256"]})
    doc = get_db().execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    return jsonify({"document": _summary(doc, "owner", meta),
                    "encryption": {"cipher": "AES-256-GCM", "dek": "256-bit random, per document",
                                   "key_wrap": "RSA-3072-OAEP-SHA256",
                                   "wrapped_for_users": info["recipients"],
                                   "storage_name": "random UUID (filename encrypted in DB)",
                                   "ciphertext_sha256": info["blob_sha256"]}}), 201


# ------------------------------------------------------------------ read
@bp.get("/<doc_id>")
@login_required
def get_document(doc_id):
    doc, entry = authorize(doc_id, "read")
    meta = _decrypt_meta(doc, current_private_key())
    out = _summary(doc, entry["role"], meta, entry)
    log_event("metadata_read", "success", target_type="document", target_id=doc_id)
    return jsonify({"document": out})


@bp.get("/<doc_id>/download")
@login_required
def download(doc_id):
    doc, entry = authorize(doc_id, "download")
    priv = current_private_key()
    if entry["role"] == "owner" and doc["needs_rotation"]:
        _rotate(doc, priv, reason="pending_after_expiry")
        doc = get_db().execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    dek = get_dek(doc_id, g.user["id"], priv)
    result, plaintext, meta = check_integrity(doc, dek)
    if not is_intact(result):
        log_event("integrity_violation", "failure", target_type="document", target_id=doc_id,
                  details=result)
        return jsonify({"error": "Integrity check failed - the stored document has been "
                                 "modified or corrupted and will not be served.",
                        "integrity": result}), 409
    log_event("download", "success", target_type="document", target_id=doc_id,
              details={"version": doc["version"], "role": entry["role"]})
    fname = meta["filename"]
    ascii_name = fname.encode("ascii", "ignore").decode() or "download"
    ascii_name = ascii_name.replace('"', "")
    return Response(plaintext, mimetype="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename=\"{ascii_name}\"; "
                               f"filename*=UTF-8''{quote(fname)}",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Document-SHA256": meta["sha256"],
        "X-Document-Content-Type": meta["content_type"],
    })


@bp.post("/<doc_id>/verify")
@login_required
def verify(doc_id):
    doc, _entry = authorize(doc_id, "verify")
    dek = get_dek(doc_id, g.user["id"], current_private_key())
    result, _pt, _meta = check_integrity(doc, dek)
    ok = is_intact(result)
    log_event("integrity_check", "success" if ok else "failure", target_type="document",
              target_id=doc_id, details=result)
    return jsonify({"intact": ok, "checks": result, "ciphertext_sha256": doc["ciphertext_sha256"]})


# ------------------------------------------------------------------ write
@bp.put("/<doc_id>/content")
@login_required
def update_content(doc_id):
    doc, entry = authorize(doc_id, "update")
    f, data = _read_upload()
    priv = current_private_key()
    dek = get_dek(doc_id, g.user["id"], priv)
    old_meta = cs.decrypt_metadata(dek, doc["meta_nonce"], doc["enc_metadata"], doc_id, doc["version"])
    meta = {"filename": old_meta["filename"], "size": len(data),
            "content_type": (f.mimetype or old_meta["content_type"])[:100],
            "sha256": cs.sha256_hex(data)}
    with transaction():
        info = write_new_version(doc_id, data, meta, version=doc["version"] + 1,
                                 dek_version=doc["dek_version"] + 1, actor_id=g.user["id"])
        log_event("content_update", "success", target_type="document", target_id=doc_id,
                  details={"new_version": doc["version"] + 1, "role": entry["role"],
                           "ciphertext_sha256": info["blob_sha256"]})
    store().delete(doc["blob_id"])
    return jsonify({"ok": True, "version": doc["version"] + 1, **info})


@bp.patch("/<doc_id>")
@login_required
def rename(doc_id):
    doc, entry = authorize(doc_id, "rename")
    data = request.get_json(silent=True) or {}
    new_name = clean_filename(str(data.get("filename", "")))
    dek = get_dek(doc_id, g.user["id"], current_private_key())
    meta = cs.decrypt_metadata(dek, doc["meta_nonce"], doc["enc_metadata"], doc_id, doc["version"])
    meta["filename"] = new_name
    nonce, enc = cs.encrypt_metadata(dek, meta, doc_id, doc["version"])
    with transaction() as db:
        db.execute("UPDATE documents SET enc_metadata=?, meta_nonce=?, updated_at=?, updated_by=? "
                   "WHERE id=?", (enc, nonce, time.time(), g.user["id"], doc_id))
        log_event("metadata_update", "success", target_type="document", target_id=doc_id,
                  details={"field": "filename", "role": entry["role"]})
    return jsonify({"ok": True, "filename": new_name})


@bp.delete("/<doc_id>")
@login_required
def delete(doc_id):
    doc, _entry = authorize(doc_id, "delete")
    with transaction() as db:
        db.execute("DELETE FROM documents WHERE id=?", (doc_id,))  # cascades ACL + wrapped keys
        log_event("delete", "success", target_type="document", target_id=doc_id)
    # Crypto-shredding: once every wrapped DEK is gone, any surviving copy of the blob
    # (backups, SSD remnants) is undecryptable.
    store().delete(doc["blob_id"])
    return jsonify({"ok": True})


# ------------------------------------------------------------------ sharing
@bp.get("/<doc_id>/shares")
@login_required
def list_shares(doc_id):
    authorize(doc_id, "list_shares")
    rows = get_db().execute(
        "SELECT a.user_id, u.username, a.role, a.granted_at, a.expires_at FROM acl a "
        "JOIN users u ON u.id=a.user_id WHERE a.document_id=? ORDER BY a.role, u.username",
        (doc_id,)).fetchall()
    return jsonify({"shares": [dict(r) for r in rows]})


@bp.post("/<doc_id>/shares")
@login_required
def share(doc_id):
    doc, _entry = authorize(doc_id, "share")
    data = request.get_json(silent=True) or {}
    username, role = str(data.get("username", ""))[:64], data.get("role")
    expires_at = data.get("expires_at")
    if role not in ("viewer", "editor"):
        abort(400, "role must be 'viewer' or 'editor'")
    if expires_at is not None:
        try:
            expires_at = float(expires_at)
        except (TypeError, ValueError):
            abort(400, "expires_at must be a UNIX timestamp")
        if expires_at <= time.time():
            abort(400, "expires_at must be in the future")
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE username=? AND is_active=1",
                        (username,)).fetchone()
    if target is None:
        log_event("share_grant", "failure", target_type="document", target_id=doc_id,
                  details={"reason": "unknown_grantee"})
        abort(404, "User not found")
    if target["id"] == g.user["id"]:
        abort(400, "You already own this document")
    # Owner unwraps the DEK with their own private key and re-wraps it for the grantee's
    # PUBLIC key. The server never needs a master key that could decrypt everything.
    dek = get_dek(doc_id, g.user["id"], current_private_key())
    wrapped = cs.wrap_dek(target["public_key_pem"], dek)
    with transaction() as db:
        db.execute("INSERT INTO acl (document_id, user_id, role, granted_by, granted_at, expires_at) "
                   "VALUES (?,?,?,?,?,?) ON CONFLICT(document_id, user_id) DO UPDATE SET "
                   "role=excluded.role, granted_by=excluded.granted_by, "
                   "granted_at=excluded.granted_at, expires_at=excluded.expires_at",
                   (doc_id, target["id"], role, g.user["id"], time.time(), expires_at))
        db.execute("INSERT OR REPLACE INTO document_keys (document_id, user_id, wrapped_dek, "
                   "dek_version) VALUES (?,?,?,?)", (doc_id, target["id"], wrapped, doc["dek_version"]))
        log_event("share_grant", "success", target_type="document", target_id=doc_id,
                  details={"grantee_id": target["id"], "grantee": target["username"],
                           "role": role, "expires_at": expires_at})
    return jsonify({"ok": True, "grantee": target["username"], "role": role,
                    "expires_at": expires_at}), 201


def _rotate(doc, priv, reason):
    """Re-encrypt the current content under a brand-new DEK for the remaining recipients."""
    dek = get_dek(doc["id"], g.user["id"], priv)
    result, plaintext, meta = check_integrity(doc, dek)
    if not is_intact(result):
        abort(409, "Cannot rotate: stored document failed integrity verification")
    with transaction():
        info = write_new_version(doc["id"], plaintext, meta, version=doc["version"] + 1,
                                 dek_version=doc["dek_version"] + 1, actor_id=g.user["id"])
        log_event("key_rotation", "success", target_type="document", target_id=doc["id"],
                  details={"reason": reason, "new_dek_version": info["dek_version"],
                           "recipients": info["recipients"]})
    store().delete(doc["blob_id"])
    return info


@bp.delete("/<doc_id>/shares/<user_id>")
@login_required
def revoke(doc_id, user_id):
    doc, _entry = authorize(doc_id, "revoke")
    if not valid_uuid4(user_id):
        abort(400, "Invalid user id")
    db = get_db()
    grant = db.execute("SELECT a.role, u.username FROM acl a JOIN users u ON u.id=a.user_id "
                       "WHERE a.document_id=? AND a.user_id=?", (doc_id, user_id)).fetchone()
    if grant is None:
        abort(404, "No such share")
    if grant["role"] == "owner":
        abort(400, "The owner's access cannot be revoked")
    priv = current_private_key()
    with transaction() as db:
        db.execute("DELETE FROM acl WHERE document_id=? AND user_id=?", (doc_id, user_id))
        db.execute("DELETE FROM document_keys WHERE document_id=? AND user_id=?", (doc_id, user_id))
        log_event("share_revoke", "success", target_type="document", target_id=doc_id,
                  details={"revoked_user_id": user_id, "revoked_user": grant["username"],
                           "previous_role": grant["role"]})
    # Step 2: cryptographic revocation - new DEK so a retained old wrapped key is useless.
    doc = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    info = _rotate(doc, priv, reason="revocation")
    return jsonify({"ok": True, "revoked": grant["username"], "dek_rotated": True,
                    "new_dek_version": info["dek_version"]})


@bp.post("/<doc_id>/rotate-key")
@login_required
def rotate(doc_id):
    doc, _entry = authorize(doc_id, "rotate")
    info = _rotate(doc, current_private_key(), reason="manual")
    return jsonify({"ok": True, **info})
