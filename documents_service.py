"""Envelope-encryption workflow for documents (encrypt, decrypt, re-key)."""
import time

from flask import abort, current_app

from . import crypto_service as cs
from .audit import log_event
from .db import get_db
from .storage import BlobStore


def store() -> BlobStore:
    return BlobStore(current_app.config["STORAGE_DIR"])


def current_recipients(doc_id: str):
    """Users who must be able to decrypt the next version: every non-expired ACL entry."""
    return get_db().execute(
        "SELECT u.id, u.public_key_pem FROM acl a JOIN users u ON u.id=a.user_id "
        "WHERE a.document_id=? AND (a.expires_at IS NULL OR a.expires_at > ?) AND u.is_active=1",
        (doc_id, time.time())).fetchall()


def get_dek(doc_id: str, user_id: str, priv_der: bytes) -> bytes:
    row = get_db().execute("SELECT wrapped_dek FROM document_keys WHERE document_id=? AND user_id=?",
                           (doc_id, user_id)).fetchone()
    if row is None:
        # ACL says yes but no key material: cryptographic access is impossible (defence in depth).
        log_event("decrypt_failed", "failure", target_type="document", target_id=doc_id,
                  details={"reason": "no_wrapped_key_for_user"})
        abort(403, "No key material available for this user")
    return cs.unwrap_dek(priv_der, row["wrapped_dek"])


def write_new_version(doc_id: str, plaintext: bytes, meta: dict, version: int, dek_version: int,
                      actor_id: str):
    """Encrypt plaintext under a FRESH DEK and wrap it for all current recipients.
    Used for create, content update and key rotation (so revocation is cryptographic)."""
    dek = cs.new_key()
    blob = cs.encrypt_blob(dek, plaintext, doc_id, version)
    meta_nonce, enc_meta = cs.encrypt_metadata(dek, meta, doc_id, version)
    blob_id = store().new_id()
    store().write(blob_id, blob)

    db = get_db()
    now = time.time()
    db.execute(
        "UPDATE documents SET blob_id=?, enc_metadata=?, meta_nonce=?, ciphertext_sha256=?, "
        "ciphertext_size=?, version=?, dek_version=?, needs_rotation=0, updated_at=?, updated_by=? "
        "WHERE id=?",
        (blob_id, enc_meta, meta_nonce, cs.sha256_hex(blob), len(blob), version, dek_version,
         now, actor_id, doc_id))
    db.execute("DELETE FROM document_keys WHERE document_id=?", (doc_id,))
    recipients = current_recipients(doc_id)
    for r in recipients:
        db.execute("INSERT INTO document_keys (document_id, user_id, wrapped_dek, dek_version) "
                   "VALUES (?,?,?,?)", (doc_id, r["id"], cs.wrap_dek(r["public_key_pem"], dek),
                                        dek_version))
    # NOTE: the caller deletes the previous blob only AFTER the DB transaction commits,
    # so a failed commit can never leave a document pointing at a deleted blob.
    del dek  # best effort; Python cannot guarantee memory zeroisation (documented limitation)
    return {"blob_sha256": cs.sha256_hex(blob), "recipients": len(recipients),
            "dek_version": dek_version}


def check_integrity(doc, dek: bytes | None):
    """Layered integrity verification.
      1. SHA-256(ciphertext on disk) == value recorded in DB   (no key needed; admin can scan)
      2. AES-GCM tag verifies with AAD bound to doc id+version (needs DEK)
      3. SHA-256(plaintext) == value inside encrypted metadata (end-to-end check)"""
    result = {"blob_present": False, "ciphertext_sha256_ok": None, "aead_tag_ok": None,
              "plaintext_sha256_ok": None}
    try:
        blob = store().read(doc["blob_id"])
        result["blob_present"] = True
    except FileNotFoundError:
        return result, None, None
    result["ciphertext_sha256_ok"] = cs.constant_time_eq(cs.sha256_hex(blob), doc["ciphertext_sha256"])
    if dek is None:
        return result, None, None
    try:
        meta = cs.decrypt_metadata(dek, doc["meta_nonce"], doc["enc_metadata"], doc["id"], doc["version"])
        plaintext = cs.decrypt_blob(dek, blob, doc["id"], doc["version"])
        result["aead_tag_ok"] = True
        result["plaintext_sha256_ok"] = cs.constant_time_eq(cs.sha256_hex(plaintext),
                                                            meta["sha256"])
        return result, plaintext, meta
    except cs.IntegrityError:
        result["aead_tag_ok"] = False
        return result, None, None


def is_intact(result) -> bool:
    return bool(result["blob_present"] and result["ciphertext_sha256_ok"]
                and result["aead_tag_ok"] is not False and result["plaintext_sha256_ok"] is not False)
