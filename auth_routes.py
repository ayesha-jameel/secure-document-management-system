import re
import time
import uuid

from flask import Blueprint, abort, current_app, g, jsonify, make_response, request

from .. import crypto_service as cs
from ..audit import log_event
from ..auth import (clear_auth_cookies, create_session, current_private_key, issue_token,
                    login_required, revoke_sessions, set_auth_cookies)
from ..db import get_db, transaction

bp = Blueprint("auth", __name__, url_prefix="/api/auth")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
GENERIC_LOGIN_ERROR = "Invalid username or password"


def _json():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "JSON body required")
    return data


def validate_password(password: str, username: str):
    if not isinstance(password, str) or len(password) < current_app.config["PASSWORD_MIN_LENGTH"]:
        abort(400, f"Password must be at least {current_app.config['PASSWORD_MIN_LENGTH']} characters")
    if len(password) > 256:
        abort(400, "Password too long")
    if username and username.lower() in password.lower():
        abort(400, "Password must not contain the username")


def public_user(u):
    return {"id": u["id"], "username": u["username"], "role": u["role"],
            "key_version": u["key_version"]}


def create_user(username: str, password: str, role: str = "user"):
    """Shared by the register endpoint and the seed script."""
    user_id = str(uuid.uuid4())
    priv_der, pub_pem = cs.generate_user_keypair()
    prot = cs.protect_private_key(priv_der, password, user_id)
    get_db().execute(
        "INSERT INTO users (id, username, password_hash, role, public_key_pem, enc_private_key, "
        "pk_kdf_salt, pk_nonce, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (user_id, username, cs.hash_password(password), role, pub_pem, prot["enc_private_key"],
         prot["pk_kdf_salt"], prot["pk_nonce"], time.time()))
    return user_id


@bp.post("/register")
def register():
    data = _json()
    username, password = data.get("username", ""), data.get("password", "")
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        abort(400, "Username must be 3-32 characters: letters, digits, _ . -")
    validate_password(password, username)
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        log_event("register", "failure", details={"username": username, "reason": "taken"})
        abort(409, "Username not available")
    # Role is never taken from the request (prevents mass-assignment privilege escalation).
    with transaction():
        user_id = create_user(username, password, "user")
        log_event("register", "success", target_type="user", target_id=user_id,
                  actor_id=user_id, actor_username=username)
    return jsonify({"id": user_id, "username": username, "role": "user"}), 201


@bp.post("/login")
def login():
    data = _json()
    username, password = str(data.get("username", ""))[:64], data.get("password", "")
    if not isinstance(password, str):
        abort(400, "Invalid request")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    now = time.time()

    if user is None:
        cs.verify_password(password, cs.DUMMY_PHC)  # equalise timing: no username oracle
        log_event("login", "failure", details={"username": username, "reason": "unknown_user"})
        abort(401, GENERIC_LOGIN_ERROR)
    if user["locked_until"] > now:
        log_event("login", "denied", target_type="user", target_id=user["id"],
                  details={"username": username, "reason": "account_locked"})
        abort(429, "Too many failed attempts. Try again later.")
    if not cs.verify_password(password, user["password_hash"]):
        fails = user["failed_logins"] + 1
        locked = now + current_app.config["LOGIN_LOCKOUT_SECONDS"] \
            if fails >= current_app.config["LOGIN_MAX_FAILURES"] else 0
        db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                   (0 if locked else fails, locked, user["id"]))
        log_event("login", "failure", target_type="user", target_id=user["id"],
                  details={"username": username, "reason": "bad_password",
                           "consecutive_failures": fails, "locked": bool(locked)})
        abort(401, GENERIC_LOGIN_ERROR)
    if not user["is_active"]:
        log_event("login", "denied", target_type="user", target_id=user["id"],
                  details={"username": username, "reason": "account_disabled"})
        abort(401, GENERIC_LOGIN_ERROR)

    priv_der = cs.recover_private_key(password, user)
    with transaction():
        db.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (user["id"],))
        db.execute("DELETE FROM sessions WHERE user_id=? AND expires_at < ?", (user["id"], now))
        sid, session_key, csrf = create_session(user, priv_der)
        log_event("login", "success", target_type="user", target_id=user["id"],
                  actor_id=user["id"], actor_username=user["username"], details={"session": sid[:8]})
    resp = make_response(jsonify({"user": public_user(user)}))
    set_auth_cookies(resp, issue_token(user, sid, csrf), session_key, csrf)
    return resp


@bp.post("/logout")
@login_required
def logout():
    with transaction():
        get_db().execute("DELETE FROM sessions WHERE id=?", (g.session["id"],))
        log_event("logout", "success", target_type="user", target_id=g.user["id"])
    resp = make_response(jsonify({"ok": True}))
    clear_auth_cookies(resp)
    return resp


@bp.get("/me")
@login_required
def me():
    return jsonify({"user": public_user(g.user)})


@bp.post("/change-password")
@login_required
def change_password():
    data = _json()
    old, new = data.get("old_password", ""), data.get("new_password", "")
    if not cs.verify_password(old, g.user["password_hash"]):
        log_event("password_change", "failure", target_type="user", target_id=g.user["id"],
                  details={"reason": "bad_current_password"})
        abort(403, "Current password is incorrect")
    validate_password(new, g.user["username"])
    priv_der = current_private_key()
    prot = cs.protect_private_key(priv_der, new, g.user["id"])  # re-wrap; documents untouched
    with transaction() as db:
        db.execute("UPDATE users SET password_hash=?, enc_private_key=?, pk_kdf_salt=?, pk_nonce=? "
                   "WHERE id=?", (cs.hash_password(new), prot["enc_private_key"],
                                  prot["pk_kdf_salt"], prot["pk_nonce"], g.user["id"]))
        revoke_sessions(g.user["id"], except_sid=g.session["id"])
        log_event("password_change", "success", target_type="user", target_id=g.user["id"],
                  details={"other_sessions_revoked": True})
    return jsonify({"ok": True})


@bp.post("/rotate-keys")
@login_required
def rotate_keys():
    """Suspected key compromise: generate a new RSA key pair and re-wrap every DEK the
    user holds. The old private key becomes useless for future versions."""
    data = _json()
    password = data.get("password", "")
    if not cs.verify_password(password, g.user["password_hash"]):
        abort(403, "Password is incorrect")
    old_priv = current_private_key()
    new_priv, new_pub = cs.generate_user_keypair()
    prot = cs.protect_private_key(new_priv, password, g.user["id"])
    with transaction() as db:
        rows = db.execute("SELECT document_id, wrapped_dek FROM document_keys WHERE user_id=?",
                          (g.user["id"],)).fetchall()
        for r in rows:
            dek = cs.unwrap_dek(old_priv, r["wrapped_dek"])
            db.execute("UPDATE document_keys SET wrapped_dek=? WHERE document_id=? AND user_id=?",
                       (cs.wrap_dek(new_pub, dek), r["document_id"], g.user["id"]))
        db.execute("UPDATE users SET public_key_pem=?, enc_private_key=?, pk_kdf_salt=?, "
                   "pk_nonce=?, key_version=key_version+1 WHERE id=?",
                   (new_pub, prot["enc_private_key"], prot["pk_kdf_salt"], prot["pk_nonce"],
                    g.user["id"]))
        revoke_sessions(g.user["id"])  # including this one: force re-login with new key
        log_event("key_rotation", "success", target_type="user", target_id=g.user["id"],
                  details={"rewrapped_documents": len(rows)})
    resp = make_response(jsonify({"ok": True, "rewrapped_documents": len(rows)}))
    clear_auth_cookies(resp)
    return resp
