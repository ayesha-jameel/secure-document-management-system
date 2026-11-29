"""Authentication: Argon2id passwords, short-lived JWTs in HttpOnly cookies,
server-side sessions (instant invalidation), double-submit CSRF tokens."""
import base64
import functools
import secrets
import time
import uuid

import jwt
from flask import abort, current_app, g, request

from . import crypto_service as cs
from .audit import log_event
from .db import get_db

AT_COOKIE = "sdms_at"      # JWT access token       (HttpOnly)
SK_COOKIE = "sdms_sk"      # session key-unwrap key  (HttpOnly)
CSRF_COOKIE = "sdms_csrf"  # CSRF token              (readable by JS, double-submit)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(user, session_id: str, csrf: str) -> str:
    now = int(time.time())
    claims = {"sub": user["id"], "sid": session_id, "role": user["role"], "csrf": csrf,
              "iat": now, "nbf": now, "exp": now + current_app.config["ACCESS_TOKEN_TTL"],
              "iss": current_app.config["JWT_ISSUER"], "aud": current_app.config["JWT_AUDIENCE"],
              "jti": str(uuid.uuid4())}
    return jwt.encode(claims, current_app.config["JWT_SECRET"], algorithm="HS256")


def set_auth_cookies(resp, token: str, session_key: bytes | None, csrf: str):
    cfg = current_app.config
    common = dict(secure=cfg["COOKIE_SECURE"], samesite="Strict", path="/api")
    resp.set_cookie(AT_COOKIE, token, httponly=True, max_age=cfg["ACCESS_TOKEN_TTL"], **common)
    if session_key is not None:
        resp.set_cookie(SK_COOKIE, _b64e(session_key), httponly=True,
                        max_age=cfg["SESSION_MAX_AGE"], **common)
    resp.set_cookie(CSRF_COOKIE, csrf, httponly=False, max_age=cfg["SESSION_MAX_AGE"],
                    secure=cfg["COOKIE_SECURE"], samesite="Strict", path="/")


def clear_auth_cookies(resp):
    for name, path in ((AT_COOKIE, "/api"), (SK_COOKIE, "/api"), (CSRF_COOKIE, "/")):
        resp.delete_cookie(name, path=path, samesite="Strict", secure=current_app.config["COOKIE_SECURE"])


def create_session(user, priv_der: bytes):
    """Create a server-side session. The decrypted private key is immediately re-encrypted
    under a fresh random session key that is only ever held by the client cookie."""
    sid = str(uuid.uuid4())
    session_key = cs.new_key()
    nonce, ct = cs.session_wrap_private_key(priv_der, session_key, sid)
    now = time.time()
    get_db().execute(
        "INSERT INTO sessions (id, user_id, enc_private_key, nonce, created_at, expires_at, "
        "last_seen, ip) VALUES (?,?,?,?,?,?,?,?)",
        (sid, user["id"], ct, nonce, now, now + current_app.config["SESSION_MAX_AGE"], now,
         request.remote_addr))
    csrf = secrets.token_urlsafe(32)
    return sid, session_key, csrf


def revoke_sessions(user_id: str, except_sid: str | None = None):
    db = get_db()
    if except_sid:
        db.execute("DELETE FROM sessions WHERE user_id=? AND id<>?", (user_id, except_sid))
    else:
        db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def _authenticate():
    token = request.cookies.get(AT_COOKIE)
    if not token:
        abort(401, "Authentication required")
    cfg = current_app.config
    try:
        claims = jwt.decode(token, cfg["JWT_SECRET"], algorithms=["HS256"],  # pinned: no alg=none
                            audience=cfg["JWT_AUDIENCE"], issuer=cfg["JWT_ISSUER"],
                            options={"require": ["exp", "iat", "sub", "sid", "csrf"]})
    except jwt.ExpiredSignatureError:
        abort(401, "Session expired")
    except jwt.InvalidTokenError as exc:
        log_event("token_invalid", "denied", details={"reason": type(exc).__name__,
                                                      "path": request.path})
        abort(401, "Invalid token")

    db = get_db()
    sess = db.execute("SELECT * FROM sessions WHERE id=? AND user_id=?",
                      (claims["sid"], claims["sub"])).fetchone()
    if sess is None or sess["expires_at"] < time.time():
        abort(401, "Session revoked or expired")
    user = db.execute("SELECT * FROM users WHERE id=?", (claims["sub"],)).fetchone()
    if user is None or not user["is_active"]:
        abort(401, "Account disabled")
    if user["role"] != claims["role"]:  # role changed since token was issued
        abort(401, "Session invalid")

    if request.method not in SAFE_METHODS:
        header = request.headers.get("X-CSRF-Token", "")
        cookie = request.cookies.get(CSRF_COOKIE, "")
        if not (header and cs.constant_time_eq(header, cookie)
                and cs.constant_time_eq(header, claims["csrf"])):
            g.user = user
            log_event("csrf_rejected", "denied", details={"path": request.path})
            abort(403, "CSRF token missing or invalid")

    g.user, g.session, g.claims = user, sess, claims
    db.execute("UPDATE sessions SET last_seen=? WHERE id=?", (time.time(), sess["id"]))
    # Sliding renewal of the short-lived JWT, bounded by the absolute session lifetime.
    if claims["exp"] - time.time() < cfg["RENEW_WINDOW"]:
        g.renew_token = issue_token(user, sess["id"], claims["csrf"])


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        _authenticate()
        return fn(*a, **kw)
    return wrapper


def role_required(*roles):
    """RBAC gate (system roles). Document roles are enforced separately in acl.py."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            _authenticate()
            if g.user["role"] not in roles:
                log_event("access_denied", "denied", target_type="endpoint",
                          target_id=request.path, details={"reason": "role_required",
                                                           "required": list(roles)})
                abort(403, "Insufficient role")
            return fn(*a, **kw)
        return wrapper
    return deco


def current_private_key() -> bytes:
    """Recover this session's private key using the session key from the HttpOnly cookie."""
    raw = request.cookies.get(SK_COOKIE)
    if not raw:
        abort(401, "Session key missing - please log in again")
    try:
        sk = _b64d(raw)
        return cs.session_unwrap_private_key(sk, g.session["nonce"], g.session["enc_private_key"],
                                             g.session["id"])
    except Exception:
        abort(401, "Session key invalid - please log in again")
