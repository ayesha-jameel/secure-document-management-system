import os

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from .config import Config
from .db import close_db, init_db


def create_app(config_overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    os.makedirs(app.config["DATA_DIR"], mode=0o700, exist_ok=True)
    os.makedirs(app.config["STORAGE_DIR"], mode=0o700, exist_ok=True)
    init_db(app.config["DB_PATH"])
    app.teardown_appcontext(close_db)

    from .routes.admin import bp as admin_bp
    from .routes.auth_routes import bp as auth_bp
    from .routes.documents import bp as docs_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(docs_bp)
    app.register_blueprint(admin_bp)

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})

    @app.after_request
    def security_headers(resp):
        from .auth import AT_COOKIE
        token = g.pop("renew_token", None)
        if token:  # sliding session renewal
            resp.set_cookie(AT_COOKIE, token, httponly=True, secure=app.config["COOKIE_SECURE"],
                            samesite="Strict", path="/api", max_age=app.config["ACCESS_TOKEN_TTL"])
        resp.headers.setdefault("Cache-Control", "no-store")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    @app.errorhandler(HTTPException)
    def http_error(exc):
        if exc.code == 404 and request.path.startswith("/api/documents"):
            # Uniform body for every "not found" under /api/documents (router misses
            # included) so responses never act as an existence oracle.
            return jsonify({"error": "Document not found", "status": 404}), 404
        return jsonify({"error": exc.description, "status": exc.code}), exc.code

    @app.errorhandler(Exception)
    def unhandled(exc):  # never leak stack traces or internals to the client
        app.logger.exception("unhandled error")
        return jsonify({"error": "Internal server error", "status": 500}), 500

    return app
