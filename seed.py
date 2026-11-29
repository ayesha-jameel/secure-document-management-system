"""Seed the database with DUMMY test accounts and documents (no real secrets).

    python seed.py            # create if empty
    python seed.py --reset    # wipe data dir first

All seeded content is synthetic. Passwords below exist only for the demo.
"""
import io
import os
import shutil
import sys

from app import create_app
from app.config import Config

ACCOUNTS = [
    # username, password, role
    ("admin", "RootOfTrust#2026", "admin"),   # system admin - manages users, reads audit log
    ("alice", "Wonderland#2026!", "user"),    # document owner
    ("bob",   "Builder#Safe2026", "user"),    # editor on one doc, viewer on another
    ("eve",   "Eavesdrop#2026!!", "user"),    # unauthorised "attacker" account
]

DOCS = {
    "alice": [
        ("Q4_Financial_Report.txt", b"ACME Corp (fictional) - Q4 summary\nRevenue: 1,234,567 PKR (dummy)\n"
                                    b"CONFIDENTIAL: merger code name BLUEBIRD\n", "text/plain",
         [("bob", "viewer")]),
        ("Project_Roadmap.md", b"# Roadmap (dummy)\n- M1: design review\n- M2: security tests\n",
         "text/markdown", [("bob", "editor")]),
        ("Alice_Private_Notes.txt", b"Private notes - shared with nobody.\nSecret phrase: PURPLE-OTTER-42\n",
         "text/plain", []),
    ],
    "bob": [
        ("Bob_Draft.txt", b"Bob's draft essay on access control (dummy text).\n", "text/plain", []),
    ],
}


def main():
    if "--reset" in sys.argv and os.path.isdir(Config.DATA_DIR):
        shutil.rmtree(Config.DATA_DIR)
        print(f"[seed] wiped {Config.DATA_DIR}")
    app = create_app()
    from app.db import get_db, transaction
    from app.routes.auth_routes import create_user

    with app.app_context():
        if get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            print("[seed] database already seeded - use --reset to start over")
            return
        with app.test_request_context():
            with transaction():
                for username, password, role in ACCOUNTS:
                    create_user(username, password, role)
                    print(f"[seed] user {username:<6} role={role}")

    pw = {u: p for u, p, _ in ACCOUNTS}
    for owner, docs in DOCS.items():
        client = app.test_client()
        r = client.post("/api/auth/login", json={"username": owner, "password": pw[owner]},
                        base_url="https://localhost")
        assert r.status_code == 200, r.get_json()
        csrf = client.get_cookie("sdms_csrf").value
        for name, content, ctype, shares in docs:
            r = client.post("/api/documents", base_url="https://localhost",
                            headers={"X-CSRF-Token": csrf},
                            data={"file": (io.BytesIO(content), name, ctype)},
                            content_type="multipart/form-data")
            assert r.status_code == 201, r.get_json()
            doc_id = r.get_json()["document"]["id"]
            print(f"[seed] {owner} uploaded {name} -> {doc_id}")
            for grantee, role in shares:
                r = client.post(f"/api/documents/{doc_id}/shares", base_url="https://localhost",
                                headers={"X-CSRF-Token": csrf},
                                json={"username": grantee, "role": role})
                assert r.status_code == 201, r.get_json()
                print(f"[seed]   shared with {grantee} as {role}")
        client.post("/api/auth/logout", base_url="https://localhost", headers={"X-CSRF-Token": csrf})
    print("[seed] done")


if __name__ == "__main__":
    main()
