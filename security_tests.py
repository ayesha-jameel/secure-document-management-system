#!/usr/bin/env python3
"""SDMS automated security test suite - 7 adversarial scenarios (CS3002 Part 3).

Runs ONLY against your own local instance with seeded dummy data. Several tests act as an
attacker with direct access to the database file and blob storage (out-of-band tampering),
so the suite must run on a throw-away data directory: use tests/run_security_tests.sh.

    SDMS_BASE_URL=http://127.0.0.1:5000 SDMS_DATA_DIR=/path/to/data python3 tests/security_tests.py

Outputs: console log + tests/evidence/security_test_results.json + security_test_report.md
"""
import base64
import datetime as dt
import glob
import json
import math
import os
import shutil
import sqlite3
import sys
import time
import uuid
from collections import Counter

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))
from app import crypto_service as cs  # noqa: E402  (used only to play the attacker role)
from app.audit import compute_hash  # noqa: E402

BASE = os.environ.get("SDMS_BASE_URL", "http://127.0.0.1:5000")
DATA = os.path.abspath(os.environ.get("SDMS_DATA_DIR", os.path.join(HERE, "..", "backend", "data")))
DB_PATH = os.path.join(DATA, "sdms.db")
STORAGE = os.environ.get("SDMS_STORAGE_DIR", os.path.join(DATA, "secure_storage"))
ANCHOR = os.path.join(DATA, "audit_anchor.json")
EVIDENCE_DIR = os.path.join(HERE, "evidence")

PASSWORDS = {"admin": "RootOfTrust#2026", "alice": "Wonderland#2026!",
             "bob": "Builder#Safe2026", "eve": "Eavesdrop#2026!!"}

RESULTS = []


# ============================================================ helpers
class Client:
    """Minimal API client. Cookies are carried manually because the server sets
    Secure cookies, which Python's cookie jar will not replay over plain http."""

    def __init__(self, username=None):
        self.username, self.cookies = username, {}
        if username:
            r = self.req("POST", "/api/auth/login",
                         json={"username": username, "password": PASSWORDS[username]})
            assert r.status_code == 200, f"login {username} failed: {r.text}"

    def req(self, method, path, csrf=True, **kw):
        headers = kw.pop("headers", {})
        if csrf and method not in ("GET", "HEAD") and "sdms_csrf" in self.cookies:
            headers["X-CSRF-Token"] = self.cookies["sdms_csrf"]
        r = requests.request(method, BASE + path, cookies=self.cookies, headers=headers,
                             timeout=30, **kw)
        for c in r.cookies:
            self.cookies[c.name] = c.value
        return r

    def get(self, p, **kw): return self.req("GET", p, **kw)
    def post(self, p, **kw): return self.req("POST", p, **kw)
    def put(self, p, **kw): return self.req("PUT", p, **kw)
    def patch(self, p, **kw): return self.req("PATCH", p, **kw)
    def delete(self, p, **kw): return self.req("DELETE", p, **kw)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def doc_id_by_name(owner_client, name):
    j = owner_client.get("/api/documents").json()
    for d in j["owned"] + j["shared"]:
        if d["filename"] == name:
            return d["id"]
    raise KeyError(name)


def user_id(username):
    with db() as c:
        return c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()[0]


def last_audit(n=5, action=None):
    with db() as c:
        q = "SELECT seq, actor_username, action, target_id, outcome, details FROM audit_log"
        args = ()
        if action:
            q += " WHERE action=?"
            args = (action,)
        rows = c.execute(q + " ORDER BY seq DESC LIMIT ?", (*args, n)).fetchall()
    return [f"#{r['seq']} {r['actor_username']} {r['action']} {r['outcome']} "
            f"target={str(r['target_id'])[:8]}.. {r['details']}" for r in rows]


class Scenario:
    def __init__(self, number, title, threat, asset):
        self.rec = {"number": number, "title": title, "threat": threat, "asset": asset,
                    "steps": [], "evidence": [], "limitations": [], "passed": True}
        print("\n" + "=" * 92 + f"\n SCENARIO {number}: {title}\n" + "=" * 92)
        print(f" Threat : {threat}\n Asset  : {asset}\n")

    def check(self, description, expected, actual, ok):
        mark = "PASS" if ok else "FAIL"
        self.rec["steps"].append({"step": description, "expected": expected, "actual": actual,
                                  "result": mark})
        if not ok:
            self.rec["passed"] = False
        print(f"  [{mark}] {description}\n         expected: {expected}\n         actual  : {actual}")

    def evidence(self, label, lines):
        lines = lines if isinstance(lines, list) else [lines]
        self.rec["evidence"].append({"label": label, "lines": [str(x) for x in lines]})
        print(f"  -- evidence: {label}")
        for line in lines:
            print(f"     {line}")

    def limitation(self, text):
        self.rec["limitations"].append(text)

    def done(self):
        RESULTS.append(self.rec)
        print(f"\n  >>> Scenario {self.rec['number']} {'PASSED' if self.rec['passed'] else 'FAILED'}")


def status_is(r, *codes):
    return r.status_code in codes


def short(r):
    try:
        body = r.json()
        body = body.get("error", body)
    except ValueError:
        body = r.text[:80]
    return f"HTTP {r.status_code} {json.dumps(body)[:110]}"


# ============================================================ snapshot / restore (attacker sandbox)
def snapshot(tag):
    path = os.path.join(DATA, f".snap_{tag}.db")
    src, dst = sqlite3.connect(DB_PATH), sqlite3.connect(path)
    src.backup(dst)
    src.close(), dst.close()
    shutil.copy(ANCHOR, path + ".anchor")
    return path


def restore(path):
    src, dst = sqlite3.connect(path), sqlite3.connect(DB_PATH)
    src.backup(dst)
    src.close(), dst.close()
    shutil.copy(path + ".anchor", ANCHOR)


def drop_audit_triggers(conn):
    conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")


def recreate_audit_triggers(conn):
    conn.execute("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log "
                 "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;")
    conn.execute("CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log "
                 "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;")


# ============================================================ scenarios
def s1_unauthorized_access(alice, eve):
    s = Scenario(1, "Unauthorized document access",
                 "Authenticated user (eve) with no grant tries to read/download/share a document; "
                 "anonymous and forged-token requests are also attempted.",
                 "Confidentiality of Alice_Private_Notes.txt (owner: alice, shared with nobody)")
    target = doc_id_by_name(alice, "Alice_Private_Notes.txt")
    s.evidence("target document id (attacker learned it out-of-band, e.g. shoulder-surfing)", target)

    for label, method, path in [("metadata", "GET", f"/api/documents/{target}"),
                                ("download", "GET", f"/api/documents/{target}/download"),
                                ("verify", "POST", f"/api/documents/{target}/verify"),
                                ("list shares", "GET", f"/api/documents/{target}/shares")]:
        r = eve.req(method, path)
        s.check(f"eve -> {label} of alice's private document", "HTTP 404 (no existence oracle)",
                short(r), status_is(r, 404) and b"PURPLE-OTTER" not in r.content)

    r = eve.post(f"/api/documents/{target}/shares", json={"username": "eve", "role": "editor"})
    s.check("eve tries to share alice's document with herself", "HTTP 404", short(r), status_is(r, 404))

    r = requests.get(f"{BASE}/api/documents/{target}/download")
    s.check("anonymous request (no cookies)", "HTTP 401", short(r), status_is(r, 401))

    # Forged token 1: alg=none with alice's id
    hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps({"sub": user_id("alice"), "sid": "x", "role": "user",
                                                "csrf": "x", "exp": 9999999999, "iat": 1}).encode()
                                    ).rstrip(b"=").decode()
    r = requests.get(f"{BASE}/api/documents/{target}", cookies={"sdms_at": f"{hdr}.{body}."})
    s.check("forged JWT with alg=none impersonating alice", "HTTP 401", short(r), status_is(r, 401))

    # Forged token 2: eve's real token with the payload edited to alice's subject
    h, p, sig = eve.cookies["sdms_at"].split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    claims["sub"] = user_id("alice")
    p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    r = requests.get(f"{BASE}/api/documents/{target}",
                     cookies={**eve.cookies, "sdms_at": f"{h}.{p2}.{sig}"})
    s.check("eve edits her JWT payload (sub=alice) keeping old signature", "HTTP 401 (HMAC fails)",
            short(r), status_is(r, 401))

    s.evidence("audit log (latest access_denied / token_invalid events)",
               last_audit(4, "access_denied") + last_audit(2, "token_invalid"))
    s.limitation("A user who is legitimately granted access can still leak content out-of-band "
                 "(screenshots, retyping). Access control cannot prevent authorised disclosure; "
                 "mitigated only by audit, watermarking and policy.")
    s.done()


def s2_idor(alice, bob, eve):
    s = Scenario(2, "Identifier manipulation (IDOR)",
                 "User changes the document identifier in API requests (guessing, incrementing, "
                 "injection, path traversal) to reach another user's document.",
                 "All documents not shared with the requester")
    r = eve.post("/api/documents", files={"file": ("eve_notes.txt", b"eve's own file", "text/plain")})
    own = r.json()["document"]["id"]
    s.check("eve uploads her own document (control)", "HTTP 201", short(r), status_is(r, 201))
    r = eve.get(f"/api/documents/{own}")
    s.check("eve reads HER OWN document (control)", "HTTP 200", short(r), status_is(r, 200))

    alice_private = doc_id_by_name(alice, "Alice_Private_Notes.txt")
    u = uuid.UUID(own)
    incremented = str(uuid.UUID(int=(u.int + 1)))
    candidates = {
        "real id of alice's private doc swapped in": alice_private,
        "eve's own id +1 (sequential guess)": incremented,
        "random UUIDv4": str(uuid.uuid4()),
        "integer id '1'": "1",
        "SQL injection ' OR '1'='1": "' OR '1'='1",
        "path traversal ../../etc/passwd": "..%2F..%2Fetc%2Fpasswd",
        "upper-cased real id": alice_private.upper(),
    }
    bodies = set()
    for label, cand in candidates.items():
        r = eve.get(f"/api/documents/{cand}/download")
        bodies.add(r.text)
        s.check(f"eve -> download with {label}", "HTTP 404", short(r), status_is(r, 404))
    s.check("responses for existing vs non-existing ids are indistinguishable",
            "identical error body", f"{len(bodies)} distinct body/bodies", len(bodies) == 1)

    r = bob.get(f"/api/documents/{alice_private}")
    s.check("bob (has OTHER shares from alice) swaps in id of an unshared alice doc", "HTTP 404",
            short(r), status_is(r, 404))
    s.evidence("ID space", [f"document ids are UUIDv4: 122 random bits -> P(guess) ~ 2^-122",
                            f"example: {alice_private}"])
    s.evidence("audit log", last_audit(5, "access_denied"))
    s.limitation("UUIDs are not secrets - if an id leaks (logs, screenshots) the ACL check is the "
                 "real control. Unguessable ids only reduce enumeration; they are defence in depth.")
    s.done()


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts.values())


def s3_storage_exposure():
    s = Scenario(3, "Storage exposure",
                 "Attacker obtains a copy of the blob storage directory and the SQLite database "
                 "file (stolen backup, misconfigured volume, compromised host account).",
                 "Document contents, filenames, keys")
    blobs = sorted(glob.glob(os.path.join(STORAGE, "*.bin")))
    s.evidence("ls secure_storage/ (first 4)", [os.path.basename(b) + f"  {os.path.getsize(b)} bytes"
                                               for b in blobs[:4]])
    secrets_ = [b"PURPLE-OTTER-42", b"BLUEBIRD", b"Alice_Private_Notes", b"Q4_Financial", b"Roadmap"]
    hits = [os.path.basename(b) for b in blobs for sec in secrets_ if sec in open(b, "rb").read()]
    s.check("grep blobs for known plaintext / filenames", "0 matches", f"{len(hits)} matches", not hits)
    names_ok = all(len(os.path.basename(b)) == 40 for b in blobs)
    s.check("blob filenames reveal nothing (random UUID.bin)", "UUIDv4 names only",
            f"{len(blobs)} blobs, all UUID names={names_ok}", names_ok)
    sample = open(blobs[0], "rb").read()
    s.evidence("hexdump of a blob (first 48 bytes)",
               [sample[i:i + 16].hex(" ") for i in range(0, 48, 16)])
    s.evidence("byte entropy of blobs (bits/byte; ~8 = random, small files score lower)",
               [f"{os.path.basename(b)[:8]}..: {shannon(open(b, 'rb').read()):.2f}" for b in blobs[:4]])

    raw_db = open(DB_PATH, "rb").read()
    wal = DB_PATH + "-wal"
    if os.path.exists(wal):
        raw_db += open(wal, "rb").read()
    db_hits = [sec.decode() for sec in secrets_ if sec in raw_db]
    s.check("grep raw database file (+WAL) for plaintext/filenames", "0 matches",
            f"{len(db_hits)} matches {db_hits}", not db_hits)

    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username='alice'").fetchone()
        k = c.execute("SELECT * FROM document_keys LIMIT 1").fetchone()
    s.evidence("what a DB thief sees for alice", [
        f"password_hash = {u['password_hash'][:60]}...",
        f"enc_private_key = {u['enc_private_key'][:24].hex()}... ({len(u['enc_private_key'])} bytes, AES-GCM)",
        f"wrapped_dek  = {k['wrapped_dek'][:24].hex()}... (RSA-OAEP, 384 bytes)"])

    # Offline guessing cost: every guess needs a full Argon2id evaluation (64 MiB, t=3, p=4)
    t0 = time.perf_counter()
    guesses = ["password123", "Wonderland2026", "alice2026!!", "letmein12345"]
    cracked = False
    for g in guesses:
        try:
            cs.recover_private_key(g, u)
            cracked = True
        except cs.IntegrityError:
            pass
    per_guess = (time.perf_counter() - t0) / len(guesses)
    s.check("offline dictionary attack on alice's wrapped private key (4 wrong guesses)",
            "all guesses rejected by AES-GCM", f"cracked={cracked}, {per_guess*1000:.0f} ms/guess",
            not cracked)
    s.evidence("attacker cost estimate", [
        f"Argon2id cost on this machine: ~{per_guess*1000:.0f} ms and 64 MiB per guess",
        f"10^8-word dictionary => ~{1e8*per_guess/86400/365:.1f} CPU-years (single core)"])
    s.limitation("Metadata that IS exposed: number of documents, ciphertext sizes (plaintext size + "
                 "28 bytes), timestamps, owner/ACL graph, usernames, audit log. Weak user passwords "
                 "remain the weakest link: Argon2id only slows guessing. Mitigation: password "
                 "policy/breached-password check, padding blobs to size buckets, encrypting the "
                 "SQLite file itself (SQLCipher) and storing KEK material in an HSM/KMS.")
    s.done()


def s4_out_of_band_modification(alice, bob, admin):
    s = Scenario(4, "Out-of-band document modification",
                 "Attacker with write access to storage (and optionally the DB) modifies a stored "
                 "document outside the application workflow.",
                 "Integrity of Q4_Financial_Report.txt")
    doc = doc_id_by_name(alice, "Q4_Financial_Report.txt")
    with db() as c:
        row = c.execute("SELECT blob_id, ciphertext_sha256 FROM documents WHERE id=?", (doc,)).fetchone()
    path = os.path.join(STORAGE, row["blob_id"] + ".bin")
    original = open(path, "rb").read()

    # 4a: flip one byte in the ciphertext
    tampered = bytearray(original)
    tampered[40] ^= 0x01
    open(path, "wb").write(tampered)
    s.evidence("4a attacker flips 1 bit at offset 40", [
        f"before: {original[36:44].hex(' ')}", f"after : {bytes(tampered[36:44]).hex(' ')}"])
    r = bob.get(f"/api/documents/{doc}/download")
    s.check("4a bob downloads tampered document", "HTTP 409, content NOT served", short(r),
            status_is(r, 409) and b"BLUEBIRD" not in r.content)
    r = alice.post(f"/api/documents/{doc}/verify")
    s.check("4a owner runs integrity verification", "ciphertext_sha256_ok=false, aead_tag_ok=false",
            json.dumps(r.json()["checks"]), r.json()["intact"] is False)
    r = admin.post("/api/admin/storage/verify")
    flagged = [p for p in r.json()["problems"] if p["document_id"] == doc]
    s.check("4a admin keyless storage scan (cannot decrypt, can detect)", "status TAMPERED",
            json.dumps(flagged), bool(flagged) and flagged[0]["status"] == "TAMPERED")

    # 4b: attacker also fixes the SHA-256 in the DB -> AES-GCM tag still catches it
    with db() as c:
        c.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?",
                  (cs.sha256_hex(bytes(tampered)), doc))
    r = alice.post(f"/api/documents/{doc}/verify")
    checks = r.json()["checks"]
    s.check("4b attacker also rewrites ciphertext_sha256 in DB to match", "hash ok BUT aead_tag_ok=false",
            json.dumps(checks), checks["ciphertext_sha256_ok"] and checks["aead_tag_ok"] is False)
    r = bob.get(f"/api/documents/{doc}/download")
    s.check("4b download still refused", "HTTP 409", short(r), status_is(r, 409))

    # 4c: attacker replaces the blob with ciphertext forged under a key they control
    fake_key = cs.new_key()
    forged = cs.encrypt_blob(fake_key, b"Revenue: 999,999,999 PKR (forged)", doc, 1)
    open(path, "wb").write(forged)
    with db() as c:
        c.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (cs.sha256_hex(forged), doc))
    r = bob.get(f"/api/documents/{doc}/download")
    s.check("4c attacker substitutes a validly-formed blob encrypted under their own key",
            "HTTP 409 (cannot forge GCM tag without the DEK)", short(r), status_is(r, 409))

    # restore and confirm recovery
    open(path, "wb").write(original)
    with db() as c:
        c.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (row["ciphertext_sha256"], doc))
    r = bob.get(f"/api/documents/{doc}/download")
    s.check("restore original blob -> document readable again", "HTTP 200", short(r) if r.status_code != 200
            else "HTTP 200 (content served, SHA-256 header=" + r.headers["X-Document-SHA256"][:16] + "...)",
            status_is(r, 200))
    s.evidence("audit log", last_audit(4, "integrity_violation"))
    s.limitation("Detection, not prevention: a tampered or deleted blob is a denial of service for "
                 "that document. Mitigation: versioned, immutable backups / object-lock storage so a "
                 "known-good ciphertext can be restored. An attacker who can roll BOTH the DB row and "
                 "blob back to an older consistent state (rollback attack) is only detectable by "
                 "comparing with the audit log / external anchor of version numbers.")
    s.done()


def s5_privilege_misuse(alice, bob, eve, admin):
    s = Scenario(5, "Privilege misuse",
                 "Users attempt operations beyond their assigned document role or system role; "
                 "admin attempts to read a user's private document.",
                 "Integrity of documents/ACLs, confidentiality against privileged insiders")
    q4 = doc_id_by_name(alice, "Q4_Financial_Report.txt")          # bob = viewer
    roadmap = doc_id_by_name(alice, "Project_Roadmap.md")          # bob = editor
    private = doc_id_by_name(alice, "Alice_Private_Notes.txt")     # nobody
    bob_id, eve_id = user_id("bob"), user_id("eve")

    for label, method, path, kw in [
        ("upload new content", "PUT", f"/api/documents/{q4}/content",
         {"files": {"file": ("x.txt", b"overwrite", "text/plain")}}),
        ("rename", "PATCH", f"/api/documents/{q4}", {"json": {"filename": "pwned.txt"}}),
        ("delete", "DELETE", f"/api/documents/{q4}", {}),
        ("share with eve", "POST", f"/api/documents/{q4}/shares", {"json": {"username": "eve", "role": "viewer"}}),
        ("list ACL", "GET", f"/api/documents/{q4}/shares", {}),
        ("revoke own access/others", "DELETE", f"/api/documents/{q4}/shares/{bob_id}", {}),
    ]:
        r = bob.req(method, path, **kw)
        s.check(f"VIEWER bob -> {label}", "HTTP 403", short(r), status_is(r, 403))

    r = bob.put(f"/api/documents/{roadmap}/content",
                files={"file": ("Project_Roadmap.md", b"# Roadmap v2 (edited by bob)\n", "text/markdown")})
    s.check("EDITOR bob -> update content (positive control)", "HTTP 200", short(r), status_is(r, 200))
    for label, method, path, kw in [
        ("delete", "DELETE", f"/api/documents/{roadmap}", {}),
        ("share with eve", "POST", f"/api/documents/{roadmap}/shares", {"json": {"username": "eve", "role": "editor"}}),
    ]:
        r = bob.req(method, path, **kw)
        s.check(f"EDITOR bob -> {label}", "HTTP 403", short(r), status_is(r, 403))

    r = bob.req("PATCH", f"/api/documents/{roadmap}", csrf=False, json={"filename": "csrf.txt"})
    s.check("cross-site style request without CSRF token", "HTTP 403", short(r), status_is(r, 403))

    for path in ("/api/admin/users", "/api/admin/audit", "/api/admin/audit/verify"):
        r = eve.get(path)
        s.check(f"USER eve -> {path}", "HTTP 403", short(r), status_is(r, 403))

    r = requests.post(BASE + "/api/auth/register",
                      json={"username": "mallory", "password": "Mass#Assign2026", "role": "admin"})
    s.check("register with injected role=admin (mass assignment)", "account created with role=user",
            short(r), status_is(r, 201) and r.json()["role"] == "user")

    # Admin least privilege
    r = admin.get("/api/documents")
    s.check("ADMIN lists documents", "admin sees none of the users' documents",
            f"owned={len(r.json()['owned'])} shared={len(r.json()['shared'])}",
            not r.json()["owned"] and not r.json()["shared"])
    for label, path in [("metadata", f"/api/documents/{private}"),
                        ("download", f"/api/documents/{private}/download")]:
        r = admin.get(path)
        s.check(f"ADMIN -> {label} of alice's private doc", "HTTP 404", short(r), status_is(r, 404))
    r = admin.get("/api/admin/documents")
    inv = r.json()["documents"]
    s.check("ADMIN inventory endpoint exposes no filenames/content", "no 'filename' field",
            f"fields={sorted(inv[0].keys())}", all("filename" not in d for d in inv))

    # Defence in depth: a rogue DBA inserts an ACL row for admin directly in the database
    admin_id = user_id("admin")
    with db() as c:
        c.execute("INSERT INTO acl (document_id,user_id,role,granted_by,granted_at) VALUES (?,?,?,?,?)",
                  (private, admin_id, "viewer", admin_id, time.time()))
    r = admin.get(f"/api/documents/{private}/download")
    s.check("rogue DB insert gives admin an ACL row -> download", "HTTP 403 (no wrapped DEK = no key)",
            short(r), status_is(r, 403) and b"PURPLE" not in r.content)
    with db() as c:
        c.execute("DELETE FROM acl WHERE document_id=? AND user_id=?", (private, admin_id))
    s.evidence("audit log", last_audit(6, "access_denied") + last_audit(1, "decrypt_failed"))
    s.limitation("A fully compromised RUNNING server (attacker with code execution) sees plaintext "
                 "and session-unwrapped private keys of users who are logged in. Mitigation: "
                 "client-side (end-to-end) encryption, HSM-backed keys, short session lifetime.")
    s.done()


def s6_revocation(alice, bob, eve):
    s = Scenario(6, "Permission revocation",
                 "User keeps trying to access a document after the owner revoked (or the grant "
                 "expired); a malicious insider retained old key material.",
                 "Confidentiality of Q4_Financial_Report.txt after revocation")
    doc = doc_id_by_name(alice, "Q4_Financial_Report.txt")
    bob_id = user_id("bob")
    r = bob.get(f"/api/documents/{doc}/download")
    local_copy = r.content
    s.check("bob downloads while authorised (saves a local copy)", "HTTP 200", short(r) if r.status_code != 200
            else f"HTTP 200 ({len(local_copy)} bytes saved locally)", status_is(r, 200))

    # Insider retains his wrapped DEK + current ciphertext (copied from DB/storage before revocation)
    with db() as c:
        kept_wrapped = c.execute("SELECT wrapped_dek FROM document_keys WHERE document_id=? AND user_id=?",
                                 (doc, bob_id)).fetchone()[0]
        before = c.execute("SELECT blob_id, version, dek_version FROM documents WHERE id=?", (doc,)).fetchone()
    old_blob = open(os.path.join(STORAGE, before["blob_id"] + ".bin"), "rb").read()

    r = alice.delete(f"/api/documents/{doc}/shares/{bob_id}")
    s.check("alice revokes bob", "HTTP 200, dek_rotated=true", short(r),
            status_is(r, 200) and r.json().get("dek_rotated"))
    for label, path in [("metadata", f"/api/documents/{doc}"), ("download", f"/api/documents/{doc}/download")]:
        r = bob.get(path)
        s.check(f"bob (same, still-valid session) -> {label} after revocation", "HTTP 404", short(r),
                status_is(r, 404))
    listed = [d["id"] for d in bob.get("/api/documents").json()["shared"]]
    s.check("document removed from bob's 'Shared with me'", "not listed", f"listed={doc in listed}",
            doc not in listed)

    with db() as c:
        after = c.execute("SELECT blob_id, version, dek_version FROM documents WHERE id=?", (doc,)).fetchone()
        has_key = c.execute("SELECT COUNT(*) FROM document_keys WHERE document_id=? AND user_id=?",
                            (doc, bob_id)).fetchone()[0]
    s.evidence("DB state", [f"dek_version {before['dek_version']} -> {after['dek_version']}",
                            f"blob {before['blob_id'][:8]}.. -> {after['blob_id'][:8]}.. (old blob deleted)",
                            f"wrapped DEK rows for bob: {has_key}"])

    # Cryptographic revocation: bob's retained old DEK cannot open the new ciphertext
    with db() as c:
        bob_row = c.execute("SELECT * FROM users WHERE id=?", (bob_id,)).fetchone()
    old_dek = cs.unwrap_dek(cs.recover_private_key(PASSWORDS["bob"], bob_row), kept_wrapped)
    new_blob = open(os.path.join(STORAGE, after["blob_id"] + ".bin"), "rb").read()
    try:
        cs.decrypt_blob(old_dek, new_blob, doc, after["version"])
        opened = True
    except cs.IntegrityError:
        opened = False
    s.check("insider uses RETAINED old DEK on the new ciphertext", "decryption fails (key rotated)",
            f"decrypted={opened}", not opened)
    still = b"BLUEBIRD" in cs.decrypt_blob(old_dek, old_blob, doc, before["version"])
    s.check("insider decrypts his OWN stolen copy of the OLD blob", "succeeds - inherent limitation",
            f"decrypted={still}", still)
    s.check("bob's previously downloaded local copy", "still readable - inherent limitation",
            f"contains plaintext={b'BLUEBIRD' in local_copy}", b"BLUEBIRD" in local_copy)

    # Time-limited grant
    r = alice.post(f"/api/documents/{doc}/shares", json={"username": "eve", "role": "viewer",
                                                         "expires_at": time.time() + 3})
    s.check("alice grants eve viewer access expiring in 3 s", "HTTP 201", short(r), status_is(r, 201))
    r = eve.get(f"/api/documents/{doc}/download")
    s.check("eve downloads within the window", "HTTP 200", f"HTTP {r.status_code}", status_is(r, 200))
    time.sleep(4)
    r = eve.get(f"/api/documents/{doc}/download")
    s.check("eve downloads after expiry", "HTTP 404 + grant purged", short(r), status_is(r, 404))
    with db() as c:
        flag = c.execute("SELECT needs_rotation FROM documents WHERE id=?", (doc,)).fetchone()[0]
    r = alice.get(f"/api/documents/{doc}/download")
    with db() as c:
        flag2 = c.execute("SELECT needs_rotation FROM documents WHERE id=?", (doc,)).fetchone()[0]
    s.check("expiry flags DEK for rotation; owner's next access rotates it",
            "needs_rotation 1 -> 0", f"{flag} -> {flag2}", flag == 1 and flag2 == 0)
    s.evidence("audit log", last_audit(3, "share_revoke") + last_audit(2, "share_expired")
               + last_audit(3, "key_rotation"))
    s.limitation("Revocation cannot recall data already downloaded or copied (the 'analog hole'). "
                 "Expiry is enforced on the next request; cryptographic rotation after an expiry "
                 "is deferred until the owner is online (the server holds no key to do it alone).")
    s.done()


def s7_audit_tampering(admin):
    s = Scenario(7, "Audit tampering",
                 "Insider/attacker with database access alters or deletes audit records to hide "
                 "activity (e.g. eve's denied access attempts).",
                 "Integrity and completeness of the audit trail")
    r = admin.get("/api/admin/audit/verify")
    s.check("baseline chain verification", "valid=true", json.dumps({k: r.json()[k] for k in
                                                                      ("valid", "total_entries", "anchor")}),
            r.json()["valid"])
    with db() as c:
        victim = c.execute("SELECT seq, outcome, actor_username, action FROM audit_log WHERE "
                           "actor_username='eve' AND action='access_denied' ORDER BY seq LIMIT 1").fetchone()
    seq = victim["seq"]
    s.evidence("target row", [dict(victim)])

    # 7a: naive UPDATE through a normal connection -> blocked by trigger
    try:
        with db() as c:
            c.execute("UPDATE audit_log SET outcome='success' WHERE seq=?", (seq,))
        blocked = "not blocked"
    except sqlite3.DatabaseError as e:
        blocked = f"sqlite3 error: {e}"
    s.check("7a UPDATE audit_log ... (normal connection)", "blocked by append-only trigger",
            blocked, "append-only" in blocked)
    try:
        with db() as c:
            c.execute("DELETE FROM audit_log WHERE seq=?", (seq,))
        blocked = "not blocked"
    except sqlite3.DatabaseError as e:
        blocked = f"sqlite3 error: {e}"
    s.check("7a DELETE FROM audit_log ... (normal connection)", "blocked by append-only trigger",
            blocked, "append-only" in blocked)

    snap = snapshot("audit")

    def tamper_and_verify(label, expected_type, mutate):
        with db() as c:
            drop_audit_triggers(c)
            mutate(c)
            recreate_audit_triggers(c)
        res = admin.get("/api/admin/audit/verify").json()
        types = sorted({i["type"] for i in res["issues"]})
        s.check(label, f"valid=false, detects {expected_type}",
                f"valid={res['valid']} issues={types} " +
                (f"first@seq {res['issues'][0]['seq']}" if res["issues"] else ""),
                (not res["valid"]) and expected_type in types)
        s.evidence(f"verifier output - {label[:40]}", [json.dumps(i) for i in res["issues"][:3]])
        restore(snap)

    tamper_and_verify("7b attacker drops triggers, flips outcome denied->success", "ROW_MODIFIED",
                      lambda c: c.execute("UPDATE audit_log SET outcome='success' WHERE seq=?", (seq,)))
    tamper_and_verify("7c attacker deletes eve's row from the middle of the log", "SEQUENCE_GAP",
                      lambda c: c.execute("DELETE FROM audit_log WHERE seq=?", (seq,)))

    def truncate(c):
        top = c.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
        c.execute("DELETE FROM audit_log WHERE seq > ?", (top - 3,))
    tamper_and_verify("7d attacker deletes the 3 most recent rows (tail truncation)", "TRUNCATION", truncate)

    def recompute(c):
        """Sophisticated attacker: knows the formula, edits a row and re-hashes every
        following row so the chain is internally consistent."""
        rows = c.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
        prev = None
        for r in rows:
            r = dict(r)
            if r["seq"] == seq:
                r["outcome"] = "success"
            if prev is not None:
                r["previous_hash"] = prev
            h = compute_hash(r["previous_hash"], r["seq"], r["timestamp"], r["actor_id"],
                             r["actor_username"], r["action"], r["target_type"], r["target_id"],
                             r["outcome"], r["ip"], r["details"])
            c.execute("UPDATE audit_log SET outcome=?, previous_hash=?, current_hash=? WHERE seq=?",
                      (r["outcome"], r["previous_hash"], h, r["seq"]))
            prev = h
    tamper_and_verify("7e attacker edits a row AND recomputes the whole chain", "CHAIN_RECOMPUTED", recompute)

    def recompute_and_forge_anchor(c):
        recompute(c)
        head = c.execute("SELECT seq, current_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        anchor = json.load(open(ANCHOR))
        anchor.update({"seq": head[0], "head_hash": head[1]})  # cannot compute HMAC without the key
        json.dump(anchor, open(ANCHOR, "w"))
    tamper_and_verify("7f ...and also rewrites the anchor file (no HMAC key)", "ANCHOR_FORGED",
                      recompute_and_forge_anchor)

    r = admin.get("/api/admin/audit/verify")
    s.check("after restoring from snapshot", "valid=true", f"valid={r.json()['valid']}", r.json()["valid"])

    # Logs must never contain secrets
    with db() as c:
        blob = " ".join(str(tuple(r)) for r in c.execute("SELECT * FROM audit_log").fetchall())
    leaked = [p for p in list(PASSWORDS.values()) + ["PURPLE-OTTER", "BLUEBIRD"] if p in blob]
    leaked += [n for n in ("sdms_at", "eyJ") if n in blob]
    s.check("audit log contains no passwords, tokens or document content", "0 secrets found",
            f"{len(leaked)} found {leaked}", not leaked)
    os.remove(snap), os.remove(snap + ".anchor")
    s.limitation("An attacker who controls the whole server (DB + anchor file + HMAC key) can still "
                 "rewrite history undetectably. Mitigation: stream the chain head to an external "
                 "append-only / WORM store or remote syslog/SIEM the server cannot modify, or "
                 "periodically publish signed checkpoints (RFC 6962-style transparency log).")
    s.done()


# ============================================================ report writers
def write_reports():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    with open(os.path.join(EVIDENCE_DIR, "security_test_results.json"), "w") as fh:
        json.dump({"generated_at": stamp, "base_url": BASE, "scenarios": RESULTS}, fh, indent=2)
    md = [f"# SDMS Security Test Report\n\nGenerated: {stamp}  \nTarget: `{BASE}` (local test "
          "instance, seeded dummy data)\n", "| # | Scenario | Checks | Result |", "|---|---|---|---|"]
    for r in RESULTS:
        passed = sum(1 for x in r["steps"] if x["result"] == "PASS")
        md.append(f"| {r['number']} | {r['title']} | {passed}/{len(r['steps'])} | "
                  f"{'PASS' if r['passed'] else 'FAIL'} |")
    for r in RESULTS:
        md += [f"\n## Scenario {r['number']}: {r['title']}\n", f"**Threat:** {r['threat']}  ",
               f"**Asset:** {r['asset']}\n", "| Step | Expected | Actual | Result |",
               "|---|---|---|---|"]
        md += [f"| {x['step']} | {x['expected']} | `{x['actual'].replace('|', '/')}` | {x['result']} |"
               for x in r["steps"]]
        for e in r["evidence"]:
            md += [f"\n**Evidence - {e['label']}**\n", "```", *e["lines"], "```"]
        md += ["\n**Limitations & mitigations**\n"] + [f"- {lim}" for lim in r["limitations"]]
    with open(os.path.join(EVIDENCE_DIR, "security_test_report.md"), "w") as fh:
        fh.write("\n".join(md) + "\n")


def main():
    try:
        requests.get(BASE + "/api/health", timeout=5).raise_for_status()
    except Exception as exc:
        sys.exit(f"Server not reachable at {BASE}: {exc}")
    for p in (DB_PATH, STORAGE, ANCHOR):
        if not os.path.exists(p):
            sys.exit(f"Missing {p} - set SDMS_DATA_DIR to the server's data directory")
    print(f"SDMS security test suite - target {BASE}\nData dir (attacker view): {DATA}")
    alice, bob, eve, admin = (Client(u) for u in ("alice", "bob", "eve", "admin"))
    s1_unauthorized_access(alice, eve)
    s2_idor(alice, bob, eve)
    s3_storage_exposure()
    s4_out_of_band_modification(alice, bob, admin)
    s5_privilege_misuse(alice, bob, eve, admin)
    s6_revocation(alice, bob, eve)
    s7_audit_tampering(admin)
    write_reports()

    print("\n" + "=" * 92 + "\n SUMMARY\n" + "=" * 92)
    for r in RESULTS:
        passed = sum(1 for x in r["steps"] if x["result"] == "PASS")
        print(f"  Scenario {r['number']}: {r['title']:<40} {passed:>2}/{len(r['steps']):<2} "
              f"{'PASS' if r['passed'] else 'FAIL'}")
    total = sum(len(r["steps"]) for r in RESULTS)
    ok = sum(1 for r in RESULTS for x in r["steps"] if x["result"] == "PASS")
    print(f"\n  {ok}/{total} checks passed. Evidence written to {EVIDENCE_DIR}/")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
