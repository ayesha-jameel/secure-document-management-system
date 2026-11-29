# SDMS — Secure Document Management System (CS3002 Semester Project)

A deliberately *defensible* document store: every document is encrypted with its own
AES-256-GCM key, that key is wrapped with the RSA-OAEP public key of each authorised
user, every request is authorised server-side against a document ACL, and every
security-relevant event lands in a hash-chained, externally anchored audit log.
Administrators manage users and investigate the audit trail but **cannot read users'
documents** — they hold no key that can unwrap them.

| Layer | Choice |
|---|---|
| Frontend | React 19 + Tailwind CSS v4 (Vite) |
| Backend | Python 3.11+ / Flask 3 (3 runtime dependencies: Flask, cryptography, PyJWT) |
| Metadata DB | SQLite (WAL) — users, ACLs, wrapped keys, encrypted metadata, audit log |
| Blob storage | Isolated directory `secure_storage/` — ciphertext only, random UUID names |
| Crypto | `cryptography` (OpenSSL): AES-256-GCM, RSA-3072-OAEP-SHA256, Argon2id, SHA-256, HMAC-SHA256 |

No cryptographic algorithm is implemented in this project; all primitives come from the
`cryptography` library.

---

## 1. Quick start (local, no Docker)

Requirements: Python ≥ 3.11, Node ≥ 20.

```bash
# backend
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python seed.py --reset        # creates data/, a random backend/.env and the demo accounts
python run.py                 # API on http://127.0.0.1:5000

# frontend (second terminal)
cd frontend
npm install
npm run dev                   # UI on http://localhost:5173 (proxies /api to :5000)
```

Open **http://localhost:5173** (use `localhost`, not an IP: browsers only accept
`Secure` cookies over plain HTTP for `localhost`).

On first start the backend writes `backend/.env` with two random secrets
(`SDMS_JWT_SECRET`, `SDMS_AUDIT_HMAC_KEY`, file mode 0600). It is outside the data
directory on purpose and is git-ignored.

## 2. Docker

```bash
python scripts/gen_env.py > .env      # random secrets for compose
docker compose up --build -d
docker compose exec backend python seed.py   # demo accounts + documents
# open http://localhost:8080
```

The backend port is not published; only the nginx container (which serves the SPA and
reverse-proxies `/api`) is reachable. DB and blob storage are separate volumes.

## 3. Seeded test accounts (dummy data only)

| User | Password | Role | Purpose in the tests |
|---|---|---|---|
| `admin` | `RootOfTrust#2026` | System admin | Users, audit log, chain verifier, storage scan — *cannot* read documents |
| `alice` | `Wonderland#2026!` | User | Owner of `Q4_Financial_Report.txt`, `Project_Roadmap.md`, `Alice_Private_Notes.txt` |
| `bob` | `Builder#Safe2026` | User | **Viewer** on Q4 report, **Editor** on roadmap, owns `Bob_Draft.txt` |
| `eve` | `Eavesdrop#2026!!` | User | Unauthorised "attacker" — no shares |

These passwords exist only for the demo. Change or delete them for any real use.

## 4. Security test suite (Part 3)

```bash
pip install requests            # test-only dependency
./tests/run_security_tests.sh   # fresh throw-away instance on :5055, seeds, runs, stops
```

The script resets a **separate** data directory (`tests/.testdata/`) because several tests
tamper with the database and blob files directly, playing an attacker with storage access.
Output: `tests/evidence/console_output.txt`, `security_test_results.json`,
`security_test_report.md`. Expected result: **71/71 checks passed** across the 7 scenarios
(unauthorised access, IDOR, storage exposure, out-of-band modification, privilege misuse,
revocation, audit tampering).

## 5. Folder structure

```
sdms/
├── backend/
│   ├── app/
│   │   ├── __init__.py          app factory, security headers, uniform errors
│   │   ├── config.py            env-based config, dev secret bootstrap
│   │   ├── db.py                schema (+ append-only audit triggers), transactions
│   │   ├── crypto_service.py    ALL crypto: Argon2id, AES-GCM, RSA-OAEP, SHA-256
│   │   ├── storage.py           isolated UUID-named ciphertext blob store
│   │   ├── auth.py              JWT cookies, server sessions, CSRF, RBAC decorators
│   │   ├── acl.py               document-level permission matrix + authorize()
│   │   ├── documents_service.py envelope encryption, re-keying, integrity checks
│   │   ├── audit.py             hash-chained logger + verifier + HMAC anchor
│   │   └── routes/              auth_routes.py, documents.py, admin.py
│   ├── seed.py  run.py  requirements.txt  Dockerfile
├── frontend/
│   ├── src/ (App.jsx, api.js, components/…)  index.html  vite.config.js
│   ├── nginx.conf  Dockerfile  package.json
├── tests/
│   ├── security_tests.py  run_security_tests.sh  evidence/
├── docs/screenshots/            demonstration screenshots
├── scripts/gen_env.py
├── docker-compose.yml  .env.example  .gitignore
```

## 6. API summary

| Method & path | Who | Notes |
|---|---|---|
| `POST /api/auth/register` · `login` · `logout` | anyone / user | Argon2id, lockout after 5 failures |
| `GET /api/auth/me` · `POST change-password` · `POST rotate-keys` | user | key rotation re-wraps all DEKs |
| `GET/POST /api/documents` | user | list owned + shared / upload (encrypts) |
| `GET /api/documents/{id}` · `/download` · `POST /verify` | owner, editor, viewer | download: `Cache-Control: no-store`, integrity checked first |
| `PUT /api/documents/{id}/content` · `PATCH /{id}` | owner, editor | new version → new DEK |
| `DELETE /api/documents/{id}` | owner | crypto-shredding |
| `GET/POST /api/documents/{id}/shares` · `DELETE …/shares/{user}` | owner | revoke = delete ACL + key, then rotate DEK |
| `POST /api/documents/{id}/rotate-key` | owner | manual DEK rotation |
| `GET /api/admin/users` · `POST …/{id}/disable\|enable` | admin | disabling kills sessions |
| `GET /api/admin/audit` · `/audit/verify` · `/audit/suspicious` | admin | chain verifier |
| `GET /api/admin/documents` · `POST /api/admin/storage/verify` | admin | metadata only; keyless blob scan |

All state-changing requests require the `X-CSRF-Token` header (double-submit cookie).

## 7. Known limitations (see the report for detail)

* The server decrypts on upload/download, so a compromised **running** server can see
  plaintext and the private keys of logged-in users (not end-to-end encryption).
* Downloaded copies cannot be recalled after revocation (analog hole).
* A forgotten password means the private key — and documents shared only with that user —
  cannot be recovered (no key escrow, by design).
* Ciphertext size, timestamps and the sharing graph are visible to a DB/storage thief.
* Run with **one** gunicorn worker (multiple threads): the audit-chain append lock is per process.
* Full-server compromise (DB + anchor + HMAC key) can rewrite the audit history; ship the
  anchor to an external append-only store in production.

## 8. Acknowledgements / third-party software

Flask (BSD-3), cryptography/pyca (Apache-2.0/BSD), PyJWT (MIT), React (MIT), Tailwind
CSS (MIT), Vite (MIT), nginx, SQLite (public domain). Standards referenced: NIST SP 800-38D
(GCM), RFC 8017 (RSA-OAEP), RFC 9106 (Argon2), RFC 7519 (JWT), OWASP ASVS / Cheat Sheets.
