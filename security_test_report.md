# SDMS Security Test Report

Generated: 2026-11-29T10:59:02+00:00  
Target: `http://127.0.0.1:5055` (local test instance, seeded dummy data)

| # | Scenario | Checks | Result |
|---|---|---|---|
| 1 | Unauthorized document access | 8/8 | PASS |
| 2 | Identifier manipulation (IDOR) | 11/11 | PASS |
| 3 | Storage exposure | 4/4 | PASS |
| 4 | Out-of-band document modification | 7/7 | PASS |
| 5 | Privilege misuse | 19/19 | PASS |
| 6 | Permission revocation | 12/12 | PASS |
| 7 | Audit tampering | 10/10 | PASS |

## Scenario 1: Unauthorized document access

**Threat:** Authenticated user (eve) with no grant tries to read/download/share a document; anonymous and forged-token requests are also attempted.  
**Asset:** Confidentiality of Alice_Private_Notes.txt (owner: alice, shared with nobody)

| Step | Expected | Actual | Result |
|---|---|---|---|
| eve -> metadata of alice's private document | HTTP 404 (no existence oracle) | `HTTP 404 "Document not found"` | PASS |
| eve -> download of alice's private document | HTTP 404 (no existence oracle) | `HTTP 404 "Document not found"` | PASS |
| eve -> verify of alice's private document | HTTP 404 (no existence oracle) | `HTTP 404 "Document not found"` | PASS |
| eve -> list shares of alice's private document | HTTP 404 (no existence oracle) | `HTTP 404 "Document not found"` | PASS |
| eve tries to share alice's document with herself | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| anonymous request (no cookies) | HTTP 401 | `HTTP 401 "Authentication required"` | PASS |
| forged JWT with alg=none impersonating alice | HTTP 401 | `HTTP 401 "Invalid token"` | PASS |
| eve edits her JWT payload (sub=alice) keeping old signature | HTTP 401 (HMAC fails) | `HTTP 401 "Invalid token"` | PASS |

**Evidence - target document id (attacker learned it out-of-band, e.g. shoulder-surfing)**

```
763ffc38-2da2-48c5-b420-1395c5f07b12
```

**Evidence - audit log (latest access_denied / token_invalid events)**

```
#19 eve access_denied denied target=763ffc38.. {"attempted":"share","reason":"no_acl_entry"}
#18 eve access_denied denied target=763ffc38.. {"attempted":"list_shares","reason":"no_acl_entry"}
#17 eve access_denied denied target=763ffc38.. {"attempted":"verify","reason":"no_acl_entry"}
#16 eve access_denied denied target=763ffc38.. {"attempted":"download","reason":"no_acl_entry"}
#21 None token_invalid denied target=None.. {"path":"/api/documents/763ffc38-2da2-48c5-b420-1395c5f07b12","reason":"InvalidSignatureError"}
#20 None token_invalid denied target=None.. {"path":"/api/documents/763ffc38-2da2-48c5-b420-1395c5f07b12","reason":"InvalidAlgorithmError"}
```

**Limitations & mitigations**

- A user who is legitimately granted access can still leak content out-of-band (screenshots, retyping). Access control cannot prevent authorised disclosure; mitigated only by audit, watermarking and policy.

## Scenario 2: Identifier manipulation (IDOR)

**Threat:** User changes the document identifier in API requests (guessing, incrementing, injection, path traversal) to reach another user's document.  
**Asset:** All documents not shared with the requester

| Step | Expected | Actual | Result |
|---|---|---|---|
| eve uploads her own document (control) | HTTP 201 | `HTTP 201 {"document": {"ciphertext_sha256": "1eec20c189209e9ed377b290bd53ab26ec0e7d086c88ce7b91d04277a9649208", "cipher` | PASS |
| eve reads HER OWN document (control) | HTTP 200 | `HTTP 200 {"document": {"ciphertext_sha256": "1eec20c189209e9ed377b290bd53ab26ec0e7d086c88ce7b91d04277a9649208", "cipher` | PASS |
| eve -> download with real id of alice's private doc swapped in | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| eve -> download with eve's own id +1 (sequential guess) | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| eve -> download with random UUIDv4 | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| eve -> download with integer id '1' | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| eve -> download with SQL injection ' OR '1'='1 | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| eve -> download with path traversal ../../etc/passwd | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| eve -> download with upper-cased real id | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| responses for existing vs non-existing ids are indistinguishable | identical error body | `1 distinct body/bodies` | PASS |
| bob (has OTHER shares from alice) swaps in id of an unshared alice doc | HTTP 404 | `HTTP 404 "Document not found"` | PASS |

**Evidence - ID space**

```
document ids are UUIDv4: 122 random bits -> P(guess) ~ 2^-122
example: 763ffc38-2da2-48c5-b420-1395c5f07b12
```

**Evidence - audit log**

```
#30 bob access_denied denied target=763ffc38.. {"attempted":"read","reason":"no_acl_entry"}
#29 eve access_denied denied target=763FFC38.. {"attempted":"download","reason":"no_such_document"}
#28 eve access_denied denied target=' OR '1'.. {"attempted":"download","reason":"malformed_id"}
#27 eve access_denied denied target=1.. {"attempted":"download","reason":"malformed_id"}
#26 eve access_denied denied target=a53584c9.. {"attempted":"download","reason":"no_such_document"}
```

**Limitations & mitigations**

- UUIDs are not secrets - if an id leaks (logs, screenshots) the ACL check is the real control. Unguessable ids only reduce enumeration; they are defence in depth.

## Scenario 3: Storage exposure

**Threat:** Attacker obtains a copy of the blob storage directory and the SQLite database file (stolen backup, misconfigured volume, compromised host account).  
**Asset:** Document contents, filenames, keys

| Step | Expected | Actual | Result |
|---|---|---|---|
| grep blobs for known plaintext / filenames | 0 matches | `0 matches` | PASS |
| blob filenames reveal nothing (random UUID.bin) | UUIDv4 names only | `5 blobs, all UUID names=True` | PASS |
| grep raw database file (+WAL) for plaintext/filenames | 0 matches | `0 matches []` | PASS |
| offline dictionary attack on alice's wrapped private key (4 wrong guesses) | all guesses rejected by AES-GCM | `cracked=False, 140 ms/guess` | PASS |

**Evidence - ls secure_storage/ (first 4)**

```
0a5a4ab6-058e-48df-9374-392397c889c8.bin  78 bytes
1008a75b-a2b8-468b-8a19-0355c62a6b05.bin  134 bytes
26701750-1f73-4d0c-8f94-9b7a48ed937b.bin  95 bytes
9c89d6e0-bc62-4be3-9c4d-3959b9ca6f82.bin  87 bytes
```

**Evidence - hexdump of a blob (first 48 bytes)**

```
69 f6 51 77 3f 19 b0 90 3e b2 30 d1 3e b0 10 61
81 29 45 67 4d 97 eb 71 9e 13 ea 18 59 26 f5 bc
ad c9 e0 08 52 fe 5f dd 99 42 27 d1 f5 62 4e 31
```

**Evidence - byte entropy of blobs (bits/byte; ~8 = random, small files score lower)**

```
0a5a4ab6..: 6.11
1008a75b..: 6.60
26701750..: 6.26
9c89d6e0..: 6.16
```

**Evidence - what a DB thief sees for alice**

```
password_hash = $argon2id$v=19$m=65536,t=3,p=4$qIwiX+nooPv/5ReYUHBoqg$sqipBb...
enc_private_key = d0f5fafeb6353f429a7d89890e704979bc1f83c40ef0ff55... (1810 bytes, AES-GCM)
wrapped_dek  = 201cef8040546316402e9bac11992a4a550fd8c336ae8002... (RSA-OAEP, 384 bytes)
```

**Evidence - attacker cost estimate**

```
Argon2id cost on this machine: ~140 ms and 64 MiB per guess
10^8-word dictionary => ~0.4 CPU-years (single core)
```

**Limitations & mitigations**

- Metadata that IS exposed: number of documents, ciphertext sizes (plaintext size + 28 bytes), timestamps, owner/ACL graph, usernames, audit log. Weak user passwords remain the weakest link: Argon2id only slows guessing. Mitigation: password policy/breached-password check, padding blobs to size buckets, encrypting the SQLite file itself (SQLCipher) and storing KEK material in an HSM/KMS.

## Scenario 4: Out-of-band document modification

**Threat:** Attacker with write access to storage (and optionally the DB) modifies a stored document outside the application workflow.  
**Asset:** Integrity of Q4_Financial_Report.txt

| Step | Expected | Actual | Result |
|---|---|---|---|
| 4a bob downloads tampered document | HTTP 409, content NOT served | `HTTP 409 "Integrity check failed - the stored document has been modified or corrupted and will not be served."` | PASS |
| 4a owner runs integrity verification | ciphertext_sha256_ok=false, aead_tag_ok=false | `{"aead_tag_ok": false, "blob_present": true, "ciphertext_sha256_ok": false, "plaintext_sha256_ok": null}` | PASS |
| 4a admin keyless storage scan (cannot decrypt, can detect) | status TAMPERED | `[{"document_id": "b103d9cf-9977-40d9-b8d7-8a6fb42ec963", "status": "TAMPERED"}]` | PASS |
| 4b attacker also rewrites ciphertext_sha256 in DB to match | hash ok BUT aead_tag_ok=false | `{"aead_tag_ok": false, "blob_present": true, "ciphertext_sha256_ok": true, "plaintext_sha256_ok": null}` | PASS |
| 4b download still refused | HTTP 409 | `HTTP 409 "Integrity check failed - the stored document has been modified or corrupted and will not be served."` | PASS |
| 4c attacker substitutes a validly-formed blob encrypted under their own key | HTTP 409 (cannot forge GCM tag without the DEK) | `HTTP 409 "Integrity check failed - the stored document has been modified or corrupted and will not be served."` | PASS |
| restore original blob -> document readable again | HTTP 200 | `HTTP 200 (content served, SHA-256 header=8c2e80d4aabd3b92...)` | PASS |

**Evidence - 4a attacker flips 1 bit at offset 40**

```
before: 7c e3 eb d2 fe 37 14 e0
after : 7c e3 eb d2 ff 37 14 e0
```

**Evidence - audit log**

```
#36 bob integrity_violation failure target=b103d9cf.. {"aead_tag_ok":false,"blob_present":true,"ciphertext_sha256_ok":true,"plaintext_sha256_ok":null}
#35 bob integrity_violation failure target=b103d9cf.. {"aead_tag_ok":false,"blob_present":true,"ciphertext_sha256_ok":true,"plaintext_sha256_ok":null}
#31 bob integrity_violation failure target=b103d9cf.. {"aead_tag_ok":false,"blob_present":true,"ciphertext_sha256_ok":false,"plaintext_sha256_ok":null}
```

**Limitations & mitigations**

- Detection, not prevention: a tampered or deleted blob is a denial of service for that document. Mitigation: versioned, immutable backups / object-lock storage so a known-good ciphertext can be restored. An attacker who can roll BOTH the DB row and blob back to an older consistent state (rollback attack) is only detectable by comparing with the audit log / external anchor of version numbers.

## Scenario 5: Privilege misuse

**Threat:** Users attempt operations beyond their assigned document role or system role; admin attempts to read a user's private document.  
**Asset:** Integrity of documents/ACLs, confidentiality against privileged insiders

| Step | Expected | Actual | Result |
|---|---|---|---|
| VIEWER bob -> upload new content | HTTP 403 | `HTTP 403 "Your role (viewer) does not permit 'update'"` | PASS |
| VIEWER bob -> rename | HTTP 403 | `HTTP 403 "Your role (viewer) does not permit 'rename'"` | PASS |
| VIEWER bob -> delete | HTTP 403 | `HTTP 403 "Your role (viewer) does not permit 'delete'"` | PASS |
| VIEWER bob -> share with eve | HTTP 403 | `HTTP 403 "Your role (viewer) does not permit 'share'"` | PASS |
| VIEWER bob -> list ACL | HTTP 403 | `HTTP 403 "Your role (viewer) does not permit 'list_shares'"` | PASS |
| VIEWER bob -> revoke own access/others | HTTP 403 | `HTTP 403 "Your role (viewer) does not permit 'revoke'"` | PASS |
| EDITOR bob -> update content (positive control) | HTTP 200 | `HTTP 200 {"blob_sha256": "77f1733363d4b5bc0de7875ef1fcdb99835aea2b9a946130672aa4b295237f3c", "dek_version": 2, "ok": tr` | PASS |
| EDITOR bob -> delete | HTTP 403 | `HTTP 403 "Your role (editor) does not permit 'delete'"` | PASS |
| EDITOR bob -> share with eve | HTTP 403 | `HTTP 403 "Your role (editor) does not permit 'share'"` | PASS |
| cross-site style request without CSRF token | HTTP 403 | `HTTP 403 "CSRF token missing or invalid"` | PASS |
| USER eve -> /api/admin/users | HTTP 403 | `HTTP 403 "Insufficient role"` | PASS |
| USER eve -> /api/admin/audit | HTTP 403 | `HTTP 403 "Insufficient role"` | PASS |
| USER eve -> /api/admin/audit/verify | HTTP 403 | `HTTP 403 "Insufficient role"` | PASS |
| register with injected role=admin (mass assignment) | account created with role=user | `HTTP 201 {"id": "79c791dc-f8b1-436d-9231-2a0e95189e79", "role": "user", "username": "mallory"}` | PASS |
| ADMIN lists documents | admin sees none of the users' documents | `owned=0 shared=0` | PASS |
| ADMIN -> metadata of alice's private doc | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| ADMIN -> download of alice's private doc | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| ADMIN inventory endpoint exposes no filenames/content | no 'filename' field | `fields=['ciphertext_sha256', 'ciphertext_size', 'created_at', 'dek_version', 'id', 'owner', 'principals', 'updated_at', 'version']` | PASS |
| rogue DB insert gives admin an ACL row -> download | HTTP 403 (no wrapped DEK = no key) | `HTTP 403 "No key material available for this user"` | PASS |

**Evidence - audit log**

```
#53 admin access_denied denied target=763ffc38.. {"attempted":"download","reason":"no_acl_entry"}
#52 admin access_denied denied target=763ffc38.. {"attempted":"read","reason":"no_acl_entry"}
#50 eve access_denied denied target=/api/adm.. {"reason":"role_required","required":["admin"]}
#49 eve access_denied denied target=/api/adm.. {"reason":"role_required","required":["admin"]}
#48 eve access_denied denied target=/api/adm.. {"reason":"role_required","required":["admin"]}
#46 bob access_denied denied target=706315c0.. {"attempted":"share","reason":"insufficient_document_role","role":"editor"}
#54 admin decrypt_failed failure target=763ffc38.. {"reason":"no_wrapped_key_for_user"}
```

**Limitations & mitigations**

- A fully compromised RUNNING server (attacker with code execution) sees plaintext and session-unwrapped private keys of users who are logged in. Mitigation: client-side (end-to-end) encryption, HSM-backed keys, short session lifetime.

## Scenario 6: Permission revocation

**Threat:** User keeps trying to access a document after the owner revoked (or the grant expired); a malicious insider retained old key material.  
**Asset:** Confidentiality of Q4_Financial_Report.txt after revocation

| Step | Expected | Actual | Result |
|---|---|---|---|
| bob downloads while authorised (saves a local copy) | HTTP 200 | `HTTP 200 (106 bytes saved locally)` | PASS |
| alice revokes bob | HTTP 200, dek_rotated=true | `HTTP 200 {"dek_rotated": true, "new_dek_version": 2, "ok": true, "revoked": "bob"}` | PASS |
| bob (same, still-valid session) -> metadata after revocation | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| bob (same, still-valid session) -> download after revocation | HTTP 404 | `HTTP 404 "Document not found"` | PASS |
| document removed from bob's 'Shared with me' | not listed | `listed=False` | PASS |
| insider uses RETAINED old DEK on the new ciphertext | decryption fails (key rotated) | `decrypted=False` | PASS |
| insider decrypts his OWN stolen copy of the OLD blob | succeeds - inherent limitation | `decrypted=True` | PASS |
| bob's previously downloaded local copy | still readable - inherent limitation | `contains plaintext=True` | PASS |
| alice grants eve viewer access expiring in 3 s | HTTP 201 | `HTTP 201 {"expires_at": 1795949940.837825, "grantee": "eve", "ok": true, "role": "viewer"}` | PASS |
| eve downloads within the window | HTTP 200 | `HTTP 200` | PASS |
| eve downloads after expiry | HTTP 404 + grant purged | `HTTP 404 "Document not found"` | PASS |
| expiry flags DEK for rotation; owner's next access rotates it | needs_rotation 1 -> 0 | `1 -> 0` | PASS |

**Evidence - DB state**

```
dek_version 1 -> 2
blob 1008a75b.. -> 1f5782e8.. (old blob deleted)
wrapped DEK rows for bob: 0
```

**Evidence - audit log**

```
#56 alice share_revoke success target=b103d9cf.. {"previous_role":"viewer","revoked_user":"bob","revoked_user_id":"bfaa717c-cf66-4fb3-8a08-a5c1e75724f9"}
#62 eve share_expired success target=b103d9cf.. {"grantee_id":"462f0391-fab0-4c2c-b2dd-70e102800dea"}
#64 alice key_rotation success target=b103d9cf.. {"new_dek_version":3,"reason":"pending_after_expiry","recipients":1}
#57 alice key_rotation success target=b103d9cf.. {"new_dek_version":2,"reason":"revocation","recipients":1}
```

**Limitations & mitigations**

- Revocation cannot recall data already downloaded or copied (the 'analog hole'). Expiry is enforced on the next request; cryptographic rotation after an expiry is deferred until the owner is online (the server holds no key to do it alone).

## Scenario 7: Audit tampering

**Threat:** Insider/attacker with database access alters or deletes audit records to hide activity (e.g. eve's denied access attempts).  
**Asset:** Integrity and completeness of the audit trail

| Step | Expected | Actual | Result |
|---|---|---|---|
| baseline chain verification | valid=true | `{"valid": true, "total_entries": 65, "anchor": "ok"}` | PASS |
| 7a UPDATE audit_log ... (normal connection) | blocked by append-only trigger | `sqlite3 error: audit_log is append-only` | PASS |
| 7a DELETE FROM audit_log ... (normal connection) | blocked by append-only trigger | `sqlite3 error: audit_log is append-only` | PASS |
| 7b attacker drops triggers, flips outcome denied->success | valid=false, detects ROW_MODIFIED | `valid=False issues=['ROW_MODIFIED'] first@seq 15` | PASS |
| 7c attacker deletes eve's row from the middle of the log | valid=false, detects SEQUENCE_GAP | `valid=False issues=['BROKEN_LINK', 'SEQUENCE_GAP'] first@seq 16` | PASS |
| 7d attacker deletes the 3 most recent rows (tail truncation) | valid=false, detects TRUNCATION | `valid=False issues=['TRUNCATION'] first@seq 63` | PASS |
| 7e attacker edits a row AND recomputes the whole chain | valid=false, detects CHAIN_RECOMPUTED | `valid=False issues=['CHAIN_RECOMPUTED'] first@seq 66` | PASS |
| 7f ...and also rewrites the anchor file (no HMAC key) | valid=false, detects ANCHOR_FORGED | `valid=False issues=['ANCHOR_FORGED'] first@seq 66` | PASS |
| after restoring from snapshot | valid=true | `valid=True` | PASS |
| audit log contains no passwords, tokens or document content | 0 secrets found | `0 found []` | PASS |

**Evidence - target row**

```
{'seq': 15, 'outcome': 'denied', 'actor_username': 'eve', 'action': 'access_denied'}
```

**Evidence - verifier output - 7b attacker drops triggers, flips outcom**

```
{"detail": "stored current_hash does not match recomputed hash (row content altered)", "seq": 15, "type": "ROW_MODIFIED"}
```

**Evidence - verifier output - 7c attacker deletes eve's row from the m**

```
{"detail": "expected seq 15, found 16 (1 row(s) deleted)", "seq": 16, "type": "SEQUENCE_GAP"}
{"detail": "previous_hash does not match hash of preceding row", "seq": 16, "type": "BROKEN_LINK"}
```

**Evidence - verifier output - 7d attacker deletes the 3 most recent ro**

```
{"detail": "anchor records 66 entries but log ends at 63 (tail rows deleted)", "seq": 63, "type": "TRUNCATION"}
```

**Evidence - verifier output - 7e attacker edits a row AND recomputes t**

```
{"detail": "hash at anchored position differs from the sealed anchor - chain was rewritten/recomputed", "seq": 66, "type": "CHAIN_RECOMPUTED"}
```

**Evidence - verifier output - 7f ...and also rewrites the anchor file **

```
{"detail": "anchor HMAC invalid - anchor file was tampered with", "seq": 66, "type": "ANCHOR_FORGED"}
```

**Limitations & mitigations**

- An attacker who controls the whole server (DB + anchor file + HMAC key) can still rewrite history undetectably. Mitigation: stream the chain head to an external append-only / WORM store or remote syslog/SIEM the server cannot modify, or periodically publish signed checkpoints (RFC 6962-style transparency log).
