"""Tamper-evident, hash-chained audit log.

  current_hash = SHA-256( canonical_json([previous_hash, seq, timestamp, actor_id,
                          actor_username, action, target_type, target_id, outcome, ip, details]) )

Canonical JSON (instead of raw string concatenation) removes field-boundary
ambiguity ("ab"+"c" == "a"+"bc").  Three layers of protection:

  1. SQLite triggers make the table append-only for the application connection.
  2. The hash chain detects modification, insertion or deletion of any row.
  3. An external HMAC-sealed anchor (head seq + head hash, keyed with a secret that
     is NOT in the database) detects tail truncation and wholesale chain recomputation
     by an attacker who only has database write access.
"""
import json
import os
import threading
from datetime import datetime, timezone

from flask import current_app, g, has_request_context, request

from . import db as dbmod
from .crypto_service import constant_time_eq, hmac_sha256_hex, sha256_hex

GENESIS_HASH = "0" * 64
_lock = threading.Lock()

# Keys that must never be written to the log, even by mistake.
_FORBIDDEN_KEYS = {"password", "new_password", "old_password", "token", "dek", "key",
                   "private_key", "session_key", "content", "plaintext", "csrf"}


def _scrub(details: dict) -> dict:
    clean = {}
    for k, v in (details or {}).items():
        if k.lower() in _FORBIDDEN_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > 200:
            clean[k] = v[:200] + "..."
        else:
            clean[k] = v
    return clean


def compute_hash(previous_hash, seq, timestamp, actor_id, actor_username, action,
                 target_type, target_id, outcome, ip, details_json) -> str:
    material = json.dumps([previous_hash, seq, timestamp, actor_id, actor_username, action,
                           target_type, target_id, outcome, ip, details_json],
                          separators=(",", ":"), ensure_ascii=False)
    return sha256_hex(material.encode())


def _anchor_mac(key: bytes, seq: int, head: str) -> str:
    return hmac_sha256_hex(key, f"sdms-audit-anchor|{seq}|{head}".encode())


def _write_anchor(seq: int, head: str):
    cfg = current_app.config
    anchor = {"seq": seq, "head_hash": head,
              "updated_at": datetime.now(timezone.utc).isoformat(),
              "mac": _anchor_mac(cfg["AUDIT_HMAC_KEY"], seq, head)}
    path = cfg["AUDIT_ANCHOR_PATH"]
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(anchor, fh)
    os.replace(tmp, path)


def log_event(action: str, outcome: str = "success", target_type: str | None = None,
              target_id: str | None = None, details: dict | None = None,
              actor_id: str | None = None, actor_username: str | None = None):
    """Append one audit event. Uses its own connection so that a denied request that is
    rolled back still leaves a committed audit trail."""
    if has_request_context() and g.get("in_tx"):
        g.audit_queue.append(dict(action=action, outcome=outcome, target_type=target_type,
                                  target_id=target_id, details=details, actor_id=actor_id,
                                  actor_username=actor_username))
        return
    if has_request_context():
        user = g.get("user")
        if actor_id is None and user is not None:
            actor_id, actor_username = user["id"], user["username"]
        ip = request.headers.get("X-Real-IP") or request.remote_addr
    else:
        ip = "local"
    details_json = json.dumps(_scrub(details or {}), sort_keys=True, separators=(",", ":"))
    ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")

    with _lock:
        conn = dbmod.connect(current_app.config["DB_PATH"])
        try:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute(
                "SELECT seq, current_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            seq = (last["seq"] + 1) if last else 1
            prev = last["current_hash"] if last else GENESIS_HASH
            cur = compute_hash(prev, seq, ts, actor_id, actor_username, action, target_type,
                               target_id, outcome, ip, details_json)
            conn.execute(
                "INSERT INTO audit_log (seq, timestamp, actor_id, actor_username, action, "
                "target_type, target_id, outcome, ip, details, previous_hash, current_hash) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (seq, ts, actor_id, actor_username, action, target_type, target_id, outcome,
                 ip, details_json, prev, cur))
            conn.execute("COMMIT")
            _write_anchor(seq, cur)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def verify_chain() -> dict:
    """Walk the whole chain and the external anchor; report every inconsistency."""
    cfg = current_app.config
    conn = dbmod.connect(cfg["DB_PATH"])
    try:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
    finally:
        conn.close()

    issues = []
    prev_hash, expected_seq = GENESIS_HASH, 1
    for r in rows:
        if r["seq"] != expected_seq:
            issues.append({"seq": r["seq"], "type": "SEQUENCE_GAP",
                           "detail": f"expected seq {expected_seq}, found {r['seq']} "
                                     f"({r['seq'] - expected_seq} row(s) deleted)"})
        if r["previous_hash"] != prev_hash:
            issues.append({"seq": r["seq"], "type": "BROKEN_LINK",
                           "detail": "previous_hash does not match hash of preceding row"})
        recomputed = compute_hash(r["previous_hash"], r["seq"], r["timestamp"], r["actor_id"],
                                  r["actor_username"], r["action"], r["target_type"],
                                  r["target_id"], r["outcome"], r["ip"], r["details"])
        if not constant_time_eq(recomputed, r["current_hash"]):
            issues.append({"seq": r["seq"], "type": "ROW_MODIFIED",
                           "detail": "stored current_hash does not match recomputed hash "
                                     "(row content altered)"})
        prev_hash = r["current_hash"]
        expected_seq = r["seq"] + 1

    anchor_status = "missing"
    try:
        with open(cfg["AUDIT_ANCHOR_PATH"]) as fh:
            anchor = json.load(fh)
        if not constant_time_eq(_anchor_mac(cfg["AUDIT_HMAC_KEY"], anchor["seq"],
                                            anchor["head_hash"]), anchor["mac"]):
            anchor_status = "invalid_mac"
            issues.append({"seq": anchor.get("seq"), "type": "ANCHOR_FORGED",
                           "detail": "anchor HMAC invalid - anchor file was tampered with"})
        else:
            anchor_status = "ok"
            by_seq = {r["seq"]: r for r in rows}
            last_seq = rows[-1]["seq"] if rows else 0
            if anchor["seq"] > last_seq:
                issues.append({"seq": last_seq, "type": "TRUNCATION",
                               "detail": f"anchor records {anchor['seq']} entries but log "
                                         f"ends at {last_seq} (tail rows deleted)"})
            elif anchor["seq"] in by_seq and not constant_time_eq(
                    by_seq[anchor["seq"]]["current_hash"], anchor["head_hash"]):
                issues.append({"seq": anchor["seq"], "type": "CHAIN_RECOMPUTED",
                               "detail": "hash at anchored position differs from the sealed "
                                         "anchor - chain was rewritten/recomputed"})
            elif anchor["seq"] < last_seq:
                issues.append({"seq": anchor["seq"], "type": "UNANCHORED_ROWS",
                               "detail": f"{last_seq - anchor['seq']} row(s) appended after the "
                                         "last sealed anchor (possible out-of-band insert)"})
    except FileNotFoundError:
        if rows:
            issues.append({"seq": None, "type": "ANCHOR_MISSING",
                           "detail": "external anchor file not found"})

    return {"valid": not issues, "total_entries": len(rows),
            "head_hash": rows[-1]["current_hash"] if rows else GENESIS_HASH,
            "anchor": anchor_status, "issues": issues}
