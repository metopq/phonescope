"""Security, RBAC, PBKDF2 auth, Fernet secret storage, rate limiting & chained audit logging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from .database import db_session, get_db_path, init_db

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    Fernet = None  # type: ignore
    InvalidToken = Exception  # type: ignore


ROLE_HIERARCHY: Dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "investigator": 3,
    "admin": 4,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    salt_bytes = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 200_000)
    return f"pbkdf2_sha256$200000${base64.b64encode(salt_bytes).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iter_str)
        salt_bytes = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(dk_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iters)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _get_fernet_key() -> bytes:
    env_key = os.environ.get("PHONESCOPE_MASTER_KEY", "").strip()
    if env_key:
        raw = hashlib.sha256(env_key.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(raw)
    key_file = get_db_path().parent / ".phonescope_master.key"
    if key_file.is_file():
        return key_file.read_bytes().strip()
    key = base64.urlsafe_b64encode(secrets.token_bytes(32))
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_bytes(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    if Fernet is not None:
        token = Fernet(_get_fernet_key()).encrypt(plaintext.encode("utf-8"))
        return "fernet:" + token.decode("ascii")
    # Fallback XOR+HMAC stream only if cryptography is not installed
    key = hashlib.sha256(_get_fernet_key()).digest()
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = hashlib.sha256(key + nonce).digest()
    out = bytes(b ^ stream[i % len(stream)] for i, b in enumerate(data))
    mac = hmac.new(key, nonce + out, hashlib.sha256).digest()
    return "hmac:" + base64.urlsafe_b64encode(nonce + mac + out).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    if ciphertext.startswith("fernet:") and Fernet is not None:
        raw = ciphertext[len("fernet:") :].encode("ascii")
        try:
            return Fernet(_get_fernet_key()).decrypt(raw).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt stored secret with current master key.") from exc
    if ciphertext.startswith("hmac:"):
        blob = base64.urlsafe_b64decode(ciphertext[len("hmac:") :].encode("ascii"))
        nonce, mac, out = blob[:16], blob[16:48], blob[48:]
        key = hashlib.sha256(_get_fernet_key()).digest()
        expected = hmac.new(key, nonce + out, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            raise ValueError("Integrity check failed on encrypted secret.")
        stream = hashlib.sha256(key + nonce).digest()
        return bytes(b ^ stream[i % len(stream)] for i, b in enumerate(out)).decode("utf-8")
    raise ValueError("Unsupported secret ciphertext format.")


def ensure_default_admin(db_path: Optional[Path] = None) -> Dict[str, Any]:
    init_db(db_path)
    default_user = os.environ.get("PHONESCOPE_ADMIN_USER", "admin").strip() or "admin"
    env_pass = os.environ.get("PHONESCOPE_ADMIN_PASSWORD", "").strip()
    with db_session(db_path) as conn:
        row = conn.execute("SELECT user_id, username, role FROM users WHERE username = ?", (default_user,)).fetchone()
        if row:
            return {"user_id": row["user_id"], "username": row["username"], "role": row["role"], "created": False}
        generated_pass: Optional[str] = None
        if env_pass:
            bootstrap_pass = env_pass
        else:
            generated_pass = secrets.token_urlsafe(15)
            bootstrap_pass = generated_pass
        now = utc_now_iso()
        cur = conn.execute(
            "INSERT INTO users (username, role, password_hash, active, created_at) VALUES (?, 'admin', ?, 1, ?)",
            (default_user, hash_password(bootstrap_pass), now),
        )
        result: Dict[str, Any] = {
            "user_id": cur.lastrowid,
            "username": default_user,
            "role": "admin",
            "created": True,
        }
        if generated_pass is not None:
            result["bootstrap_password"] = generated_pass
            import sys
            print(
                f"[!] Initial admin account created: username='{default_user}' | "
                f"one-time password='{generated_pass}'\n"
                f"    Set PHONESCOPE_ADMIN_PASSWORD before startup or change it in Settings.",
                file=sys.stderr,
            )
        return result


def set_user_password(username: str, new_password: str, db_path: Optional[Path] = None) -> bool:
    """Update a user's password hash and revoke existing active sessions."""
    pw_hash = hash_password(new_password)
    with db_session(db_path) as conn:
        row = conn.execute("SELECT user_id FROM users WHERE username = ?", (username.strip(),)).fetchone()
        if not row:
            return False
        conn.execute("UPDATE users SET password_hash = ? WHERE user_id = ?", (pw_hash, row["user_id"]))
        conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["user_id"],))
        return True


def create_user(username: str, password: str, role: str = "investigator", db_path: Optional[Path] = None) -> Dict[str, Any]:
    username = username.strip()
    if not username or len(username) < 3:
        raise ValueError("Username must be at least 3 characters.")
    if role not in ROLE_HIERARCHY:
        raise ValueError(f"Invalid role '{role}'. Allowed: {', '.join(ROLE_HIERARCHY)}")
    now = utc_now_iso()
    with db_session(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO users (username, role, password_hash, active, created_at) VALUES (?, ?, ?, 1, ?)",
            (username, role, hash_password(password), now),
        )
        return {"user_id": cur.lastrowid, "username": username, "role": role, "created_at": now}


def authenticate_user(username: str, password: str, ttl_hours: int = 12, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT user_id, username, role, password_hash, active FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
        if not row or not row["active"]:
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        raw_token = "ps_" + secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=ttl_hours)
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, ?, 0)",
            (
                hash_token(raw_token),
                row["user_id"],
                row["username"],
                row["role"],
                now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        )
        return {
            "token": raw_token,
            "username": row["username"],
            "role": row["role"],
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }


def validate_session_token(raw_token: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    if not raw_token:
        return None
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT user_id, username, role, expires_at, revoked FROM sessions WHERE token_hash = ?",
            (hash_token(raw_token),),
        ).fetchone()
        if not row or row["revoked"]:
            return None
        expires = datetime.strptime(row["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > expires:
            return None
        return {"user_id": row["user_id"], "username": row["username"], "role": row["role"]}


def revoke_session_token(raw_token: str, db_path: Optional[Path] = None) -> bool:
    with db_session(db_path) as conn:
        cur = conn.execute("UPDATE sessions SET revoked = 1 WHERE token_hash = ?", (hash_token(raw_token),))
        return cur.rowcount > 0


def has_role(user_role: str, required_role: str) -> bool:
    return ROLE_HIERARCHY.get(user_role, 0) >= ROLE_HIERARCHY.get(required_role, 99)


def record_audit_event(
    actor: str,
    role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Optional[Dict[str, Any]] = None,
    ip_address: str = "127.0.0.1",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    now = utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False)
    with db_session(db_path) as conn:
        prev = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
        prev_hash = prev["entry_hash"] if prev else "GENESIS"
        material = f"{now}|{actor}|{role}|{action}|{resource_type}|{resource_id}|{details_json}|{ip_address}|{prev_hash}"
        entry_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
        cur = conn.execute(
            """
            INSERT INTO audit_logs
                (timestamp, actor, role, action, resource_type, resource_id, details_json, ip_address, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, actor, role, action, resource_type, resource_id, details_json, ip_address, prev_hash, entry_hash),
        )
        return {"log_id": cur.lastrowid, "timestamp": now, "entry_hash": entry_hash, "prev_hash": prev_hash}


def verify_audit_chain(db_path: Optional[Path] = None) -> Dict[str, Any]:
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY log_id ASC").fetchall()
    prev_hash = "GENESIS"
    broken: List[int] = []
    for row in rows:
        material = (
            f"{row['timestamp']}|{row['actor']}|{row['role']}|{row['action']}|"
            f"{row['resource_type']}|{row['resource_id']}|{row['details_json']}|"
            f"{row['ip_address']}|{row['prev_hash']}"
        )
        expected = hashlib.sha256(material.encode("utf-8")).hexdigest()
        if row["prev_hash"] != prev_hash or row["entry_hash"] != expected:
            broken.append(row["log_id"])
        prev_hash = row["entry_hash"]
    return {
        "total_entries": len(rows),
        "intact": len(broken) == 0,
        "broken_log_ids": broken,
    }


def list_audit_logs(limit: int = 100, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT ?", (limit,)).fetchall()
    return [
        {
            "log_id": r["log_id"],
            "timestamp": r["timestamp"],
            "actor": r["actor"],
            "role": r["role"],
            "action": r["action"],
            "resource_type": r["resource_type"],
            "resource_id": r["resource_id"],
            "details": json.loads(r["details_json"]),
            "ip_address": r["ip_address"],
            "entry_hash": r["entry_hash"],
        }
        for r in rows
    ]


class RateLimiter:
    """Thread-safe sliding-window rate limiter."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False, 0
            dq.append(now)
            return True, self.max_requests - len(dq)


def purge_expired_records(
    retention_days: int = 90,
    actor: str = "admin",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Enforce data retention policy on expired sessions and aged telemetry/lookups.

    Never deletes immutable vaulted forensic evidence or chained audit logs.
    """
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    now = utc_now_iso()
    with db_session(db_path) as conn:
        del_sessions = conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,)).rowcount
        del_locations = conn.execute("DELETE FROM location_records WHERE recorded_at < ?", (cutoff,)).rowcount
        del_lookups = conn.execute("DELETE FROM phone_investigations WHERE created_at < ?", (cutoff,)).rowcount
    record_audit_event(
        actor=actor,
        role="admin",
        action="DATA_RETENTION_PURGE",
        resource_type="database",
        resource_id=f"retention_{retention_days}d",
        details={
            "retention_days": retention_days,
            "cutoff_utc": cutoff,
            "purged_sessions": del_sessions,
            "purged_locations": del_locations,
            "purged_phone_lookups": del_lookups,
        },
        db_path=db_path,
    )
    return {
        "retention_days": retention_days,
        "cutoff_utc": cutoff,
        "purged_sessions": del_sessions,
        "purged_locations": del_locations,
        "purged_phone_lookups": del_lookups,
        "forensic_evidence_preserved": True,
        "audit_chain_preserved": True,
    }
