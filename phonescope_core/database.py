"""SQLite persistence layer for PhoneScope v2.0.1 unified intelligence platform."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def get_db_path() -> Path:
    env_path = os.environ.get("PHONESCOPE_DB_PATH", "").strip()
    if env_path:
        p = Path(env_path).expanduser().resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    return DEFAULT_DATA_DIR / "phonescope.db"


def get_evidence_vault_dir() -> Path:
    env_dir = os.environ.get("PHONESCOPE_EVIDENCE_DIR", "").strip()
    if env_dir:
        p = Path(env_dir).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p
    p = get_db_path().parent / "evidence_vault"
    p.mkdir(parents=True, exist_ok=True)
    return p


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'investigator', 'analyst', 'viewer')),
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    classification TEXT NOT NULL DEFAULT 'INTERNAL',
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'ACTIVE', 'CLOSED', 'ARCHIVED')),
    lead_investigator TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 365,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS phone_investigations (
    lookup_id TEXT PRIMARY KEY,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    e164 TEXT NOT NULL,
    raw_input TEXT NOT NULL,
    result_json TEXT NOT NULL,
    attribution_json TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authorized_devices (
    device_id TEXT PRIMARY KEY,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    label TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT 'android',
    owner_label TEXT NOT NULL DEFAULT '',
    consent_granted INTEGER NOT NULL DEFAULT 0,
    consent_statement TEXT NOT NULL DEFAULT '',
    consent_timestamp TEXT,
    consent_revoked_at TEXT,
    sharing_active INTEGER NOT NULL DEFAULT 0,
    device_token_hash TEXT NOT NULL,
    battery_pct REAL,
    network_type TEXT,
    last_accuracy_m REAL,
    last_lat REAL,
    last_lon REAL,
    last_seen_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS location_records (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL REFERENCES authorized_devices(device_id) ON DELETE CASCADE,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    accuracy_m REAL,
    speed_mps REAL,
    heading_deg REAL,
    altitude_m REAL,
    battery_pct REAL,
    network_type TEXT,
    source_method TEXT NOT NULL DEFAULT 'authorized_gps',
    recorded_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_loc_device_time ON location_records(device_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_loc_case_time ON location_records(case_id, recorded_at);

CREATE TABLE IF NOT EXISTS geofences (
    geofence_id TEXT PRIMARY KEY,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    center_lat REAL NOT NULL,
    center_lon REAL NOT NULL,
    radius_m REAL NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS geofence_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    geofence_id TEXT NOT NULL REFERENCES geofences(geofence_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES authorized_devices(device_id) ON DELETE CASCADE,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    event_type TEXT NOT NULL CHECK(event_type IN ('ENTER', 'EXIT')),
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    distance_m REAL NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    source TEXT NOT NULL,
    methodology TEXT NOT NULL,
    description TEXT NOT NULL,
    file_path TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    collected_by TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    last_verified_at TEXT
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    custody_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK(action IN ('COLLECTED', 'ACCESSED', 'VERIFIED', 'EXPORTED', 'TRANSFERRED')),
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    sha256_at_action TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'GENERAL',
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_provider_configs (
    provider_name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    encrypted_config TEXT NOT NULL DEFAULT '',
    rate_limit_rpm INTEGER NOT NULL DEFAULT 60,
    last_health_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
    last_checked_at TEXT,
    updated_at TEXT NOT NULL
);
"""


def init_db(db_path: Optional[Path] = None) -> Path:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()
    return path


@contextmanager
def db_session(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    path = db_path or get_db_path()
    if not path.exists():
        init_db(path)
    conn = sqlite3.connect(str(path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
