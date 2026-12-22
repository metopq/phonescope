"""Digital Forensics, Investigation Cases, Immutable Evidence Vault & Timeline Reconstruction."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .database import db_session, get_evidence_vault_dir
from .geospatial import get_location_history, list_authorized_devices, list_geofence_events
from .phone_intel import list_phone_investigations
from .security import record_audit_event, utc_now_iso


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_investigation(
    title: str,
    lead_investigator: str,
    classification: str = "INTERNAL",
    summary: str = "",
    retention_days: int = 365,
    case_id: Optional[str] = None,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    if not title or len(title.strip()) < 3:
        raise ValueError("Investigation title must be at least 3 characters.")
    year = datetime.now(timezone.utc).year
    cid = case_id or f"CASE-{year}-{secrets.token_hex(3).upper()}"
    now = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO investigations
                (case_id, title, classification, status, lead_investigator, summary, retention_days, created_at, updated_at)
            VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?)
            """,
            (cid, title.strip(), classification.strip().upper(), lead_investigator.strip(), summary.strip(), int(retention_days), now, now),
        )
    record_audit_event(
        actor=actor,
        role=role,
        action="CASE_CREATED",
        resource_type="investigation",
        resource_id=cid,
        details={"title": title.strip(), "classification": classification.strip().upper()},
        db_path=db_path,
    )
    return get_investigation(cid, db_path=db_path)


def get_investigation(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM investigations WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            raise ValueError(f"Investigation '{case_id}' not found.")
        notes = conn.execute(
            "SELECT * FROM investigation_notes WHERE case_id = ? ORDER BY created_at ASC",
            (case_id,),
        ).fetchall()
    case_dict = dict(row)
    case_dict["notes"] = [dict(n) for n in notes]
    case_dict["phone_investigations"] = list_phone_investigations(case_id=case_id, db_path=db_path)
    case_dict["authorized_devices"] = list_authorized_devices(case_id=case_id, db_path=db_path)
    case_dict["evidence_items"] = list_evidence_items(case_id=case_id, db_path=db_path)
    return case_dict


def list_investigations(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM investigations ORDER BY updated_at DESC").fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            cid = r["case_id"]
            item = dict(r)
            item["phone_count"] = conn.execute("SELECT COUNT(*) FROM phone_investigations WHERE case_id = ?", (cid,)).fetchone()[0]
            item["device_count"] = conn.execute("SELECT COUNT(*) FROM authorized_devices WHERE case_id = ?", (cid,)).fetchone()[0]
            item["evidence_count"] = conn.execute("SELECT COUNT(*) FROM evidence_items WHERE case_id = ?", (cid,)).fetchone()[0]
            item["note_count"] = conn.execute("SELECT COUNT(*) FROM investigation_notes WHERE case_id = ?", (cid,)).fetchone()[0]
            out.append(item)
    return out


def add_investigation_note(
    case_id: str,
    content: str,
    author: str = "investigator",
    category: str = "ANALYST_NOTE",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    if not content.strip():
        raise ValueError("Note content cannot be empty.")
    now = utc_now_iso()
    with db_session(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO investigation_notes (case_id, author, category, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (case_id, author, category.upper(), content.strip(), now),
        )
        conn.execute("UPDATE investigations SET updated_at = ? WHERE case_id = ?", (now, case_id))
        note_id = cur.lastrowid
    record_audit_event(
        actor=actor if (actor := author) else "investigator",
        role=role,
        action="NOTE_ADDED",
        resource_type="investigation_note",
        resource_id=str(note_id),
        details={"case_id": case_id, "category": category.upper()},
        db_path=db_path,
    )
    return {"note_id": note_id, "case_id": case_id, "author": author, "category": category.upper(), "content": content.strip(), "created_at": now}


def ingest_evidence_bytes(
    case_id: str,
    title: str,
    evidence_type: str,
    source: str,
    methodology: str,
    description: str,
    filename: str,
    raw_bytes: bytes,
    metadata: Optional[Dict[str, Any]] = None,
    collected_by: str = "investigator",
    role: str = "investigator",
    evidence_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Store immutable evidence in the vault with SHA-256 hash and initial chain-of-custody entry."""
    if not raw_bytes:
        raise ValueError("Evidence payload cannot be empty.")
    ev_id = evidence_id or f"EV-{secrets.token_hex(4).upper()}"
    safe_name = Path(filename).name.replace("..", "_") or "evidence.bin"
    base_vault = (db_path.parent / "evidence_vault") if db_path else get_evidence_vault_dir()
    vault_dir = base_vault / ev_id
    vault_dir.mkdir(parents=True, exist_ok=True)
    stored_path = vault_dir / safe_name

    digest = sha256_bytes(raw_bytes)
    if stored_path.exists():
        if sha256_file(stored_path) != digest:
            os.chmod(stored_path, 0o644)
            stored_path.write_bytes(raw_bytes)
    else:
        stored_path.write_bytes(raw_bytes)
    try:
        os.chmod(stored_path, 0o444)  # Read-only preservation
    except OSError:
        pass

    now = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO evidence_items
                (evidence_id, case_id, title, evidence_type, source, methodology, description,
                 file_path, original_filename, sha256_hash, byte_size, metadata_json,
                 collected_by, collected_at, last_verified_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev_id,
                case_id,
                title.strip(),
                evidence_type.strip().upper(),
                source.strip(),
                methodology.strip(),
                description.strip(),
                str(stored_path),
                safe_name,
                digest,
                len(raw_bytes),
                json.dumps(metadata or {}, ensure_ascii=False),
                collected_by,
                now,
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO chain_of_custody (evidence_id, action, actor, role, notes, sha256_at_action, timestamp)
            VALUES (?, 'COLLECTED', ?, ?, ?, ?, ?)
            """,
            (ev_id, collected_by, role, f"Initial immutable vault intake ({safe_name}, {len(raw_bytes)} bytes)", digest, now),
        )
        conn.execute("UPDATE investigations SET updated_at = ? WHERE case_id = ?", (now, case_id))

    record_audit_event(
        actor=collected_by,
        role=role,
        action="EVIDENCE_COLLECTED",
        resource_type="evidence",
        resource_id=ev_id,
        details={"case_id": case_id, "sha256": digest, "bytes": len(raw_bytes)},
        db_path=db_path,
    )
    return get_evidence_item(ev_id, actor=collected_by, role=role, log_access=False, db_path=db_path)


def ingest_evidence_file(
    case_id: str,
    file_path: Path,
    title: str,
    evidence_type: str,
    source: str,
    methodology: str,
    description: str,
    collected_by: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Copy a source file into the immutable vault without modifying the original file."""
    p = Path(file_path)
    if not p.is_file():
        raise FileNotFoundError(f"Evidence file not found: {p}")
    raw = p.read_bytes()
    return ingest_evidence_bytes(
        case_id=case_id,
        title=title,
        evidence_type=evidence_type,
        source=source,
        methodology=methodology,
        description=description,
        filename=p.name,
        raw_bytes=raw,
        metadata={"original_path": str(p.resolve())},
        collected_by=collected_by,
        role=role,
        db_path=db_path,
    )


def get_evidence_item(
    evidence_id: str,
    actor: str = "investigator",
    role: str = "investigator",
    log_access: bool = True,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM evidence_items WHERE evidence_id = ?", (evidence_id,)).fetchone()
        if not row:
            raise ValueError(f"Evidence '{evidence_id}' not found.")
        if log_access:
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO chain_of_custody (evidence_id, action, actor, role, notes, sha256_at_action, timestamp)
                VALUES (?, 'ACCESSED', ?, ?, 'Evidence metadata inspected', ?, ?)
                """,
                (evidence_id, actor, role, row["sha256_hash"], now),
            )
        custody = conn.execute(
            "SELECT * FROM chain_of_custody WHERE evidence_id = ? ORDER BY custody_id ASC",
            (evidence_id,),
        ).fetchall()
    item = dict(row)
    item["metadata"] = json.loads(item.pop("metadata_json", "{}"))
    item["chain_of_custody"] = [dict(c) for c in custody]
    return item


def list_evidence_items(case_id: Optional[str] = None, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    query = "SELECT * FROM evidence_items WHERE 1=1"
    params: List[Any] = []
    if case_id:
        query += " AND case_id = ?"
        params.append(case_id)
    query += " ORDER BY collected_at DESC"
    with db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["metadata"] = json.loads(item.pop("metadata_json", "{}"))
            item["custody_count"] = conn.execute(
                "SELECT COUNT(*) FROM chain_of_custody WHERE evidence_id = ?",
                (r["evidence_id"],),
            ).fetchone()[0]
            out.append(item)
    return out


def verify_evidence_integrity(
    evidence_id: str,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Re-compute SHA-256 hash of stored vault file and log verification in chain of custody."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM evidence_items WHERE evidence_id = ?", (evidence_id,)).fetchone()
        if not row:
            raise ValueError(f"Evidence '{evidence_id}' not found.")
        fp = Path(row["file_path"])
        if not fp.is_file():
            actual = "FILE_MISSING"
            intact = False
        else:
            actual = sha256_file(fp)
            intact = actual == row["sha256_hash"]
        conn.execute(
            "UPDATE evidence_items SET last_verified_at = ? WHERE evidence_id = ?",
            (now, evidence_id),
        )
        conn.execute(
            """
            INSERT INTO chain_of_custody (evidence_id, action, actor, role, notes, sha256_at_action, timestamp)
            VALUES (?, 'VERIFIED', ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                actor,
                role,
                "SHA-256 integrity PASSED" if intact else f"INTEGRITY MISMATCH (actual={actual})",
                actual,
                now,
            ),
        )

    record_audit_event(
        actor=actor,
        role=role,
        action="EVIDENCE_VERIFIED",
        resource_type="evidence",
        resource_id=evidence_id,
        details={"intact": intact, "expected_sha256": row["sha256_hash"], "actual_sha256": actual},
        db_path=db_path,
    )
    return {
        "evidence_id": evidence_id,
        "intact": intact,
        "expected_sha256": row["sha256_hash"],
        "actual_sha256": actual,
        "verified_at": now,
    }


def reconstruct_case_timeline(
    case_id: str,
    event_types: Optional[List[str]] = None,
    start_ts: Optional[str] = None,
    end_ts: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Combine phone OSINT, authorized GPS, geofence events, evidence intake, and notes into one unified timeline."""
    events: List[Dict[str, Any]] = []

    for p in list_phone_investigations(case_id=case_id, db_path=db_path):
        meta = (p.get("result") or {}).get("metadata") or {}
        events.append(
            {
                "timestamp": p["created_at"],
                "event_type": "PHONE_INTELLIGENCE",
                "source": "PhoneScope OSINT Engine",
                "fact_class": "VERIFIED_AND_INFERRED",
                "title": f"Phone lookup: {p['e164']}",
                "summary": f"{meta.get('country_name', 'Unknown')} | {meta.get('city_or_region', 'N/A')} | Risk {p['risk_score']}/100 ({p['risk_level']})",
                "ref_id": p["lookup_id"],
            }
        )

    for loc in get_location_history(case_id=case_id, db_path=db_path):
        events.append(
            {
                "timestamp": loc["recorded_at"],
                "event_type": "AUTHORIZED_GPS",
                "source": f"Authorized Device {loc['device_id']}",
                "fact_class": "DEVICE_SUPPLIED",
                "title": f"GPS Fix ({loc['latitude']:.5f}, {loc['longitude']:.5f})",
                "summary": f"Accuracy ±{loc.get('accuracy_m') or 'N/A'}m | Speed {loc.get('speed_mps') or 0} m/s | Battery {loc.get('battery_pct') or 'N/A'}%",
                "ref_id": f"LOC-{loc['record_id']}",
            }
        )

    for gf in list_geofence_events(case_id=case_id, db_path=db_path):
        events.append(
            {
                "timestamp": gf["recorded_at"],
                "event_type": "GEOFENCE_EVENT",
                "source": f"Geofence {gf['geofence_name']}",
                "fact_class": "ANALYTICAL_DERIVATION",
                "title": f"Geofence {gf['event_type']}: {gf['geofence_name']}",
                "summary": f"Device {gf['device_id']} at ({gf['latitude']:.5f}, {gf['longitude']:.5f}), distance {gf['distance_m']} m from center",
                "ref_id": f"GFE-{gf['event_id']}",
            }
        )

    for ev in list_evidence_items(case_id=case_id, db_path=db_path):
        events.append(
            {
                "timestamp": ev["collected_at"],
                "event_type": "EVIDENCE_COLLECTED",
                "source": ev["source"],
                "fact_class": "VERIFIED_HASH",
                "title": f"Evidence ingested: {ev['title']} ({ev['evidence_id']})",
                "summary": f"SHA-256: {ev['sha256_hash'][:16]}... | {ev['byte_size']} bytes | {ev['methodology']}",
                "ref_id": ev["evidence_id"],
            }
        )

    with db_session(db_path) as conn:
        notes = conn.execute(
            "SELECT * FROM investigation_notes WHERE case_id = ? ORDER BY created_at ASC",
            (case_id,),
        ).fetchall()
    for n in notes:
        events.append(
            {
                "timestamp": n["created_at"],
                "event_type": "INVESTIGATION_NOTE",
                "source": f"Investigator ({n['author']})",
                "fact_class": "ANALYTICAL_INTERPRETATION",
                "title": f"Note [{n['category']}]",
                "summary": n["content"],
                "ref_id": f"NOTE-{n['note_id']}",
            }
        )

    if event_types:
        allowed = {et.upper() for et in event_types}
        events = [e for e in events if e["event_type"] in allowed]
    if start_ts:
        events = [e for e in events if e["timestamp"] >= start_ts]
    if end_ts:
        events = [e for e in events if e["timestamp"] <= end_ts]

    events.sort(key=lambda x: x["timestamp"])
    return events
