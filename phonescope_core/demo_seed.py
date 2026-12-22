"""Safe, clearly labeled synthetic demonstration dataset seeder for PhoneScope v2.0.1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from .database import db_session
from .forensics import add_investigation_note, create_investigation, ingest_evidence_bytes
from .geospatial import create_geofence, ingest_authorized_location, register_authorized_device
from .phone_intel import investigate_phone_number
from .security import ensure_default_admin


def seed_safe_demo_data(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Populate clearly labeled synthetic demonstration data (no private numbers or real PII)."""
    ensure_default_admin(db_path=db_path)

    with db_session(db_path) as conn:
        existing = conn.execute("SELECT case_id FROM investigations WHERE case_id = 'DEMO-CASE-2026-001'").fetchone()
        if existing:
            return {"seeded": False, "case_id": "DEMO-CASE-2026-001", "note": "Demo dataset already present."}

    # 1. Investigation case
    create_investigation(
        case_id="DEMO-CASE-2026-001",
        title="[DEMO] Multi-Region Fraud Triage & Authorized Fleet GPS Exercise",
        classification="DEMONSTRATION",
        lead_investigator="admin",
        summary=(
            "Clearly labeled synthetic demonstration case combining public telecom numbering examples "
            "(Google HQ, UK drama test range, India telecom circle example) with an explicitly consented "
            "synthetic Android GPS route along public San Francisco waterfront landmarks."
        ),
        retention_days=90,
        actor="admin",
        role="admin",
        db_path=db_path,
    )

    # 2. Safe public/example phone numbers (no private individuals)
    demo_numbers = [
        ("+16502530000", "US", "Public corporate headquarters test number (Mountain View, CA)"),
        ("+919864012345", "IN", "Synthetic Indian Assam telecom circle prefix demonstration"),
        ("+442079460958", "GB", "Ofcom UK reserved drama/example range (+44 20 7946 0xxx)"),
        ("+18005550199", "US", "NANPA reserved 555 toll-free test number (elevated risk demonstration)"),
    ]
    for num, reg, note in demo_numbers:
        investigate_phone_number(
            num,
            default_region=reg,
            include_dorks=True,
            include_variants=True,
            check_disposable=False,  # fast deterministic offline demo
            use_apis=False,
            case_id="DEMO-CASE-2026-001",
            notes=note,
            actor="admin",
            role="admin",
            persist=True,
            db_path=db_path,
        )

    # 3. Explicitly authorized synthetic devices
    dev1 = register_authorized_device(
        device_id="DEMO-DEV-01",
        case_id="DEMO-CASE-2026-001",
        label="Field Responder Pixel 9 [DEMO]",
        platform="android",
        owner_label="Authorized Demo Operator #1",
        consent_granted=True,
        consent_statement="Synthetic demonstration consent explicitly granted by operator for PhoneScope live GPS showcase.",
        actor="admin",
        role="admin",
        db_path=db_path,
    )
    register_authorized_device(
        device_id="DEMO-DEV-02",
        case_id="DEMO-CASE-2026-001",
        label="Transit Unit Tablet [DEMO]",
        platform="android",
        owner_label="Authorized Demo Operator #2",
        consent_granted=True,
        consent_statement="Synthetic demonstration consent explicitly granted for secondary device telemetry.",
        actor="admin",
        role="admin",
        db_path=db_path,
    )

    # 4. Demo Geofences (public San Francisco waterfront landmarks)
    create_geofence(
        geofence_id="DEMO-GF-01",
        case_id="DEMO-CASE-2026-001",
        name="Ferry Building Transit Zone [DEMO]",
        center_lat=37.7955,
        center_lon=-122.3937,
        radius_m=350.0,
        actor="admin",
        role="admin",
        db_path=db_path,
    )
    create_geofence(
        geofence_id="DEMO-GF-02",
        case_id="DEMO-CASE-2026-001",
        name="Civic Center Operations Hub [DEMO]",
        center_lat=37.7793,
        center_lon=-122.4193,
        radius_m=450.0,
        actor="admin",
        role="admin",
        db_path=db_path,
    )

    # 5. Synthetic authorized GPS route (enters GF-01, exits GF-01, clusters mid-route, enters GF-02)
    route_points = [
        (37.7985, -122.3902, 7.5, 1.4, 215.0, 4.0, 94.0, "5G", "2026-12-22T09:00:00Z"),
        (37.7960, -122.3931, 6.0, 2.8, 225.0, 5.0, 93.0, "5G", "2026-12-22T09:05:00Z"),  # ENTER GF-01
        (37.7953, -122.3941, 5.2, 0.4, 220.0, 5.0, 92.0, "5G", "2026-12-22T09:10:00Z"),  # Cluster 1
        (37.7949, -122.3946, 5.8, 0.2, 230.0, 6.0, 91.0, "5G", "2026-12-22T09:15:00Z"),  # Cluster 1
        (37.7905, -122.4015, 8.1, 6.2, 240.0, 11.0, 89.0, "5G", "2026-12-22T09:22:00Z"),  # EXIT GF-01
        (37.7862, -122.4088, 7.0, 5.5, 242.0, 14.0, 88.0, "LTE", "2026-12-22T09:29:00Z"),
        (37.7825, -122.4148, 6.4, 4.9, 245.0, 16.0, 86.0, "5G", "2026-12-22T09:35:00Z"),
        (37.7796, -122.4189, 5.5, 1.1, 240.0, 18.0, 85.0, "5G", "2026-12-22T09:42:00Z"),  # ENTER GF-02
        (37.7792, -122.4195, 4.8, 0.1, 180.0, 18.0, 84.0, "WiFi", "2026-12-22T09:50:00Z"),  # Cluster 2
    ]
    for lat, lon, acc, spd, hdg, alt, bat, net, ts in route_points:
        ingest_authorized_location(
            device_id="DEMO-DEV-01",
            latitude=lat,
            longitude=lon,
            accuracy_m=acc,
            speed_mps=spd,
            heading_deg=hdg,
            altitude_m=alt,
            battery_pct=bat,
            network_type=net,
            recorded_at=ts,
            source_method="authorized_demo_gps",
            db_path=db_path,
        )

    ingest_authorized_location(
        device_id="DEMO-DEV-02",
        latitude=37.7897,
        longitude=-122.4014,
        accuracy_m=9.2,
        speed_mps=0.0,
        heading_deg=90.0,
        altitude_m=12.0,
        battery_pct=78.0,
        network_type="5G",
        recorded_at="2026-12-22T09:48:00Z",
        source_method="authorized_demo_gps",
        db_path=db_path,
    )

    # 6. Immutable demonstration evidence artifacts
    ev1_payload = json.dumps(
        {
            "notice": "SYNTHETIC DEMONSTRATION EVIDENCE — NOT REAL SUBSCRIBER DATA",
            "case_id": "DEMO-CASE-2026-001",
            "extracted_numbers": ["+16502530000", "+919864012345", "+442079460958", "+18005550199"],
            "capture_method": "PhoneScope v2.0.1 CLI --extract",
        },
        indent=2,
    ).encode("utf-8")
    ingest_evidence_bytes(
        case_id="DEMO-CASE-2026-001",
        evidence_id="DEMO-EV-001",
        title="Sanitized Call-Log Extract [DEMO]",
        evidence_type="TELECOM_LOG",
        source="Authorized Demo Log Intake",
        methodology="Read-only SHA-256 vault acquisition",
        description="Synthetic log extract containing public example phone numbers for demonstration.",
        filename="demo_telecom_extract.json",
        raw_bytes=ev1_payload,
        collected_by="admin",
        role="admin",
        db_path=db_path,
    )

    ev2_payload = (
        "timestamp_utc,device_id,latitude,longitude,consent_verified\n"
        "2026-12-22T09:05:00Z,DEMO-DEV-01,37.7960,-122.3931,true\n"
        "2026-12-22T09:42:00Z,DEMO-DEV-01,37.7796,-122.4189,true\n"
    ).encode("utf-8")
    ingest_evidence_bytes(
        case_id="DEMO-CASE-2026-001",
        evidence_id="DEMO-EV-002",
        title="Authorized GPS Consent Telemetry Snapshot [DEMO]",
        evidence_type="GEOSPATIAL_EXPORT",
        source="DEMO-DEV-01 Companion Sync",
        methodology="Consent-gated HTTPS telemetry snapshot with SHA-256 verification",
        description="Synthetic GPS track snapshot along San Francisco waterfront landmarks.",
        filename="demo_authorized_gps.csv",
        raw_bytes=ev2_payload,
        collected_by="admin",
        role="admin",
        db_path=db_path,
    )

    # 7. Investigator notes
    add_investigation_note(
        case_id="DEMO-CASE-2026-001",
        author="admin",
        category="OSINT_REVIEW",
        content="Verified all four example numbers offline. Remember: numbering-plan region reflects pre-MNP allocation, never live GPS.",
        role="admin",
        db_path=db_path,
    )
    add_investigation_note(
        case_id="DEMO-CASE-2026-001",
        author="admin",
        category="GEOSPATIAL_REVIEW",
        content="DEMO-DEV-01 transitioned out of Ferry Building Transit Zone at 09:22 UTC and entered Civic Center Operations Hub at 09:42 UTC.",
        role="admin",
        db_path=db_path,
    )

    return {"seeded": True, "case_id": "DEMO-CASE-2026-001", "demo_device_token": dev1["device_token"]}
