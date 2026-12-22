"""Unit and security tests for phonescope_core modules (v2.0.1)."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

from phonescope_core.analytics import run_case_analytics
from phonescope_core.api_providers import (
    check_provider_health,
    get_provider_credentials,
    list_providers_status,
    save_provider_config,
)
from phonescope_core.database import init_db
from phonescope_core.demo_seed import seed_safe_demo_data
from phonescope_core.forensics import (
    add_investigation_note,
    create_investigation,
    ingest_evidence_file,
    reconstruct_case_timeline,
    verify_evidence_integrity,
)
from phonescope_core.geospatial import (
    analyze_geospatial_track,
    bearing_deg,
    convert_coordinates,
    create_geofence,
    get_location_history,
    haversine_m,
    ingest_authorized_location,
    list_geofence_events,
    register_authorized_device,
    revoke_device_sharing,
)
from phonescope_core.phone_intel import (
    compare_phone_numbers,
    investigate_phone_number,
    list_phone_investigations,
    update_phone_investigation_notes,
)
from phonescope_core.reports import generate_case_report
from phonescope_core.security import (
    RateLimiter,
    authenticate_user,
    create_user,
    decrypt_secret,
    encrypt_secret,
    has_role,
    hash_password,
    record_audit_event,
    revoke_session_token,
    validate_session_token,
    verify_audit_chain,
    verify_password,
)


@pytest.fixture()
def temp_db():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "test_phonescope.db"
        init_db(db_path)
        yield db_path


def test_security_password_fernet_rbac_ratelimit_and_audit_chain(temp_db):
    pw_hash = hash_password("S3cur3!Pass")
    assert verify_password("S3cur3!Pass", pw_hash) is True
    assert verify_password("wrong", pw_hash) is False

    ct = encrypt_secret("sk_live_test_secret_12345")
    assert ct != "sk_live_test_secret_12345"
    assert decrypt_secret(ct) == "sk_live_test_secret_12345"

    assert has_role("admin", "investigator") is True
    assert has_role("viewer", "investigator") is False
    assert has_role("analyst", "viewer") is True

    create_user("analyst1", "Pass1234!", role="analyst", db_path=temp_db)
    sess = authenticate_user("analyst1", "Pass1234!", db_path=temp_db)
    assert sess is not None and sess["role"] == "analyst"
    assert validate_session_token(sess["token"], db_path=temp_db)["username"] == "analyst1"
    assert revoke_session_token(sess["token"], db_path=temp_db) is True
    assert validate_session_token(sess["token"], db_path=temp_db) is None

    rl = RateLimiter(max_requests=2, window_seconds=60)
    assert rl.allow("client-a")[0] is True
    assert rl.allow("client-a")[0] is True
    assert rl.allow("client-a")[0] is False

    record_audit_event("analyst1", "analyst", "test.action", "case", "target-1", {"ok": True}, db_path=temp_db)
    record_audit_event("analyst1", "analyst", "test.action2", "case", "target-2", {"ok": True}, db_path=temp_db)
    verified = verify_audit_chain(db_path=temp_db)
    assert verified["intact"] is True
    assert verified["total_entries"] >= 2

    # Tamper with audit log row and confirm chain verification catches it
    conn = sqlite3.connect(str(temp_db))
    conn.execute("UPDATE audit_logs SET action = 'tampered' WHERE log_id = (SELECT MIN(log_id) FROM audit_logs)")
    conn.commit()
    conn.close()
    broken = verify_audit_chain(db_path=temp_db)
    assert broken["intact"] is False


def test_phone_intel_attribution_confidence_history_notes_and_compare(temp_db):
    case = create_investigation("Case Alpha", "Phone OSINT check", actor="admin", db_path=temp_db)
    rec = investigate_phone_number(
        "+919864012345",
        case_id=case["case_id"],
        check_disposable=False,
        include_dorks=True,
        include_variants=True,
        actor="admin",
        db_path=temp_db,
    )
    assert rec["formats"]["e164"] == "+919864012345"
    assert 0.0 <= rec["confidence"]["score"] <= 1.0
    assert set(rec["source_attribution"].keys()) == {"verified", "provider_supplied", "inferred", "unavailable"}
    assert len(rec["source_attribution"]["verified"]) > 0
    assert len(rec["source_attribution"]["unavailable"]) > 0

    updated = update_phone_investigation_notes(rec["lookup_id"], "Verified telecom prefix.", actor="admin", db_path=temp_db)
    assert updated is True

    hist = list_phone_investigations(case_id=case["case_id"], db_path=temp_db)
    assert len(hist) == 1

    cmp_res = compare_phone_numbers(["+16502530000", "+919864012345", "+442079460958"], check_disposable=False)
    assert cmp_res["total_submitted"] == 3
    assert len(cmp_res["records"]) == 3


def test_geospatial_consent_enforcement_revocation_geofences_and_clustering(temp_db):
    case = create_investigation("Geo Case", "Authorized field tracking", actor="admin", db_path=temp_db)

    # Unconsented device registration MUST fail
    with pytest.raises(ValueError):
        register_authorized_device(
            label="Unconsented Phone",
            consent_granted=False,
            consent_statement="Not consented",
            owner_label="Unknown",
            case_id=case["case_id"],
            db_path=temp_db,
        )

    dev = register_authorized_device(
        label="Field Unit 1",
        consent_granted=True,
        consent_statement="Explicit written opt-in consent granted for test session.",
        owner_label="Test Operator",
        case_id=case["case_id"],
        db_path=temp_db,
    )
    gf = create_geofence(
        name="Harbor Zone",
        center_lat=37.7955,
        center_lon=-122.3937,
        radius_m=300.0,
        case_id=case["case_id"],
        db_path=temp_db,
    )
    assert gf["geofence_id"]

    # Point 1 inside geofence -> ENTER event
    p1 = ingest_authorized_location(
        device_id=dev["device_id"],
        latitude=37.7956,
        longitude=-122.3936,
        accuracy_m=8.0,
        speed_mps=1.2,
        heading_deg=45.0,
        altitude_m=10.0,
        battery_pct=90,
        network_type="wifi",
        device_token=dev["device_token"],
        verify_token=True,
        db_path=temp_db,
    )
    assert any(e["event_type"] == "ENTER" for e in p1["geofence_events"])

    # Point 2 nearby (cluster)
    ingest_authorized_location(
        device_id=dev["device_id"],
        latitude=37.7957,
        longitude=-122.3935,
        accuracy_m=7.5,
        device_token=dev["device_token"],
        verify_token=True,
        db_path=temp_db,
    )
    # Point 3 outside geofence -> EXIT event
    p3 = ingest_authorized_location(
        device_id=dev["device_id"],
        latitude=37.8080,
        longitude=-122.4177,
        accuracy_m=9.0,
        device_token=dev["device_token"],
        verify_token=True,
        db_path=temp_db,
    )
    assert any(e["event_type"] == "EXIT" for e in p3["geofence_events"])

    # Wrong token rejected
    with pytest.raises(PermissionError):
        ingest_authorized_location(
            device_id=dev["device_id"],
            latitude=37.8081,
            longitude=-122.4178,
            device_token="psdev_invalid_token",
            verify_token=True,
            db_path=temp_db,
        )

    # Immediate revocation blocks subsequent GPS ingestion
    rev = revoke_device_sharing(dev["device_id"], actor="admin", db_path=temp_db)
    assert rev["sharing_active"] is False
    with pytest.raises(PermissionError):
        ingest_authorized_location(
            device_id=dev["device_id"],
            latitude=37.8082,
            longitude=-122.4179,
            device_token=dev["device_token"],
            verify_token=True,
            db_path=temp_db,
        )

    # Geospatial math & track analysis
    assert haversine_m(37.7955, -122.3937, 37.8080, -122.4177) > 2000
    assert 0.0 <= bearing_deg(37.7955, -122.3937, 37.8080, -122.4177) < 360.0
    coords = convert_coordinates(37.7955, -122.3937)
    assert "dms" in coords and "utm_zone" in coords

    history = get_location_history(device_id=dev["device_id"], db_path=temp_db)
    analysis = analyze_geospatial_track(history, cluster_radius_m=200.0, min_cluster_points=2)
    assert analysis["point_count"] == 3
    assert analysis["total_distance_m"] > 2000
    assert len(analysis["clusters"]) >= 1
    assert len(list_geofence_events(device_id=dev["device_id"], db_path=temp_db)) >= 2


def test_forensics_evidence_vault_integrity_timeline_analytics_and_reports(temp_db):
    seeded = seed_safe_demo_data(db_path=temp_db)
    case_id = seeded["case_id"]

    with tempfile.TemporaryDirectory() as tmp:
        orig = Path(tmp) / "call_log.txt"
        orig.write_text("Synthetic test log line 1\n", encoding="utf-8")
        orig_bytes = orig.read_bytes()

        ev = ingest_evidence_file(
            case_id=case_id,
            file_path=orig,
            title="Synthetic Call Log",
            evidence_type="telecom_log",
            source="Unit Test",
            methodology="Read-only SHA-256 copy",
            description="Synthetic test artifact",
            collected_by="admin",
            db_path=temp_db,
        )
        assert orig.read_bytes() == orig_bytes
        ver = verify_evidence_integrity(ev["evidence_id"], actor="admin", db_path=temp_db)
        assert ver["intact"] is True

        # Temporarily unlock vaulted copy to simulate tampering
        vault_file = Path(ev["file_path"])
        os.chmod(vault_file, 0o644)
        vault_file.write_bytes(b"corrupted data")
        tampered = verify_evidence_integrity(ev["evidence_id"], actor="admin", db_path=temp_db)
        assert tampered["intact"] is False

        # Restore vaulted file for clean report generation
        vault_file.write_bytes(orig_bytes)
        os.chmod(vault_file, 0o444)

    add_investigation_note(case_id, "Analyst checked evidence hash.", author="admin", db_path=temp_db)
    timeline = reconstruct_case_timeline(case_id, db_path=temp_db)
    assert len(timeline) >= 8
    assert len({e["event_type"] for e in timeline}) >= 3

    analytics = run_case_analytics(case_id, db_path=temp_db)
    assert analytics["case_id"] == case_id
    assert len(analytics["uncertainties_and_limitations"]) >= 1

    with tempfile.TemporaryDirectory() as out_tmp:
        out_dir = Path(out_tmp)
        for fmt in ["pdf", "html", "json", "csv", "txt"]:
            data, media_type, fname, written_path = generate_case_report(case_id, fmt=fmt, out_dir=out_dir, db_path=temp_db)
            assert written_path is not None and written_path.is_file()
            assert len(data) > 100
            if fmt == "pdf":
                assert data.startswith(b"%PDF")
            if fmt == "html":
                text = data.decode("utf-8")
                assert "VERIFIED FACTS" in text.upper()
                assert "ANALYTICAL" in text.upper()


def test_api_providers_missing_credentials_and_paid_flags(temp_db):
    providers = list_providers_status(db_path=temp_db)
    assert len(providers) >= 5
    paid = [p for p in providers if p["requires_paid_subscription"]]
    free = [p for p in providers if not p["requires_paid_subscription"]]
    assert len(paid) >= 2 and len(free) >= 1

    health = check_provider_health("twilio_lookup_v2", db_path=temp_db)
    assert health["health_status"] == "MISSING_CREDENTIALS"

    save_provider_config(
        "numverify",
        {"api_key": "demo_key_not_real"},
        enabled=True,
        actor="admin",
        db_path=temp_db,
    )
    creds = get_provider_credentials("numverify", db_path=temp_db)
    assert creds.get("api_key") == "demo_key_not_real"
