"""End-to-end FastAPI integration & RBAC security tests for PhoneScope v2.0.1."""

from __future__ import annotations

import base64
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phonescope_core.demo_seed import seed_safe_demo_data
from phonescope_core.security import create_user
from phonescope_core.web_app import create_app


@pytest.fixture()
def client_and_db(monkeypatch):
    monkeypatch.setenv("PHONESCOPE_ADMIN_PASSWORD", "TestWebAdmin#99!")
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "integration.db"
        app = create_app(db_path=db_path)
        seed_safe_demo_data(db_path=db_path)
        create_user("readonly_user", "ViewerPass123!", role="viewer", db_path=db_path)
        with TestClient(app) as client:
            yield client, db_path


def _login(client: TestClient, username: str, password: str) -> dict:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    token = resp.json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_dashboard_and_auth_enforcement(client_and_db):
    client, _ = client_and_db

    h = client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.json()["version"] == "2.0.1"

    home = client.get("/")
    assert home.status_code == 200
    assert "PhoneScope" in home.text

    # Unauthenticated access to protected endpoints -> 401
    assert client.get("/api/v1/cases").status_code == 401
    assert client.post("/api/v1/location/ingest", json={
        "device_id": "DEMO-DEV-01", "latitude": 37.79, "longitude": -122.39
    }).status_code == 401

    # Viewer role can read but cannot create cases -> 403
    viewer_hdrs = _login(client, "readonly_user", "ViewerPass123!")
    assert client.get("/api/v1/cases", headers=viewer_hdrs).status_code == 200
    assert client.post(
        "/api/v1/cases",
        headers=viewer_hdrs,
        json={"title": "Blocked Case", "description": "Viewer cannot write"},
    ).status_code == 403


def test_full_end_to_end_investigative_workflow(client_and_db):
    client, _ = client_and_db
    hdrs = _login(client, "admin", "TestWebAdmin#99!")

    # 1. Dashboard summary
    summary = client.get("/api/v1/dashboard/summary", headers=hdrs)
    assert summary.status_code == 200
    assert summary.json()["version"] == "2.0.1"

    # 2. Create case
    c_resp = client.post(
        "/api/v1/cases",
        headers=hdrs,
        json={"title": "Integration Case", "description": "Full E2E test", "lead_investigator": "admin"},
    )
    assert c_resp.status_code == 200
    case_id = c_resp.json()["case_id"]

    # 3. Phone investigation + comparison
    p_resp = client.post(
        "/api/v1/phone/investigate",
        headers=hdrs,
        json={"number": "+16502530000", "case_id": case_id, "check_disposable": False},
    )
    assert p_resp.status_code == 200
    assert p_resp.json()["formats"]["e164"] == "+16502530000"

    cmp_resp = client.post(
        "/api/v1/phone/compare",
        headers=hdrs,
        json={"numbers": ["+16502530000", "+919864012345"], "check_disposable": False},
    )
    assert cmp_resp.status_code == 200
    assert cmp_resp.json()["total_submitted"] == 2

    # 4. Register authorized device & ingest GPS with X-Device-Token
    d_resp = client.post(
        "/api/v1/devices",
        headers=hdrs,
        json={
            "label": "Android Field Test",
            "owner_label": "Test Owner",
            "consent_granted": True,
            "consent_statement": "Explicit E2E consent granted by test owner.",
            "case_id": case_id,
        },
    )
    assert d_resp.status_code == 200
    dev = d_resp.json()

    loc_resp = client.post(
        "/api/v1/location/ingest",
        headers={"X-Device-Token": dev["device_token"]},
        json={
            "device_id": dev["device_id"],
            "latitude": 37.7955,
            "longitude": -122.3937,
            "accuracy_m": 6.5,
            "battery_pct": 85,
            "network_type": "wifi",
        },
    )
    assert loc_resp.status_code == 200

    # 5. Revoke device -> subsequent GPS submission returns 403
    rev_resp = client.post(
        f"/api/v1/devices/{dev['device_id']}/revoke",
        headers=hdrs,
        
    )
    assert rev_resp.status_code == 200
    blocked_loc = client.post(
        "/api/v1/location/ingest",
        headers={"X-Device-Token": dev["device_token"]},
        json={"device_id": dev["device_id"], "latitude": 37.7960, "longitude": -122.3940},
    )
    assert blocked_loc.status_code == 403

    # 6. Evidence upload + SHA-256 verification
    ev_resp = client.post(
        "/api/v1/evidence",
        headers=hdrs,
        json={
            "case_id": case_id,
            "title": "API Integration Artifact",
            "evidence_type": "document",
            "filename": "test_note.txt",
            "content_base64": base64.b64encode(b"Forensic integrity test payload").decode("ascii"),
            "source": "API Integration Test",
            "methodology": "Direct API upload",
            "description": "Test evidence item",
        },
    )
    assert ev_resp.status_code == 200
    ev_id = ev_resp.json()["evidence_id"]

    ver_resp = client.post(f"/api/v1/evidence/{ev_id}/verify", headers=hdrs)
    assert ver_resp.status_code == 200
    assert ver_resp.json()["intact"] is True

    # 7. Timeline + Analytics + All 5 Report Formats + Audit Verification
    tl = client.get(f"/api/v1/cases/{case_id}/timeline", headers=hdrs)
    assert tl.status_code == 200
    assert len(tl.json()) >= 3

    an = client.get(f"/api/v1/cases/{case_id}/analytics", headers=hdrs)
    assert an.status_code == 200

    for fmt in ["pdf", "html", "json", "csv", "txt"]:
        rep = client.get(f"/api/v1/cases/{case_id}/report/{fmt}", headers=hdrs)
        assert rep.status_code == 200
        assert len(rep.content) > 50

    audit = client.get("/api/v1/audit/verify", headers=hdrs)
    assert audit.status_code == 200
    assert audit.json()["intact"] is True
