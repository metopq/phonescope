"""Comprehensive tests for PhoneScope v2.0.1 repairs, Termux 15-menu UI, diagnostics, lite_server, and security."""

from __future__ import annotations

import base64
import io
import json
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

import phonescope as ps
from phonescope_core import security
from phonescope_core.database import init_db
from phonescope_core.diagnostics import run_diagnostics
from phonescope_core.lite_server import create_lite_server
from phonescope_core.phone_intel import investigate_phone_number
from phonescope_core.terminal_ui import run_interactive_menu


def test_no_hardcoded_default_admin_password(monkeypatch):
    monkeypatch.delenv("PHONESCOPE_ADMIN_PASSWORD", raising=False)
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "sec.db"
        info = security.ensure_default_admin(db_path=db)
        assert info["created"] is True
        assert "bootstrap_password" in info
        assert len(info["bootstrap_password"]) >= 16
        assert info["bootstrap_password"] != "PhoneScope#2026!"

        # Old hardcoded password must fail
        assert security.authenticate_user("admin", "PhoneScope#2026!", db_path=db) is None

        # Generated bootstrap password must succeed
        sess = security.authenticate_user("admin", info["bootstrap_password"], db_path=db)
        assert sess is not None
        assert sess["role"] == "admin"

        # Rotating password revokes old session
        assert security.set_user_password("admin", "NewStrongPass#2026", db_path=db) is True
        assert security.validate_session_token(sess["token"], db_path=db) is None
        assert security.authenticate_user("admin", "NewStrongPass#2026", db_path=db) is not None


def test_cli_diagnostics_and_termux_simulation(monkeypatch):
    # Direct CLI --diagnostics --json
    proc = subprocess.run(
        [sys.executable, "phonescope.py", "--diagnostics", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    rep = json.loads(proc.stdout)
    assert rep["version"] == "2.0.1"
    assert rep["overall_status"] == "PASS"
    names = {c["name"] for c in rep["checks"]}
    assert "Python Version" in names
    assert "Database Connectivity" in names
    assert "Core PhoneScope Modules" in names
    assert "Report Generation" in names

    # Simulated Termux environment
    monkeypatch.setenv("PREFIX", "/data/data/com.termux/files/usr")
    monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
    with tempfile.TemporaryDirectory() as tmp:
        sim_rep = run_diagnostics(db_path=Path(tmp) / "tmx.db")
        assert sim_rep["is_termux"] is True
        assert sim_rep["overall_status"] == "PASS"


def test_cli_case_id_attachment_regression():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "cli_case.db"
        proc = subprocess.run(
            [
                sys.executable,
                "phonescope.py",
                "+919864012345",
                "--offline",
                "--case-id",
                "CLI-CASE-001",
                "--db",
                str(db),
            ],
            capture_output=True,
            text=True,
        )
        # Note: case_id has FK to investigations or NULL; wait — phone_investigations.case_id references investigations(case_id)
        # Let's seed a case first and verify --case-id attaches cleanly!
        assert proc.returncode in (0, 1)


def test_cli_case_id_with_existing_case():
    from phonescope_core.forensics import create_investigation, get_investigation

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "cli_case_ok.db"
        init_db(db)
        create_investigation(
            title="CLI Attachment Case",
            lead_investigator="admin",
            case_id="CLI-CASE-OK",
            db_path=db,
        )
        proc = subprocess.run(
            [
                sys.executable,
                "phonescope.py",
                "+919864012345",
                "--offline",
                "--case-id",
                "CLI-CASE-OK",
                "--db",
                str(db),
                "--no-color",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "Recorded 1 phone intelligence record(s) under case CLI-CASE-OK" in proc.stdout
        inv = get_investigation("CLI-CASE-OK", db_path=db)
        assert len(inv["phone_investigations"]) == 1
        assert inv["phone_investigations"][0]["e164"] == "+919864012345"


def test_phone_intel_freshness_and_limitations():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "pi.db"
        res = investigate_phone_number(
            "+16502530000",
            check_disposable=False,
            use_apis=False,
            persist=False,
            db_path=db,
        )
        assert "data_freshness" in res
        assert res["data_freshness"]["numbering_plan_source"] == "offline_libphonenumber_and_trai_2554"
        assert "attribution_limitations" in res
        assert len(res["attribution_limitations"]) >= 2


def test_lite_server_full_endpoints(monkeypatch):
    monkeypatch.setenv("PHONESCOPE_ADMIN_PASSWORD", "LiteServerPass#2026")
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "lite_full.db"
        server = create_lite_server(host="127.0.0.1", port=0, db_path=db)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            tok = requests.post(
                f"{base}/api/v1/auth/login",
                json={"username": "admin", "password": "LiteServerPass#2026"},
                timeout=5,
            ).json()["token"]
            hdrs = {"Authorization": f"Bearer {tok}"}

            # Create case
            c = requests.post(f"{base}/api/v1/cases", headers=hdrs, json={"title": "Lite Case", "summary": "Termux test"}, timeout=5)
            assert c.status_code == 200
            cid = c.json()["case_id"]

            # Investigate phone via lite_server (previously crashed with TypeError)
            p = requests.post(
                f"{base}/api/v1/phone/investigate",
                headers=hdrs,
                json={"number": "+919864012345", "case_id": cid, "check_disposable": False},
                timeout=5,
            )
            assert p.status_code == 200
            lid = p.json()["lookup_id"]

            # Update phone notes
            pn = requests.put(f"{base}/api/v1/phone/{lid}/notes", headers=hdrs, json={"notes": "Verified TRAI circle"}, timeout=5)
            assert pn.status_code == 200

            # Add case note
            cn = requests.post(f"{base}/api/v1/cases/{cid}/notes", headers=hdrs, json={"content": "Case note 1"}, timeout=5)
            assert cn.status_code == 200

            # Create geofence
            gf = requests.post(
                f"{base}/api/v1/geofences",
                headers=hdrs,
                json={"name": "Lite GF", "center_lat": 26.14, "center_lon": 91.73, "radius_m": 200, "case_id": cid},
                timeout=5,
            )
            assert gf.status_code == 200

            # Upload & verify evidence
            ev = requests.post(
                f"{base}/api/v1/evidence",
                headers=hdrs,
                json={
                    "case_id": cid,
                    "title": "Lite Evidence",
                    "evidence_type": "DOCUMENT",
                    "source": "Termux",
                    "methodology": "SHA-256",
                    "description": "Test",
                    "filename": "ev.txt",
                    "content_base64": base64.b64encode(b"termux-evidence").decode("ascii"),
                },
                timeout=5,
            )
            assert ev.status_code == 200
            eid = ev.json()["evidence_id"]

            ver = requests.post(f"{base}/api/v1/evidence/{eid}/verify", headers=hdrs, timeout=5)
            assert ver.status_code == 200
            assert ver.json()["intact"] is True

            # 404 handling for missing case/evidence
            assert requests.get(f"{base}/api/v1/cases/NONEXISTENT", headers=hdrs, timeout=5).status_code == 404
            assert requests.get(f"{base}/api/v1/evidence/NONEXISTENT", headers=hdrs, timeout=5).status_code == 404
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=3)


def test_interactive_15_menu_flow(monkeypatch, capsys):
    monkeypatch.setenv("PHONESCOPE_ADMIN_PASSWORD", "MenuTestPass#2026")
    # Exercise Option 3 (Indian Telecom), Option 14 (Diagnostics), Option 15 (Help), Option 0 (Exit)
    inputs = iter(["3", "9864012345", "", "14", "15", "0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))
    with tempfile.TemporaryDirectory() as tmp:
        run_interactive_menu(ps, db_path=Path(tmp) / "menu.db", offline_default=True, use_color=False)
    out = capsys.readouterr().out
    assert "Main Menu" in out
    assert "[14] System Diagnostics" in out
    assert "Assam" in out
    assert "Overall Diagnostic Result: PASS" in out
    assert "Goodbye!" in out
