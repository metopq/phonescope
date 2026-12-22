"""Tests for Android Termux compatibility, offline mode, stdlib lite server, Termux:API, and data retention."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

from phonescope_core import security
from phonescope_core.database import init_db
from phonescope_core.demo_seed import seed_safe_demo_data
from phonescope_core.lite_server import create_lite_server
from phonescope_core.termux_location import get_termux_self_location


def test_setup_sh_syntax_and_termux_branch():
    if sys.platform != "win32" and shutil.which("bash"):
        proc = subprocess.run(["bash", "-n", "setup.sh"], capture_output=True, text=True)
        assert proc.returncode == 0
    src = Path("setup.sh").read_text(encoding="utf-8")
    assert src.startswith("#!/usr/bin/env bash")
    assert "requirements-termux.txt" in src
    assert "${PREFIX}/bin" in src


def test_cli_offline_mode_works_without_network():
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp) / "offline_out"
        proc = subprocess.run(
            [
                sys.executable,
                "phonescope.py",
                "+919864012345",
                "--full",
                "--offline",
                "--export",
                "html",
                "--out-dir",
                str(out_dir),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        assert data["parsed"] is True
        assert data["is_valid"] is True
        assert "Assam" in data["metadata"]["city_or_region"]
        assert data["disposable_check"]["checked"] is False
        assert len(list(out_dir.glob("*.html"))) == 1


def test_stdlib_hmac_encryption_fallback_without_cryptography():
    with patch.object(security, "Fernet", None):
        ct = security.encrypt_secret("termux_arm64_api_secret_987")
        assert ct.startswith("hmac:")
        assert security.decrypt_secret(ct) == "termux_arm64_api_secret_987"


def test_termux_api_location_missing_denied_and_valid():
    with patch("shutil.which", return_value=None):
        res = get_termux_self_location()
        assert res["available"] is False
        assert res["status"] == "TERMUX_API_NOT_INSTALLED"
        assert res["is_self_device"] is True

    fake_denied = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="Permission denied")
    with patch("shutil.which", return_value="/data/data/com.termux/files/usr/bin/termux-location"), \
         patch("subprocess.run", return_value=fake_denied):
        res = get_termux_self_location()
        assert res["available"] is False
        assert res["status"] == "LOCATION_UNAVAILABLE_OR_DENIED"

    sample_json = json.dumps({
        "latitude": 26.1445,
        "longitude": 91.7362,
        "altitude": 55.0,
        "accuracy": 11.4,
        "bearing": 120.0,
        "speed": 0.5,
        "provider": "gps",
    })
    fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout=sample_json, stderr="")
    with patch("shutil.which", return_value="/data/data/com.termux/files/usr/bin/termux-location"), \
         patch("subprocess.run", return_value=fake_ok):
        res = get_termux_self_location()
        assert res["available"] is True
        assert res["is_self_device"] is True
        assert "Device's Own Local Location" in res["source_label"]
        assert res["latitude"] == pytest.approx(26.1445)
        assert res["accuracy_m"] == pytest.approx(11.4)
        assert res["timestamp_utc"].endswith("Z")


def test_lite_stdlib_server_and_data_retention(monkeypatch):
    monkeypatch.setenv("PHONESCOPE_ADMIN_PASSWORD", "TestTermuxAdmin#99!")
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "termux_lite.db"
        init_db(db_path)
        seed_safe_demo_data(db_path=db_path)

        server = create_lite_server(host="127.0.0.1", port=0, db_path=db_path)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            h = requests.get(f"{base}/api/v1/health", timeout=5)
            assert h.status_code == 200
            assert h.json()["version"] == "2.0.1"
            assert h.json()["server_mode"] == "lite_stdlib_termux"

            html = requests.get(f"{base}/", timeout=5)
            assert html.status_code == 200
            assert "PhoneScope" in html.text

            login = requests.post(
                f"{base}/api/v1/auth/login",
                json={"username": "admin", "password": "TestTermuxAdmin#99!"},
                timeout=5,
            )
            assert login.status_code == 200
            hdrs = {"Authorization": f"Bearer {login.json()['token']}"}

            summary = requests.get(f"{base}/api/v1/dashboard/summary", headers=hdrs, timeout=5)
            assert summary.status_code == 200
            assert summary.json()["kpis"]["audit_chain_intact"] is True

            ret = requests.post(
                f"{base}/api/v1/security/retention",
                headers=hdrs,
                json={"retention_days": 90},
                timeout=5,
            )
            assert ret.status_code == 200
            assert ret.json()["forensic_evidence_preserved"] is True
            assert ret.json()["audit_chain_preserved"] is True
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
