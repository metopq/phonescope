"""Regression tests verifying 100% backward compatibility of PhoneScope v2.0.1 CLI."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import phonescope


def test_version_locked_at_2_0_1():
    assert phonescope.__version__ == "2.0.1"
    proc = subprocess.run(
        [sys.executable, "phonescope.py", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "2.0.1" in (proc.stdout + proc.stderr)


def test_us_validation_and_metadata():
    res = phonescope.analyze_number("+16502530000", check_disposable=False)
    assert res["parsed"] is True
    assert res["is_valid"] is True
    assert res["formats"]["e164"] == "+16502530000"
    assert res["metadata"]["iso_region"] == "US"
    assert res["metadata"]["country_name"] == "United States"
    assert 0 <= res["risk"]["score"] <= 100
    assert res["risk"]["level"] in {"LOW", "MEDIUM", "HIGH"}


def test_indian_telecom_circle_identification():
    # +919864012345 is a 9864 prefix (Assam circle in embedded 2,554 TRAI table)
    res = phonescope.analyze_number("+919864012345", check_disposable=False)
    assert res["parsed"] is True
    assert res["is_valid"] is True
    assert res["metadata"]["iso_region"] == "IN"
    assert "Assam" in res["metadata"]["city_or_region"]
    assert res["metadata"]["carrier_original"]


def test_uk_and_invalid_number_handling():
    uk = phonescope.analyze_number("+442079460958", check_disposable=False)
    assert uk["parsed"] is True
    assert uk["metadata"]["iso_region"] == "GB"

    bad = phonescope.analyze_number("not-a-phone-number", check_disposable=False)
    assert bad["parsed"] is False
    assert "error" in bad


def test_voip_and_dorks_and_variants():
    res = phonescope.analyze_number(
        "+16502530000",
        include_dorks=True,
        include_variants=True,
        check_disposable=False,
    )
    assert len(res["format_variants"]) >= 3
    assert len(res["osint_dorks"]) >= 3


def test_countries_flag_supports_240_plus():
    proc = subprocess.run(
        [sys.executable, "phonescope.py", "--countries", "--no-color"],
        capture_output=True,
        text=True,
        check=True,
    )
    matches = re.findall(r"[A-Z]{2}\s+\(\+\d+\)", proc.stdout)
    assert len(matches) >= 240


def test_extract_file_and_exports_including_pdf():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        sample = tmp_path / "sample.txt"
        sample.write_text(
            "Contact US office +1 650-253-0000 or Assam desk +91 98640 12345.\n",
            encoding="utf-8",
        )
        out_dir = tmp_path / "out"
        proc = subprocess.run(
            [
                sys.executable,
                "phonescope.py",
                "--extract",
                str(sample),
                "--export",
                "all",
                "--out-dir",
                str(out_dir),
                "--no-color",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.returncode == 0
        exts = {p.suffix for p in out_dir.iterdir()}
        assert {".html", ".json", ".csv", ".txt"}.issubset(exts)

        proc_pdf = subprocess.run(
            [
                sys.executable,
                "phonescope.py",
                "+16502530000",
                "--export",
                "pdf",
                "--out-dir",
                str(out_dir),
                "--no-color",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc_pdf.returncode == 0
        pdfs = list(out_dir.glob("*.pdf"))
        assert len(pdfs) == 1
        assert pdfs[0].read_bytes().startswith(b"%PDF")


def test_cli_json_and_compare_flags():
    proc = subprocess.run(
        [sys.executable, "phonescope.py", "+16502530000", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert data["formats"]["e164"] == "+16502530000"

    cmp_proc = subprocess.run(
        [sys.executable, "phonescope.py", "--compare", "+16502530000", "+919864012345", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    cmp_data = json.loads(cmp_proc.stdout)
    assert cmp_data["total_submitted"] == 2
    assert len(cmp_data["records"]) == 2
