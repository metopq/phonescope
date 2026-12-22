"""System, Termux & Platform Diagnostics for PhoneScope v2.0.1."""

from __future__ import annotations

import importlib
import os
import platform
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .api_providers import list_providers_status
from .database import get_db_path, get_evidence_vault_dir, init_db
from .termux_location import check_termux_api_availability


def _detect_termux() -> Dict[str, Any]:
    prefix = os.environ.get("PREFIX", "")
    is_termux = bool(
        (prefix and "com.termux" in prefix)
        or os.environ.get("TERMUX_VERSION")
        or (prefix and Path(prefix, "bin", "pkg").exists())
    )
    return {
        "is_termux": is_termux,
        "prefix": prefix or None,
        "termux_version": os.environ.get("TERMUX_VERSION") or None,
        "pkg_available": shutil.which("pkg") is not None,
    }


def _check_pkg(name: str) -> bool:
    try:
        importlib.import_module(name)
        return True
    except ImportError:
        return False


def run_diagnostics(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Run comprehensive PASS/FAIL diagnostics across Python, Termux/OS, deps, DB, reports, and modules."""
    checks: List[Dict[str, Any]] = []

    def add(name: str, status: str, detail: str, critical: bool = True) -> None:
        checks.append({"name": name, "status": status, "detail": detail, "critical": critical})

    # 1. Python version
    py_ver = platform.python_version()
    py_ok = sys.version_info >= (3, 10)
    add("Python Version", "PASS" if py_ok else "FAIL", f"{py_ver} ({sys.executable})")

    # 2. OS & Architecture
    arch = platform.machine() or "unknown"
    os_name = platform.system()
    add("Architecture & OS", "PASS", f"{os_name} / {arch} ({sys.platform})")

    # 3. Termux Environment
    tmx = _detect_termux()
    if tmx["is_termux"]:
        add("Termux Environment", "PASS", f"Detected Termux (PREFIX={tmx['prefix']}, version={tmx['termux_version'] or 'unknown'})")
    else:
        add("Termux Environment", "INFO", f"Not running inside Termux (standard {os_name} environment)", critical=False)

    # 4. Required Dependencies
    req_deps = ["phonenumbers", "requests"]
    missing_req = [d for d in req_deps if not _check_pkg(d)]
    if not missing_req:
        add("Required Dependencies", "PASS", ", ".join(req_deps))
    else:
        add("Required Dependencies", "FAIL", f"Missing: {', '.join(missing_req)}")

    # 5. Optional Dependencies
    opt_deps = ["fastapi", "uvicorn", "pydantic", "cryptography", "reportlab", "httpx"]
    installed_opt = [d for d in opt_deps if _check_pkg(d)]
    missing_opt = [d for d in opt_deps if d not in installed_opt]
    add(
        "Optional Dependencies",
        "PASS" if not missing_opt else "INFO",
        f"Installed: [{', '.join(installed_opt) or 'none'}] | Not installed: [{', '.join(missing_opt) or 'none'}]",
        critical=False,
    )

    # 6. Core PhoneScope Modules
    core_mods = [
        "phonescope_core",
        "phonescope_core.database",
        "phonescope_core.security",
        "phonescope_core.phone_intel",
        "phonescope_core.geospatial",
        "phonescope_core.forensics",
        "phonescope_core.analytics",
        "phonescope_core.reports",
        "phonescope_core.api_providers",
        "phonescope_core.lite_server",
        "phonescope_core.termux_location",
        "phonescope_core.demo_seed",
    ]
    failed_mods = [m for m in core_mods if not _check_pkg(m)]
    if not failed_mods:
        add("Core PhoneScope Modules", "PASS", f"All {len(core_mods)} core modules importable")
    else:
        add("Core PhoneScope Modules", "FAIL", f"Failed imports: {', '.join(failed_mods)}")

    # 7. Database Connectivity (SQLite WAL)
    resolved_db = Path(db_path) if db_path else get_db_path()
    try:
        init_db(resolved_db)
        conn = sqlite3.connect(str(resolved_db), timeout=5.0)
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        tables = conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        conn.close()
        add("Database Connectivity", "PASS", f"SQLite ready ({resolved_db}, mode={mode}, tables={tables})")
    except Exception as exc:
        add("Database Connectivity", "FAIL", str(exc))

    # 8. File Permissions (data dir, evidence vault, cache dir)
    try:
        vault = get_evidence_vault_dir()
        cache_dir = Path.home() / ".cache" / "phonescope"
        cache_dir.mkdir(parents=True, exist_ok=True)
        probe = vault / ".diag_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        add("File Permissions", "PASS", f"Writable vault ({vault}) & cache ({cache_dir})")
    except Exception as exc:
        add("File Permissions", "FAIL", str(exc))

    # 9. Configuration & Encryption
    try:
        from .security import decrypt_secret, encrypt_secret
        enc = encrypt_secret("diag_test")
        dec = decrypt_secret(enc)
        enc_mode = "Fernet (cryptography)" if enc.startswith("fernet:") else "Stdlib HMAC-SHA256 fallback"
        if dec == "diag_test":
            add("Configuration & Encryption", "PASS", f"Secret encryption operational ({enc_mode})")
        else:
            add("Configuration & Encryption", "FAIL", "Roundtrip encryption mismatch")
    except Exception as exc:
        add("Configuration & Encryption", "FAIL", str(exc))

    # 10. API Providers Status
    try:
        providers = list_providers_status(db_path=resolved_db)
        configured = [p["provider_name"] for p in providers if p["configured"]]
        add("API Configuration", "PASS", f"{len(configured)}/{len(providers)} providers ready ({', '.join(configured)})")
    except Exception as exc:
        add("API Configuration", "FAIL", str(exc))

    # 11. Optional Termux:API Availability
    tapi = check_termux_api_availability()
    if tapi["available"]:
        add("Termux:API GPS", "PASS", f"termux-location found at {tapi['binary_path']}", critical=False)
    else:
        add("Termux:API GPS", "INFO", "termux-location not installed (optional; needed only for own-device GPS)", critical=False)

    # 12. Dashboard Availability
    has_fastapi = _check_pkg("fastapi") and _check_pkg("uvicorn")
    dash_mode = "FastAPI + Uvicorn (Full) + Stdlib Lite Server" if has_fastapi else "Stdlib Lite Server (Termux ARM64 compatible)"
    add("Dashboard Availability", "PASS", dash_mode)

    # 13. Report Generation
    try:
        import phonescope as ps
        with tempfile.TemporaryDirectory() as tmp:
            sample = ps.analyze_number("+16502530000", default_region="US")
            saved = ps.export_reports([sample], "all", Path(tmp))
            fmts = sorted(p.suffix.lstrip(".") for p in saved)
            if _check_pkg("reportlab"):
                pdf_saved = ps.export_reports([sample], "pdf", Path(tmp))
                if pdf_saved:
                    fmts.append("pdf")
            add("Report Generation", "PASS", f"Verified formats: {', '.join(fmts)}")
    except Exception as exc:
        add("Report Generation", "FAIL", str(exc))

    overall_pass = all(c["status"] != "FAIL" for c in checks if c["critical"])
    return {
        "version": __version__,
        "overall_status": "PASS" if overall_pass else "FAIL",
        "is_termux": tmx["is_termux"],
        "architecture": arch,
        "python": py_ver,
        "checks": checks,
    }


def print_diagnostics_report(report: Dict[str, Any], use_color: bool = True) -> None:
    """Render diagnostics PASS/FAIL report cleanly to the terminal."""
    def _c(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    print(_c("96", f"\nPhoneScope v{report['version']} — System & Termux Diagnostics"))
    print("=" * 74)
    for chk in report["checks"]:
        st = chk["status"]
        if st == "PASS":
            badge = _c("92", "[PASS]")
        elif st == "FAIL":
            badge = _c("91", "[FAIL]")
        else:
            badge = _c("93", "[INFO]")
        print(f"  {badge} {chk['name']:<28} {chk['detail']}")
    print("=" * 74)
    overall = report["overall_status"]
    ov_str = _c("92", "PASS") if overall == "PASS" else _c("91", "FAIL")
    print(f"  Overall Diagnostic Result: {ov_str}\n")
