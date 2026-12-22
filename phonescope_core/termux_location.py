"""Optional Termux:API own-device GPS retrieval for Android Termux (no root).

Strictly retrieves ONLY the local device's own GPS location when the user has
explicitly installed the official Termux:API app + `pkg install termux-api` and
granted Android Location permission. Never fabricates coordinates.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

from .geospatial import ingest_authorized_location
from .security import utc_now_iso


def check_termux_api_availability() -> Dict[str, Any]:
    """Check whether `termux-location` is installed in the current environment."""
    binary = shutil.which("termux-location")
    return {
        "available": binary is not None,
        "binary_path": binary,
        "instructions": (
            "Install the official Termux:API app from F-Droid/GitHub, grant Android "
            "Location permission to Termux:API, and run 'pkg install termux-api' in Termux."
        ),
    }


def get_termux_self_location(
    provider: str = "gps",
    timeout_sec: int = 15,
) -> Dict[str, Any]:
    """Read the local Android device's own GPS fix via `termux-location`.

    Handles missing Termux:API, denied permissions, disabled GPS, and timeouts
    cleanly without crashing or fabricating coordinates.
    """
    if provider not in {"gps", "network", "passive"}:
        provider = "gps"

    avail = check_termux_api_availability()
    if not avail["available"]:
        return {
            "available": False,
            "is_self_device": True,
            "source_label": "Device's Own Local Location (Termux:API)",
            "status": "TERMUX_API_NOT_INSTALLED",
            "error": "termux-location binary not found in PATH.",
            "guidance": avail["instructions"],
            "timestamp_utc": utc_now_iso(),
        }

    try:
        proc = subprocess.run(
            [avail["binary_path"], "-p", provider, "-r", "once"],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        return {
            "available": False,
            "is_self_device": True,
            "source_label": "Device's Own Local Location (Termux:API)",
            "status": "GPS_TIMEOUT",
            "error": f"Timed out after {timeout_sec}s waiting for '{provider}' fix. Check if Location Services are enabled and GPS has sky visibility.",
            "timestamp_utc": utc_now_iso(),
        }
    except OSError as exc:
        return {
            "available": False,
            "is_self_device": True,
            "source_label": "Device's Own Local Location (Termux:API)",
            "status": "EXECUTION_ERROR",
            "error": str(exc),
            "timestamp_utc": utc_now_iso(),
        }

    raw_out = (proc.stdout or "").strip()
    if proc.returncode != 0 or not raw_out:
        err_msg = (proc.stderr or "").strip() or "Empty response from termux-location (location permission denied or GPS disabled)."
        return {
            "available": False,
            "is_self_device": True,
            "source_label": "Device's Own Local Location (Termux:API)",
            "status": "LOCATION_UNAVAILABLE_OR_DENIED",
            "error": err_msg,
            "guidance": "Verify Android Location is turned ON and Termux:API has Location permission granted in Android Settings.",
            "timestamp_utc": utc_now_iso(),
        }

    try:
        payload = json.loads(raw_out)
    except json.JSONDecodeError as exc:
        return {
            "available": False,
            "is_self_device": True,
            "source_label": "Device's Own Local Location (Termux:API)",
            "status": "INVALID_JSON_RESPONSE",
            "error": f"Unexpected termux-location output: {exc}",
            "timestamp_utc": utc_now_iso(),
        }

    if "latitude" not in payload or "longitude" not in payload:
        return {
            "available": False,
            "is_self_device": True,
            "source_label": "Device's Own Local Location (Termux:API)",
            "status": "INCOMPLETE_FIX",
            "error": "termux-location returned no latitude/longitude (GPS may be disabled).",
            "timestamp_utc": utc_now_iso(),
        }

    return {
        "available": True,
        "is_self_device": True,
        "source_label": "Device's Own Local Location (Termux:API — Explicit Local Permission)",
        "status": "OK",
        "provider": payload.get("provider", provider),
        "latitude": float(payload["latitude"]),
        "longitude": float(payload["longitude"]),
        "accuracy_m": float(payload["accuracy"]) if payload.get("accuracy") is not None else None,
        "altitude_m": float(payload["altitude"]) if payload.get("altitude") is not None else None,
        "speed_mps": float(payload["speed"]) if payload.get("speed") is not None else None,
        "heading_deg": float(payload["bearing"]) if payload.get("bearing") is not None else None,
        "elapsed_ms": payload.get("elapsedMs"),
        "timestamp_utc": utc_now_iso(),
    }


def record_termux_self_location(
    device_id: str,
    provider: str = "gps",
    timeout_sec: int = 15,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fetch own-device Termux:API location and record it on an explicitly authorized local device."""
    fix = get_termux_self_location(provider=provider, timeout_sec=timeout_sec)
    if not fix.get("available"):
        return fix

    ingested = ingest_authorized_location(
        device_id=device_id,
        latitude=fix["latitude"],
        longitude=fix["longitude"],
        accuracy_m=fix.get("accuracy_m"),
        speed_mps=fix.get("speed_mps"),
        heading_deg=fix.get("heading_deg"),
        altitude_m=fix.get("altitude_m"),
        network_type="termux-api",
        recorded_at=fix["timestamp_utc"],
        verify_token=False,
        db_path=db_path,
    )
    return {**fix, "ingested_record": ingested}
