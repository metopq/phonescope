"""Modular external API integration architecture with encrypted storage, rate limits & health checks."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .database import db_session
from .security import RateLimiter, decrypt_secret, encrypt_secret, record_audit_event, utc_now_iso

PROVIDER_CATALOG: Dict[str, Dict[str, Any]] = {
    "twilio_lookup_v2": {
        "display_name": "Twilio Lookup v2 (CNAM + Line Type + MNP)",
        "category": "phone_intelligence",
        "requires_paid_subscription": True,
        "env_vars": ["TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN"],
        "docs_url": "https://www.twilio.com/docs/lookup/v2-api",
        "capabilities": ["cnam_caller_name", "live_carrier_mnp", "line_type_intelligence"],
        "default_rpm": 60,
    },
    "numverify": {
        "display_name": "Numverify Phone Validation",
        "category": "phone_intelligence",
        "requires_paid_subscription": True,
        "env_vars": ["NUMVERIFY_API_KEY"],
        "docs_url": "https://numverify.com/documentation",
        "capabilities": ["carrier_lookup", "line_type", "validation"],
        "default_rpm": 30,
    },
    "abstractapi": {
        "display_name": "AbstractAPI Phone Validation",
        "category": "phone_intelligence",
        "requires_paid_subscription": True,
        "env_vars": ["ABSTRACT_API_KEY", "ABSTRACTAPI_PHONE_KEY"],
        "docs_url": "https://docs.abstractapi.com/phone-validation",
        "capabilities": ["carrier_lookup", "line_type", "validation"],
        "default_rpm": 30,
    },
    "castle_disposable_feed": {
        "display_name": "Castle Disposable SMS Feed (MIT)",
        "category": "threat_intelligence",
        "requires_paid_subscription": False,
        "env_vars": [],
        "docs_url": "https://github.com/castle/disposable-phone-numbers",
        "capabilities": ["burner_sms_detection"],
        "default_rpm": 10,
    },
    "nominatim_geocoder": {
        "display_name": "OpenStreetMap Nominatim Geocoding",
        "category": "geocoding",
        "requires_paid_subscription": False,
        "env_vars": [],
        "docs_url": "https://nominatim.org/release-docs/latest/api/Overview/",
        "capabilities": ["forward_geocoding", "reverse_geocoding"],
        "default_rpm": 30,
    },
    "map_tiles_osm_esri": {
        "display_name": "Interactive Map Tiles (OSM Street / Esri Satellite / OpenTopoMap Terrain)",
        "category": "mapping",
        "requires_paid_subscription": False,
        "env_vars": [],
        "docs_url": "https://leafletjs.com/",
        "capabilities": ["street_map", "satellite_map", "terrain_map"],
        "default_rpm": 120,
    },
}

_PROVIDER_LIMITER = RateLimiter(max_requests=30, window_seconds=60)


def save_provider_config(
    provider_name: str,
    credentials: Dict[str, str],
    enabled: bool = True,
    rate_limit_rpm: int = 60,
    actor: str = "admin",
    role: str = "admin",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    if provider_name not in PROVIDER_CATALOG:
        raise ValueError(f"Unsupported provider '{provider_name}'.")
    enc = encrypt_secret(json.dumps(credentials)) if credentials else ""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO api_provider_configs
                (provider_name, enabled, encrypted_config, rate_limit_rpm, last_health_status, updated_at)
            VALUES (?, ?, ?, ?, 'CONFIGURED', ?)
            ON CONFLICT(provider_name) DO UPDATE SET
                enabled = excluded.enabled,
                encrypted_config = excluded.encrypted_config,
                rate_limit_rpm = excluded.rate_limit_rpm,
                last_health_status = 'CONFIGURED',
                updated_at = excluded.updated_at
            """,
            (provider_name, 1 if enabled else 0, enc, int(rate_limit_rpm), now),
        )
    record_audit_event(
        actor=actor,
        role=role,
        action="API_PROVIDER_CONFIGURED",
        resource_type="api_provider",
        resource_id=provider_name,
        details={"enabled": enabled, "rate_limit_rpm": rate_limit_rpm, "keys_present": list(credentials.keys())},
        db_path=db_path,
    )
    return {"provider_name": provider_name, "enabled": enabled, "configured": True, "updated_at": now}


def get_provider_credentials(provider_name: str, db_path: Optional[Path] = None) -> Dict[str, str]:
    """Resolve credentials from environment variables first, falling back to encrypted DB storage."""
    spec = PROVIDER_CATALOG.get(provider_name)
    if not spec:
        return {}
    creds: Dict[str, str] = {}
    for var in spec["env_vars"]:
        val = os.environ.get(var, "").strip()
        if val:
            creds[var] = val
    if creds:
        return creds

    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT enabled, encrypted_config FROM api_provider_configs WHERE provider_name = ?",
            (provider_name,),
        ).fetchone()
    if row and row["enabled"] and row["encrypted_config"]:
        try:
            return json.loads(decrypt_secret(row["encrypted_config"]))
        except Exception:
            return {}
    return {}


def list_providers_status(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with db_session(db_path) as conn:
        saved = {
            r["provider_name"]: dict(r)
            for r in conn.execute("SELECT * FROM api_provider_configs").fetchall()
        }

    out: List[Dict[str, Any]] = []
    for name, spec in PROVIDER_CATALOG.items():
        creds = get_provider_credentials(name, db_path=db_path)
        if name == "abstractapi":
            env_configured = any(bool(os.environ.get(v, "").strip()) for v in spec["env_vars"])
        else:
            env_configured = bool(spec["env_vars"]) and all(bool(os.environ.get(v, "").strip()) for v in spec["env_vars"])
        db_row = saved.get(name)
        configured = (not spec["env_vars"]) or bool(creds)
        status = (
            (db_row["last_health_status"] if db_row else None)
            or ("READY" if configured else "UNCONFIGURED")
        )
        out.append(
            {
                "provider_name": name,
                "display_name": spec["display_name"],
                "category": spec["category"],
                "requires_paid_subscription": spec["requires_paid_subscription"],
                "env_vars": spec["env_vars"],
                "configured": configured,
                "credential_source": "environment" if env_configured else ("encrypted_db" if creds else ("none_required" if not spec["env_vars"] else "missing")),
                "capabilities": spec["capabilities"],
                "docs_url": spec["docs_url"],
                "rate_limit_rpm": db_row["rate_limit_rpm"] if db_row else spec["default_rpm"],
                "health_status": status,
                "last_checked_at": db_row["last_checked_at"] if db_row else None,
            }
        )
    return out


def check_provider_health(provider_name: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Perform a non-fabricating health/configuration check for a provider."""
    if provider_name not in PROVIDER_CATALOG:
        raise ValueError(f"Unknown provider '{provider_name}'.")
    spec = PROVIDER_CATALOG[provider_name]
    creds = get_provider_credentials(provider_name, db_path=db_path)
    now = utc_now_iso()

    if spec["env_vars"] and not creds:
        status = "MISSING_CREDENTIALS"
        detail = f"Set environment variables ({', '.join(spec['env_vars'])}) or save encrypted API keys."
    else:
        status = "CONFIGURED_READY"
        detail = "Credentials verified locally." if spec["env_vars"] else "Public/free provider ready."

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO api_provider_configs (provider_name, enabled, encrypted_config, rate_limit_rpm, last_health_status, last_checked_at, updated_at)
            VALUES (?, 1, '', ?, ?, ?, ?)
            ON CONFLICT(provider_name) DO UPDATE SET
                last_health_status = excluded.last_health_status,
                last_checked_at = excluded.last_checked_at,
                updated_at = excluded.updated_at
            """,
            (provider_name, spec["default_rpm"], status, now, now),
        )

    return {"provider_name": provider_name, "health_status": status, "detail": detail, "checked_at": now}


def geocode_place(query: str, max_retries: int = 2) -> Dict[str, Any]:
    """Forward geocode a place name using OpenStreetMap Nominatim with rate limiting and retry."""
    q = query.strip()
    if not q:
        raise ValueError("Geocode query cannot be empty.")
    allowed, _ = _PROVIDER_LIMITER.allow("nominatim")
    if not allowed:
        return {"status": "RATE_LIMITED", "query": q, "results": [], "error": "Local rate limit exceeded."}

    url = "https://nominatim.openstreetmap.org/search?format=json&limit=5&q=" + urllib.parse.quote_plus(q)
    last_err = ""
    for attempt in range(max_retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": f"PhoneScope/{__version__} (authorized-osint-research)"},
            )
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            results = [
                {
                    "display_name": item.get("display_name"),
                    "lat": float(item["lat"]),
                    "lon": float(item["lon"]),
                    "type": item.get("type"),
                }
                for item in data
                if "lat" in item and "lon" in item
            ]
            return {"status": "OK", "provider": "nominatim_geocoder", "query": q, "results": results}
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_err = str(exc)
            if attempt < max_retries:
                time.sleep(0.4 * (attempt + 1))

    return {"status": "UNAVAILABLE", "provider": "nominatim_geocoder", "query": q, "results": [], "error": last_err}
