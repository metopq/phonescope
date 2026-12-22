"""Pure-Python standard-library HTTP server for PhoneScope v2.0.1 (Termux ARM64 fallback).

Requires ZERO FastAPI, Uvicorn, Pydantic, or Rust/C++ native extensions.
Binds strictly to 127.0.0.1 by default for safe local access in Android browsers.
"""

from __future__ import annotations

import base64
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import __version__
from .analytics import run_case_analytics
from .api_providers import (
    check_provider_health,
    geocode_place,
    list_providers_status,
    save_provider_config,
)
from .database import get_db_path, init_db
from .forensics import (
    add_investigation_note,
    create_investigation,
    get_evidence_item,
    get_investigation,
    ingest_evidence_bytes,
    list_evidence_items,
    list_investigations,
    reconstruct_case_timeline,
    verify_evidence_integrity,
)
from .geospatial import (
    analyze_geospatial_track,
    convert_coordinates,
    create_geofence,
    get_location_history,
    haversine_m,
    ingest_authorized_location,
    list_authorized_devices,
    list_geofence_events,
    list_geofences,
    register_authorized_device,
    revoke_device_sharing,
)
from .phone_intel import (
    compare_phone_numbers,
    investigate_phone_number,
    list_phone_investigations,
    update_phone_investigation_notes,
)
from .reports import generate_case_report
from .security import (
    RateLimiter,
    authenticate_user,
    create_user,
    ensure_default_admin,
    has_role,
    list_audit_logs,
    purge_expired_records,
    revoke_session_token,
    validate_session_token,
    verify_audit_chain,
)
from .termux_location import get_termux_self_location

DASHBOARD_HTML = Path(__file__).resolve().parent / "static" / "dashboard.html"


def create_lite_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    db_path: Optional[Path] = None,
) -> ThreadingHTTPServer:
    """Create a pure-stdlib ThreadingHTTPServer serving the PhoneScope v2.0.1 dashboard & REST API."""
    resolved_db = Path(db_path) if db_path else get_db_path()
    init_db(resolved_db)
    ensure_default_admin(resolved_db)
    limiter = RateLimiter(max_requests=240, window_seconds=60)

    class PhoneScopeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, data: bytes, content_type: str, filename: Optional[str] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def _require_auth(self, min_role: str = "viewer") -> Optional[Dict[str, Any]]:
            auth = self.headers.get("Authorization", "")
            if not auth.lower().startswith("bearer "):
                self._send_json(401, {"detail": "Missing Bearer authentication token."})
                return None
            tok = auth.split(" ", 1)[1].strip()
            sess = validate_session_token(tok, db_path=resolved_db)
            if not sess:
                self._send_json(401, {"detail": "Invalid or expired session token."})
                return None
            if not has_role(sess["role"], min_role):
                self._send_json(403, {"detail": f"Role '{min_role}' or higher required."})
                return None
            return sess

        def _check_rate(self) -> bool:
            client_ip = self.client_address[0] if self.client_address else "local"
            allowed, _ = limiter.allow(client_ip)
            if not allowed:
                self._send_json(429, {"detail": "Rate limit exceeded."})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_rate():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

            if path == "/" or path == "/index.html":
                html = DASHBOARD_HTML.read_bytes() if DASHBOARD_HTML.is_file() else b"<h1>PhoneScope v2.0.1</h1>"
                self._send_bytes(200, html, "text/html; charset=utf-8")
                return

            if path == "/api/v1/health":
                self._send_json(200, {
                    "status": "ok",
                    "version": __version__,
                    "server_mode": "lite_stdlib_termux",
                })
                return

            if path == "/api/v1/auth/me":
                sess = self._require_auth("viewer")
                if sess:
                    self._send_json(200, sess)
                return

            if path == "/api/v1/dashboard/summary":
                sess = self._require_auth("viewer")
                if not sess:
                    return
                cases = list_investigations(db_path=resolved_db)
                phones = list_phone_investigations(limit=50, db_path=resolved_db)
                devices = list_authorized_devices(db_path=resolved_db)
                geofences = list_geofences(db_path=resolved_db)
                gf_events = list_geofence_events(db_path=resolved_db)
                evidence = list_evidence_items(db_path=resolved_db)
                audit_status = verify_audit_chain(db_path=resolved_db)
                audit_recent = list_audit_logs(limit=20, db_path=resolved_db)
                self._send_json(200, {
                    "version": __version__,
                    "kpis": {
                        "active_cases": sum(1 for c in cases if c.get("status") == "ACTIVE"),
                        "total_cases": len(cases),
                        "phone_lookups": len(phones),
                        "high_risk_numbers": sum(1 for p in phones if p.get("risk_level") == "HIGH"),
                        "authorized_devices": len(devices),
                        "active_sharing_devices": sum(1 for d in devices if d.get("sharing_active")),
                        "geofences": len(geofences),
                        "geofence_events": len(gf_events),
                        "evidence_items": len(evidence),
                        "audit_chain_intact": audit_status["intact"],
                    },
                    "cases": cases,
                    "recent_phones": phones[:10],
                    "devices": devices,
                    "recent_evidence": evidence[:10],
                    "recent_audit": audit_recent,
                })
                return

            if path == "/api/v1/phone/history":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_phone_investigations(
                    case_id=qs.get("case_id"), limit=int(qs.get("limit", "50")), db_path=resolved_db
                ))
                return

            if path == "/api/v1/devices":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_authorized_devices(case_id=qs.get("case_id"), db_path=resolved_db))
                return

            if path == "/api/v1/location/history":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, get_location_history(
                    device_id=qs.get("device_id"), case_id=qs.get("case_id"),
                    limit=int(qs.get("limit", "500")), db_path=resolved_db
                ))
                return

            if path == "/api/v1/location/termux-self":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, get_termux_self_location(provider=qs.get("provider", "gps")))
                return

            if path == "/api/v1/geospatial/analyze":
                if not self._require_auth("viewer"):
                    return
                recs = get_location_history(
                    device_id=qs.get("device_id"), case_id=qs.get("case_id"), limit=1000, db_path=resolved_db
                )
                self._send_json(200, analyze_geospatial_track(recs))
                return

            if path == "/api/v1/geospatial/convert":
                if not self._require_auth("viewer"):
                    return
                try:
                    self._send_json(200, convert_coordinates(float(qs.get("lat", "0")), float(qs.get("lon", "0"))))
                except ValueError as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path == "/api/v1/geospatial/distance":
                if not self._require_auth("viewer"):
                    return
                try:
                    d = haversine_m(
                        float(qs.get("lat1", "0")), float(qs.get("lon1", "0")),
                        float(qs.get("lat2", "0")), float(qs.get("lon2", "0")),
                    )
                    self._send_json(200, {"distance_m": round(d, 2), "distance_km": round(d / 1000.0, 4)})
                except ValueError as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path == "/api/v1/geofences":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_geofences(case_id=qs.get("case_id"), db_path=resolved_db))
                return

            if path == "/api/v1/geofences/events":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_geofence_events(
                    case_id=qs.get("case_id"), device_id=qs.get("device_id"), db_path=resolved_db
                ))
                return

            if path == "/api/v1/cases":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_investigations(db_path=resolved_db))
                return

            if path.startswith("/api/v1/cases/"):
                if not self._require_auth("viewer"):
                    return
                parts = path.strip("/").split("/")
                case_id = parts[3]
                try:
                    if len(parts) == 4:
                        self._send_json(200, get_investigation(case_id, db_path=resolved_db))
                        return
                    if len(parts) == 5 and parts[4] == "timeline":
                        self._send_json(200, reconstruct_case_timeline(case_id, db_path=resolved_db))
                        return
                    if len(parts) == 5 and parts[4] == "analytics":
                        self._send_json(200, run_case_analytics(case_id, db_path=resolved_db))
                        return
                    if len(parts) == 6 and parts[4] == "report":
                        fmt = parts[5]
                        data, media, fname, _ = generate_case_report(case_id, fmt=fmt, db_path=resolved_db)
                        self._send_bytes(200, data, media, filename=fname)
                        return
                except ValueError as exc:
                    self._send_json(404, {"detail": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(400, {"detail": str(exc)})
                    return

            if path == "/api/v1/evidence":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_evidence_items(case_id=qs.get("case_id"), db_path=resolved_db))
                return

            if path.startswith("/api/v1/evidence/"):
                sess = self._require_auth("viewer")
                if not sess:
                    return
                ev_id = path.strip("/").split("/")[3]
                try:
                    self._send_json(200, get_evidence_item(ev_id, actor=sess["username"], role=sess["role"], log_access=True, db_path=resolved_db))
                except ValueError as exc:
                    self._send_json(404, {"detail": str(exc)})
                return

            if path == "/api/v1/providers":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, list_providers_status(db_path=resolved_db))
                return

            if path == "/api/v1/geocode":
                if not self._require_auth("viewer"):
                    return
                self._send_json(200, geocode_place(qs.get("q", "")))
                return

            if path == "/api/v1/audit/logs":
                if not self._require_auth("analyst"):
                    return
                self._send_json(200, list_audit_logs(limit=int(qs.get("limit", "100")), db_path=resolved_db))
                return

            if path == "/api/v1/audit/verify":
                if not self._require_auth("analyst"):
                    return
                self._send_json(200, verify_audit_chain(db_path=resolved_db))
                return

            self._send_json(404, {"detail": f"Not found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_rate():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            try:
                body = self._read_json()
            except Exception:
                self._send_json(400, {"detail": "Invalid JSON body."})
                return

            if path == "/api/v1/auth/login":
                sess = authenticate_user(
                    body.get("username", ""), body.get("password", ""), db_path=resolved_db
                )
                if not sess:
                    self._send_json(401, {"detail": "Invalid credentials."})
                    return
                self._send_json(200, sess)
                return

            if path == "/api/v1/auth/logout":
                auth = self.headers.get("Authorization", "")
                if auth.lower().startswith("bearer "):
                    revoke_session_token(auth.split(" ", 1)[1].strip(), db_path=resolved_db)
                self._send_json(200, {"revoked": True})
                return

            if path == "/api/v1/location/ingest":
                dev_tok = self.headers.get("X-Device-Token")
                auth = self.headers.get("Authorization", "")
                verify_tok = False
                if auth.lower().startswith("bearer "):
                    tok = auth.split(" ", 1)[1].strip()
                    if tok.startswith("psdev_"):
                        dev_tok = tok
                        verify_tok = True
                    else:
                        sess = validate_session_token(tok, db_path=resolved_db)
                        if not sess or not has_role(sess["role"], "investigator"):
                            self._send_json(403, {"detail": "Unauthorized location submission."})
                            return
                elif dev_tok:
                    verify_tok = True
                else:
                    self._send_json(401, {"detail": "Device token or investigator Bearer token required."})
                    return
                try:
                    res = ingest_authorized_location(
                        device_id=body["device_id"],
                        latitude=float(body["latitude"]),
                        longitude=float(body["longitude"]),
                        accuracy_m=body.get("accuracy_m"),
                        speed_mps=body.get("speed_mps"),
                        heading_deg=body.get("heading_deg"),
                        altitude_m=body.get("altitude_m"),
                        battery_pct=body.get("battery_pct"),
                        network_type=body.get("network_type", ""),
                        recorded_at=body.get("recorded_at"),
                        device_token=dev_tok,
                        verify_token=verify_tok,
                        db_path=resolved_db,
                    )
                    self._send_json(200, res)
                except PermissionError as exc:
                    self._send_json(403, {"detail": str(exc)})
                except Exception as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path == "/api/v1/phone/investigate":
                sess = self._require_auth("analyst")
                if not sess:
                    return
                res = investigate_phone_number(
                    raw_input=body.get("number", ""),
                    default_region=body.get("region"),
                    case_id=body.get("case_id"),
                    include_dorks=bool(body.get("include_dorks", True)),
                    include_variants=bool(body.get("include_variants", True)),
                    check_disposable=bool(body.get("check_disposable", False)),
                    use_apis=bool(body.get("use_apis", False)),
                    notes=body.get("notes", ""),
                    actor=sess["username"],
                    role=sess["role"],
                    persist=True,
                    db_path=resolved_db,
                )
                self._send_json(200, res)
                return

            if path == "/api/v1/phone/compare":
                if not self._require_auth("analyst"):
                    return
                res = compare_phone_numbers(
                    body.get("numbers", []),
                    default_region=body.get("region"),
                    check_disposable=bool(body.get("check_disposable", False)),
                    use_apis=bool(body.get("use_apis", False)),
                )
                self._send_json(200, res)
                return

            if path == "/api/v1/users":
                sess = self._require_auth("admin")
                if not sess:
                    return
                try:
                    created = create_user(
                        body.get("username", ""),
                        body.get("password", ""),
                        body.get("role", "investigator"),
                        db_path=resolved_db,
                    )
                    self._send_json(200, created)
                except Exception as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path == "/api/v1/cases":
                sess = self._require_auth("investigator")
                if not sess:
                    return
                try:
                    res = create_investigation(
                        title=body.get("title", "Untitled Case"),
                        lead_investigator=body.get("lead_investigator") or sess["username"],
                        classification=body.get("classification", "INTERNAL"),
                        summary=body.get("summary") or body.get("description", ""),
                        retention_days=int(body.get("retention_days", 365)),
                        actor=sess["username"],
                        role=sess["role"],
                        db_path=resolved_db,
                    )
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path.startswith("/api/v1/cases/") and path.endswith("/notes"):
                sess = self._require_auth("analyst")
                if not sess:
                    return
                case_id = path.strip("/").split("/")[3]
                try:
                    res = add_investigation_note(
                        case_id,
                        body.get("content", ""),
                        author=sess["username"],
                        category=body.get("category", "ANALYST_NOTE"),
                        role=sess["role"],
                        db_path=resolved_db,
                    )
                    self._send_json(200, res)
                except Exception as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path == "/api/v1/geofences":
                sess = self._require_auth("investigator")
                if not sess:
                    return
                try:
                    res = create_geofence(
                        name=body.get("name", ""),
                        center_lat=float(body.get("center_lat", 0.0)),
                        center_lon=float(body.get("center_lon", 0.0)),
                        radius_m=float(body.get("radius_m", 100.0)),
                        case_id=body.get("case_id"),
                        actor=sess["username"],
                        role=sess["role"],
                        db_path=resolved_db,
                    )
                    self._send_json(200, res)
                except Exception as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path == "/api/v1/evidence":
                sess = self._require_auth("investigator")
                if not sess:
                    return
                try:
                    raw = base64.b64decode(body.get("content_base64", "").encode("ascii"))
                    res = ingest_evidence_bytes(
                        case_id=body.get("case_id", ""),
                        title=body.get("title", "Evidence"),
                        evidence_type=body.get("evidence_type", "DOCUMENT"),
                        source=body.get("source", "Manual Upload"),
                        methodology=body.get("methodology", "Direct API upload"),
                        description=body.get("description", ""),
                        filename=body.get("filename", "evidence.bin"),
                        raw_bytes=raw,
                        collected_by=sess["username"],
                        role=sess["role"],
                        db_path=resolved_db,
                    )
                    self._send_json(200, res)
                except Exception as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path.startswith("/api/v1/evidence/") and path.endswith("/verify"):
                sess = self._require_auth("analyst")
                if not sess:
                    return
                ev_id = path.strip("/").split("/")[3]
                try:
                    self._send_json(200, verify_evidence_integrity(ev_id, actor=sess["username"], role=sess["role"], db_path=resolved_db))
                except ValueError as exc:
                    self._send_json(404, {"detail": str(exc)})
                return

            if path.startswith("/api/v1/providers/") and path.endswith("/config"):
                sess = self._require_auth("admin")
                if not sess:
                    return
                pname = path.strip("/").split("/")[3]
                try:
                    self._send_json(200, save_provider_config(
                        pname, body.get("credentials", {}), bool(body.get("enabled", True)),
                        int(body.get("rate_limit_rpm", 60)), actor=sess["username"], role=sess["role"], db_path=resolved_db
                    ))
                except ValueError as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path.startswith("/api/v1/providers/") and path.endswith("/health"):
                sess = self._require_auth("analyst")
                if not sess:
                    return
                pname = path.strip("/").split("/")[3]
                try:
                    self._send_json(200, check_provider_health(pname, db_path=resolved_db))
                except ValueError as exc:
                    self._send_json(404, {"detail": str(exc)})
                return

            if path == "/api/v1/devices":
                sess = self._require_auth("investigator")
                if not sess:
                    return
                try:
                    res = register_authorized_device(
                        label=body.get("label", "Authorized Device"),
                        consent_granted=bool(body.get("consent_granted", False)),
                        consent_statement=body.get("consent_statement", ""),
                        platform=body.get("platform", "android"),
                        owner_label=body.get("owner_label", ""),
                        case_id=body.get("case_id"),
                        actor=sess["username"],
                        db_path=resolved_db,
                    )
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(400, {"detail": str(exc)})
                return

            if path.startswith("/api/v1/devices/") and path.endswith("/revoke"):
                sess = self._require_auth("investigator")
                if not sess:
                    return
                dev_id = path.strip("/").split("/")[3]
                try:
                    self._send_json(200, revoke_device_sharing(dev_id, actor=sess["username"], role=sess["role"], db_path=resolved_db))
                except ValueError as exc:
                    self._send_json(404, {"detail": str(exc)})
                return

            if path == "/api/v1/security/retention":
                sess = self._require_auth("admin")
                if not sess:
                    return
                days = int(body.get("retention_days", 90))
                self._send_json(200, purge_expired_records(retention_days=days, actor=sess["username"], db_path=resolved_db))
                return

            self._send_json(404, {"detail": f"Not found: {path}"})

        def do_PUT(self) -> None:  # noqa: N802
            if not self._check_rate():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            try:
                body = self._read_json()
            except Exception:
                self._send_json(400, {"detail": "Invalid JSON body."})
                return

            if path.startswith("/api/v1/phone/") and path.endswith("/notes"):
                sess = self._require_auth("analyst")
                if not sess:
                    return
                lookup_id = path.strip("/").split("/")[3]
                ok = update_phone_investigation_notes(
                    lookup_id, body.get("notes", ""), actor=sess["username"], role=sess["role"], db_path=resolved_db
                )
                if not ok:
                    self._send_json(404, {"detail": "Phone lookup not found."})
                    return
                self._send_json(200, {"lookup_id": lookup_id, "updated": True})
                return

            self._send_json(404, {"detail": f"Not found: {path}"})

    return ThreadingHTTPServer((host, port), PhoneScopeHandler)


def run_lite_server(host: str = "127.0.0.1", port: int = 8080, db_path: Optional[Path] = None) -> None:
    """Start the lightweight stdlib dashboard server with clean Ctrl+C shutdown."""
    server = create_lite_server(host=host, port=port, db_path=db_path)
    print(f"[+] PhoneScope v{__version__} Lite Local Dashboard running at http://{host}:{port} (Press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down PhoneScope Lite Local Dashboard cleanly...")
    finally:
        server.server_close()
