"""FastAPI web platform & REST API for PhoneScope v2.0.1."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from . import __version__
from .analytics import run_case_analytics
from .api_providers import check_provider_health, geocode_place, list_providers_status, save_provider_config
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
from .termux_location import get_termux_self_location
from .security import (
    RateLimiter,
    authenticate_user,
    create_user,
    ensure_default_admin,
    has_role,
    list_audit_logs,
    purge_expired_records,
    record_audit_event,
    revoke_session_token,
    validate_session_token,
    verify_audit_chain,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


# --- Pydantic Request Schemas ---

class LoginReq(BaseModel):
    username: str
    password: str


class CreateUserReq(BaseModel):
    username: str
    password: str
    role: str = "investigator"


class PhoneInvestigateReq(BaseModel):
    number: str
    region: Optional[str] = None
    include_dorks: bool = True
    include_variants: bool = True
    check_disposable: bool = False
    use_apis: bool = False
    case_id: Optional[str] = None
    notes: str = ""


class PhoneCompareReq(BaseModel):
    numbers: List[str] = Field(..., min_length=2)
    region: Optional[str] = None
    check_disposable: bool = False


class NoteUpdateReq(BaseModel):
    notes: str


class CaseCreateReq(BaseModel):
    title: str
    classification: str = "INTERNAL"
    summary: str = ""
    retention_days: int = 365


class CaseNoteReq(BaseModel):
    content: str
    category: str = "ANALYST_NOTE"


class DeviceRegisterReq(BaseModel):
    label: str
    consent_granted: bool
    consent_statement: str
    platform: str = "android"
    owner_label: str = ""
    case_id: Optional[str] = None


class LocationIngestReq(BaseModel):
    device_id: str
    latitude: float
    longitude: float
    accuracy_m: Optional[float] = None
    speed_mps: Optional[float] = None
    heading_deg: Optional[float] = None
    altitude_m: Optional[float] = None
    battery_pct: Optional[float] = None
    network_type: Optional[str] = None
    recorded_at: Optional[str] = None


class GeofenceCreateReq(BaseModel):
    name: str
    center_lat: float
    center_lon: float
    radius_m: float
    case_id: Optional[str] = None


class EvidenceCreateReq(BaseModel):
    case_id: str
    title: str
    evidence_type: str = "DOCUMENT"
    source: str
    methodology: str
    description: str
    filename: str
    content_base64: str


class ProviderConfigReq(BaseModel):
    credentials: Dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    rate_limit_rpm: int = 60


def create_app(db_path: Optional[Path] = None) -> FastAPI:
    app = FastAPI(
        title=f"PhoneScope v{__version__} — Digital Intelligence, Geospatial & Forensics Platform",
        version=__version__,
    )
    resolved_db = db_path or get_db_path()
    init_db(resolved_db)
    ensure_default_admin(resolved_db)
    limiter = RateLimiter(max_requests=240, window_seconds=60)

    def _rate_check(request: Request) -> None:
        ip = request.client.host if request.client else "127.0.0.1"
        ok, _ = limiter.allow(ip)
        if not ok:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Slow down requests.")

    def _require_user(min_role: str = "viewer"):
        def _dep(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
            _rate_check(request)
            if not authorization or not authorization.lower().startswith("bearer "):
                raise HTTPException(status_code=401, detail="Missing Bearer authentication token.")
            token = authorization.split(" ", 1)[1].strip()
            user = validate_session_token(token, db_path=resolved_db)
            if not user:
                raise HTTPException(status_code=401, detail="Invalid or expired session token.")
            if not has_role(user["role"], min_role):
                raise HTTPException(status_code=403, detail=f"Requires role '{min_role}' or higher.")
            user["token"] = token
            return user
        return _dep

    @app.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        html_file = STATIC_DIR / "dashboard.html"
        if not html_file.is_file():
            return HTMLResponse("<h1>PhoneScope dashboard.html missing</h1>", status_code=500)
        return HTMLResponse(html_file.read_text(encoding="utf-8"))

    @app.get("/api/v1/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "platform": "PhoneScope", "version": __version__}

    # --- Auth & RBAC ---
    @app.post("/api/v1/auth/login")
    def login(req: LoginReq, request: Request) -> Dict[str, Any]:
        _rate_check(request)
        sess = authenticate_user(req.username, req.password, db_path=resolved_db)
        if not sess:
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        record_audit_event(
            actor=sess["username"],
            role=sess["role"],
            action="USER_LOGIN",
            resource_type="session",
            resource_id=sess["username"],
            ip_address=request.client.host if request.client else "127.0.0.1",
            db_path=resolved_db,
        )
        return sess

    @app.post("/api/v1/auth/logout")
    def logout(user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        revoke_session_token(user["token"], db_path=resolved_db)
        return {"logged_out": True}

    @app.get("/api/v1/auth/me")
    def me(user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        return {"username": user["username"], "role": user["role"]}

    @app.post("/api/v1/users")
    def api_create_user(req: CreateUserReq, user: Dict[str, Any] = Depends(_require_user("admin"))) -> Dict[str, Any]:
        try:
            created = create_user(req.username, req.password, req.role, db_path=resolved_db)
            record_audit_event(user["username"], user["role"], "USER_CREATED", "user", req.username, {"role": req.role}, db_path=resolved_db)
            return created
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Dashboard Summary ---
    @app.get("/api/v1/dashboard/summary")
    def dashboard_summary(user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        cases = list_investigations(db_path=resolved_db)
        phones = list_phone_investigations(limit=50, db_path=resolved_db)
        devices = list_authorized_devices(db_path=resolved_db)
        evidence = list_evidence_items(db_path=resolved_db)
        geofences = list_geofences(db_path=resolved_db)
        gf_events = list_geofence_events(db_path=resolved_db)
        audit = list_audit_logs(limit=20, db_path=resolved_db)
        audit_chain = verify_audit_chain(db_path=resolved_db)
        return {
            "version": __version__,
            "kpis": {
                "active_cases": len(cases),
                "phone_lookups": len(phones),
                "high_risk_numbers": sum(1 for p in phones if p["risk_level"] == "HIGH"),
                "authorized_devices": len(devices),
                "active_sharing_devices": sum(1 for d in devices if d["sharing_active"]),
                "evidence_items": len(evidence),
                "geofences": len(geofences),
                "geofence_events": len(gf_events),
                "audit_chain_intact": audit_chain["intact"],
            },
            "cases": cases,
            "recent_phones": phones[:12],
            "devices": devices,
            "geofences": geofences,
            "recent_geofence_events": gf_events[-12:],
            "recent_evidence": evidence[:10],
            "recent_audit": audit[:12],
        }

    # --- Phone OSINT ---
    @app.post("/api/v1/phone/investigate")
    def api_phone_investigate(req: PhoneInvestigateReq, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        return investigate_phone_number(
            raw_input=req.number,
            default_region=req.region,
            include_dorks=req.include_dorks,
            include_variants=req.include_variants,
            check_disposable=req.check_disposable,
            use_apis=req.use_apis,
            case_id=req.case_id,
            notes=req.notes,
            actor=user["username"],
            role=user["role"],
            persist=True,
            db_path=resolved_db,
        )

    @app.post("/api/v1/phone/compare")
    def api_phone_compare(req: PhoneCompareReq, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        return compare_phone_numbers(req.numbers, default_region=req.region, check_disposable=req.check_disposable)

    @app.get("/api/v1/phone/history")
    def api_phone_history(
        case_id: Optional[str] = None,
        q: Optional[str] = None,
        user: Dict[str, Any] = Depends(_require_user("viewer")),
    ) -> List[Dict[str, Any]]:
        return list_phone_investigations(case_id=case_id, e164_filter=q, db_path=resolved_db)

    @app.put("/api/v1/phone/{lookup_id}/notes")
    def api_phone_notes(lookup_id: str, req: NoteUpdateReq, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        ok = update_phone_investigation_notes(lookup_id, req.notes, actor=user["username"], role=user["role"], db_path=resolved_db)
        if not ok:
            raise HTTPException(status_code=404, detail="Phone lookup not found.")
        return {"lookup_id": lookup_id, "updated": True}

    # --- Authorized Location & Geospatial ---
    @app.post("/api/v1/devices")
    def api_register_device(req: DeviceRegisterReq, user: Dict[str, Any] = Depends(_require_user("investigator"))) -> Dict[str, Any]:
        try:
            return register_authorized_device(
                label=req.label,
                consent_granted=req.consent_granted,
                consent_statement=req.consent_statement,
                platform=req.platform,
                owner_label=req.owner_label,
                case_id=req.case_id,
                actor=user["username"],
                role=user["role"],
                db_path=resolved_db,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/devices")
    def api_list_devices(case_id: Optional[str] = None, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> List[Dict[str, Any]]:
        return list_authorized_devices(case_id=case_id, db_path=resolved_db)

    @app.post("/api/v1/devices/{device_id}/revoke")
    def api_revoke_device(device_id: str, user: Dict[str, Any] = Depends(_require_user("investigator"))) -> Dict[str, Any]:
        try:
            return revoke_device_sharing(device_id, actor=user["username"], role=user["role"], db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/v1/location/ingest")
    def api_ingest_location(
        req: LocationIngestReq,
        request: Request,
        x_device_token: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, Any]:
        """Accept GPS telemetry via either authorized device token (Android companion) or authenticated investigator session."""
        _rate_check(request)
        verify_dev_token = False
        if authorization and authorization.lower().startswith("bearer "):
            tok = authorization.split(" ", 1)[1].strip()
            if tok.startswith("psdev_"):
                x_device_token = tok
                verify_dev_token = True
            else:
                sess = validate_session_token(tok, db_path=resolved_db)
                if not sess or not has_role(sess["role"], "investigator"):
                    raise HTTPException(status_code=403, detail="Unauthorized location submission.")
        elif x_device_token:
            verify_dev_token = True
        else:
            raise HTTPException(status_code=401, detail="Device token or investigator Bearer token required.")

        try:
            return ingest_authorized_location(
                device_id=req.device_id,
                latitude=req.latitude,
                longitude=req.longitude,
                accuracy_m=req.accuracy_m,
                speed_mps=req.speed_mps,
                heading_deg=req.heading_deg,
                altitude_m=req.altitude_m,
                battery_pct=req.battery_pct,
                network_type=req.network_type,
                recorded_at=req.recorded_at,
                device_token=x_device_token,
                verify_token=verify_dev_token,
                db_path=resolved_db,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/location/history")
    def api_location_history(
        device_id: Optional[str] = None,
        case_id: Optional[str] = None,
        start_ts: Optional[str] = None,
        end_ts: Optional[str] = None,
        user: Dict[str, Any] = Depends(_require_user("viewer")),
    ) -> List[Dict[str, Any]]:
        return get_location_history(device_id=device_id, case_id=case_id, start_ts=start_ts, end_ts=end_ts, db_path=resolved_db)

    @app.get("/api/v1/geospatial/analyze")
    def api_geospatial_analyze(
        device_id: Optional[str] = None,
        case_id: Optional[str] = None,
        cluster_radius_m: float = Query(default=250.0, ge=10.0, le=50000.0),
        user: Dict[str, Any] = Depends(_require_user("viewer")),
    ) -> Dict[str, Any]:
        recs = get_location_history(device_id=device_id, case_id=case_id, db_path=resolved_db)
        return analyze_geospatial_track(recs, cluster_radius_m=cluster_radius_m)

    @app.get("/api/v1/geospatial/convert")
    def api_geo_convert(lat: float, lon: float, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        try:
            return convert_coordinates(lat, lon)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/geospatial/distance")
    def api_geo_distance(lat1: float, lon1: float, lat2: float, lon2: float, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        d = haversine_m(lat1, lon1, lat2, lon2)
        return {"distance_m": round(d, 2), "distance_km": round(d / 1000.0, 4)}

    @app.post("/api/v1/geofences")
    def api_create_geofence(req: GeofenceCreateReq, user: Dict[str, Any] = Depends(_require_user("investigator"))) -> Dict[str, Any]:
        try:
            return create_geofence(
                name=req.name,
                center_lat=req.center_lat,
                center_lon=req.center_lon,
                radius_m=req.radius_m,
                case_id=req.case_id,
                actor=user["username"],
                role=user["role"],
                db_path=resolved_db,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/geofences")
    def api_list_geofences(case_id: Optional[str] = None, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> List[Dict[str, Any]]:
        return list_geofences(case_id=case_id, db_path=resolved_db)

    @app.get("/api/v1/geofences/events")
    def api_list_geofence_events(
        case_id: Optional[str] = None,
        device_id: Optional[str] = None,
        user: Dict[str, Any] = Depends(_require_user("viewer")),
    ) -> List[Dict[str, Any]]:
        return list_geofence_events(case_id=case_id, device_id=device_id, db_path=resolved_db)

    # --- Investigations & Forensics ---
    @app.post("/api/v1/cases")
    def api_create_case(req: CaseCreateReq, user: Dict[str, Any] = Depends(_require_user("investigator"))) -> Dict[str, Any]:
        try:
            return create_investigation(
                title=req.title,
                lead_investigator=user["username"],
                classification=req.classification,
                summary=req.summary,
                retention_days=req.retention_days,
                actor=user["username"],
                role=user["role"],
                db_path=resolved_db,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/cases")
    def api_list_cases(user: Dict[str, Any] = Depends(_require_user("viewer"))) -> List[Dict[str, Any]]:
        return list_investigations(db_path=resolved_db)

    @app.get("/api/v1/cases/{case_id}")
    def api_get_case(case_id: str, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        try:
            return get_investigation(case_id, db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/v1/cases/{case_id}/notes")
    def api_add_case_note(case_id: str, req: CaseNoteReq, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        try:
            return add_investigation_note(case_id, req.content, author=user["username"], category=req.category, role=user["role"], db_path=resolved_db)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/cases/{case_id}/timeline")
    def api_case_timeline(
        case_id: str,
        event_type: Optional[str] = None,
        start_ts: Optional[str] = None,
        end_ts: Optional[str] = None,
        user: Dict[str, Any] = Depends(_require_user("viewer")),
    ) -> List[Dict[str, Any]]:
        types = [t.strip() for t in event_type.split(",") if t.strip()] if event_type else None
        return reconstruct_case_timeline(case_id, event_types=types, start_ts=start_ts, end_ts=end_ts, db_path=resolved_db)

    @app.get("/api/v1/cases/{case_id}/analytics")
    def api_case_analytics(case_id: str, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        try:
            return run_case_analytics(case_id, db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- Evidence Management ---
    @app.post("/api/v1/evidence")
    def api_ingest_evidence(req: EvidenceCreateReq, user: Dict[str, Any] = Depends(_require_user("investigator"))) -> Dict[str, Any]:
        try:
            raw = base64.b64decode(req.content_base64.encode("ascii"))
            return ingest_evidence_bytes(
                case_id=req.case_id,
                title=req.title,
                evidence_type=req.evidence_type,
                source=req.source,
                methodology=req.methodology,
                description=req.description,
                filename=req.filename,
                raw_bytes=raw,
                collected_by=user["username"],
                role=user["role"],
                db_path=resolved_db,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/evidence")
    def api_list_evidence(case_id: Optional[str] = None, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> List[Dict[str, Any]]:
        return list_evidence_items(case_id=case_id, db_path=resolved_db)

    @app.get("/api/v1/evidence/{evidence_id}")
    def api_get_evidence(evidence_id: str, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        try:
            return get_evidence_item(evidence_id, actor=user["username"], role=user["role"], log_access=True, db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/v1/evidence/{evidence_id}/verify")
    def api_verify_evidence(evidence_id: str, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        try:
            return verify_evidence_integrity(evidence_id, actor=user["username"], role=user["role"], db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- Reports ---
    @app.get("/api/v1/cases/{case_id}/report/{fmt}")
    def api_case_report(case_id: str, fmt: str, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Response:
        try:
            raw, mime, filename, _ = generate_case_report(case_id, fmt, actor=user["username"], role=user["role"], db_path=resolved_db)
            return Response(
                content=raw,
                media_type=mime,
                headers={"Content-Disposition": f'inline; filename="{filename}"'},
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- API Providers & Geocoding ---
    @app.get("/api/v1/providers")
    def api_list_providers(user: Dict[str, Any] = Depends(_require_user("viewer"))) -> List[Dict[str, Any]]:
        return list_providers_status(db_path=resolved_db)

    @app.post("/api/v1/providers/{provider_name}/config")
    def api_config_provider(provider_name: str, req: ProviderConfigReq, user: Dict[str, Any] = Depends(_require_user("admin"))) -> Dict[str, Any]:
        try:
            return save_provider_config(provider_name, req.credentials, req.enabled, req.rate_limit_rpm, actor=user["username"], role=user["role"], db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/providers/{provider_name}/health")
    def api_provider_health(provider_name: str, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        try:
            return check_provider_health(provider_name, db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/geocode")
    def api_geocode(q: str, user: Dict[str, Any] = Depends(_require_user("viewer"))) -> Dict[str, Any]:
        try:
            return geocode_place(q)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Audit & Security ---
    @app.get("/api/v1/audit/logs")
    def api_audit_logs(limit: int = 100, user: Dict[str, Any] = Depends(_require_user("analyst"))) -> List[Dict[str, Any]]:
        return list_audit_logs(limit=limit, db_path=resolved_db)

    @app.get("/api/v1/location/termux-self")
    def api_termux_self_location(
        provider: str = "gps",
        user: Dict[str, Any] = Depends(_require_user("viewer")),
    ) -> Dict[str, Any]:
        return get_termux_self_location(provider=provider)

    @app.post("/api/v1/security/retention")
    def api_data_retention(
        payload: Dict[str, Any],
        user: Dict[str, Any] = Depends(_require_user("admin")),
    ) -> Dict[str, Any]:
        days = int(payload.get("retention_days", 90))
        try:
            return purge_expired_records(retention_days=days, actor=user["username"], db_path=resolved_db)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/audit/verify")
    def api_audit_verify(user: Dict[str, Any] = Depends(_require_user("analyst"))) -> Dict[str, Any]:
        return verify_audit_chain(db_path=resolved_db)

    return app
