"""Authorized Real-Time Location & Geospatial Intelligence Engine for PhoneScope v2.0.1."""

from __future__ import annotations

import math
import secrets
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .database import db_session
from .security import hash_token, record_audit_event, utc_now_iso

EARTH_RADIUS_M = 6_371_000.0


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in meters between two WGS84 coordinates."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2.0) ** 2
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return EARTH_RADIUS_M * c


def bearing_deg(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute initial compass bearing (0-360 degrees) from point 1 to point 2."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dlam = math.radians(lon2 - lon1)
    y = math.sin(dlam) * math.cos(phi2)
    x = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(dlam)
    return (math.degrees(math.atan2(y, x)) + 360.0) % 360.0


def convert_coordinates(lat: float, lon: float) -> Dict[str, Any]:
    """Convert decimal degrees into DMS and UTM zone/hemisphere metadata."""
    if not (-90.0 <= lat <= 90.0) or not (-180.0 <= lon <= 180.0):
        raise ValueError("Latitude must be in [-90, 90] and longitude in [-180, 180].")

    def _to_dms(val: float, pos_hemi: str, neg_hemi: str) -> str:
        hemi = pos_hemi if val >= 0 else neg_hemi
        aval = abs(val)
        deg = int(aval)
        rem = (aval - deg) * 60.0
        mins = int(rem)
        secs = (rem - mins) * 60.0
        return f"{deg}°{mins:02d}'{secs:05.2f}\"{hemi}"

    utm_zone = int((lon + 180.0) / 6.0) + 1
    hemisphere = "N" if lat >= 0 else "S"
    return {
        "decimal_degrees": {"lat": round(lat, 6), "lon": round(lon, 6)},
        "dms": {"lat": _to_dms(lat, "N", "S"), "lon": _to_dms(lon, "E", "W")},
        "utm_zone": f"{utm_zone}{hemisphere}",
        "geo_uri": f"geo:{lat:.6f},{lon:.6f}",
    }


def register_authorized_device(
    label: str,
    consent_granted: bool,
    consent_statement: str,
    platform: str = "android",
    owner_label: str = "",
    case_id: Optional[str] = None,
    device_id: Optional[str] = None,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Register a device for explicitly authorized location sharing. Rejects unconsented registration."""
    if not consent_granted:
        raise ValueError(
            "Explicit user consent (consent_granted=True) is mandatory. Unauthorized or covert tracking is prohibited."
        )
    if not consent_statement or len(consent_statement.strip()) < 10:
        raise ValueError("A clear consent statement (>= 10 characters) is required.")

    dev_id = device_id or f"DEV-{secrets.token_hex(4).upper()}"
    raw_token = "psdev_" + secrets.token_urlsafe(24)
    now = utc_now_iso()

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO authorized_devices
                (device_id, case_id, label, platform, owner_label, consent_granted,
                 consent_statement, consent_timestamp, sharing_active, device_token_hash,
                 created_by, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?, 1, ?, ?, ?)
            """,
            (
                dev_id,
                case_id,
                label.strip(),
                platform.strip().lower(),
                owner_label.strip(),
                consent_statement.strip(),
                now,
                hash_token(raw_token),
                actor,
                now,
            ),
        )

    record_audit_event(
        actor=actor,
        role=role,
        action="DEVICE_AUTHORIZED",
        resource_type="authorized_device",
        resource_id=dev_id,
        details={"label": label, "case_id": case_id, "consent_granted": True},
        db_path=db_path,
    )

    return {
        "device_id": dev_id,
        "case_id": case_id,
        "label": label.strip(),
        "platform": platform.strip().lower(),
        "consent_granted": True,
        "consent_timestamp": now,
        "sharing_active": True,
        "device_token": raw_token,
    }


def revoke_device_sharing(
    device_id: str,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Immediately revoke location sharing permission for a device."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE authorized_devices
            SET sharing_active = 0, consent_granted = 0, consent_revoked_at = ?
            WHERE device_id = ?
            """,
            (now, device_id),
        )
        if cur.rowcount == 0:
            raise ValueError(f"Device '{device_id}' not found.")
    record_audit_event(
        actor=actor,
        role=role,
        action="DEVICE_SHARING_REVOKED",
        resource_type="authorized_device",
        resource_id=device_id,
        details={"revoked_at": now},
        db_path=db_path,
    )
    return {"device_id": device_id, "sharing_active": False, "consent_revoked_at": now}


def create_geofence(
    name: str,
    center_lat: float,
    center_lon: float,
    radius_m: float,
    case_id: Optional[str] = None,
    geofence_id: Optional[str] = None,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    if not (-90.0 <= center_lat <= 90.0) or not (-180.0 <= center_lon <= 180.0):
        raise ValueError("Invalid geofence coordinates.")
    if radius_m <= 0 or radius_m > 500_000:
        raise ValueError("Geofence radius must be between 1 and 500,000 meters.")

    gf_id = geofence_id or f"GF-{secrets.token_hex(4).upper()}"
    now = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO geofences (geofence_id, case_id, name, center_lat, center_lon, radius_m, active, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (gf_id, case_id, name.strip(), float(center_lat), float(center_lon), float(radius_m), actor, now),
        )
    record_audit_event(
        actor=actor,
        role=role,
        action="GEOFENCE_CREATED",
        resource_type="geofence",
        resource_id=gf_id,
        details={"name": name, "radius_m": radius_m, "case_id": case_id},
        db_path=db_path,
    )
    return {
        "geofence_id": gf_id,
        "case_id": case_id,
        "name": name.strip(),
        "center_lat": float(center_lat),
        "center_lon": float(center_lon),
        "radius_m": float(radius_m),
        "active": True,
        "created_at": now,
    }


def ingest_authorized_location(
    device_id: str,
    latitude: float,
    longitude: float,
    accuracy_m: Optional[float] = None,
    speed_mps: Optional[float] = None,
    heading_deg: Optional[float] = None,
    altitude_m: Optional[float] = None,
    battery_pct: Optional[float] = None,
    network_type: Optional[str] = None,
    recorded_at: Optional[str] = None,
    device_token: Optional[str] = None,
    verify_token: bool = False,
    source_method: str = "authorized_gps",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Ingest a GPS coordinate strictly from an explicitly authorized, non-revoked device."""
    if not (-90.0 <= latitude <= 90.0) or not (-180.0 <= longitude <= 180.0):
        raise ValueError("Invalid GPS coordinates.")

    now = utc_now_iso()
    rec_ts = recorded_at or now
    triggered_events: List[Dict[str, Any]] = []

    with db_session(db_path) as conn:
        dev = conn.execute("SELECT * FROM authorized_devices WHERE device_id = ?", (device_id,)).fetchone()
        if not dev:
            raise ValueError(f"Unknown device '{device_id}'.")
        if not dev["consent_granted"] or not dev["sharing_active"] or dev["consent_revoked_at"]:
            raise PermissionError(f"Location sharing is revoked or not consented for device '{device_id}'.")
        if verify_token:
            if not device_token or hash_token(device_token) != dev["device_token_hash"]:
                raise PermissionError("Invalid device synchronization token.")

        prev_loc = conn.execute(
            "SELECT latitude, longitude FROM location_records WHERE device_id = ? ORDER BY recorded_at DESC, record_id DESC LIMIT 1",
            (device_id,),
        ).fetchone()

        cur = conn.execute(
            """
            INSERT INTO location_records
                (device_id, case_id, latitude, longitude, accuracy_m, speed_mps, heading_deg,
                 altitude_m, battery_pct, network_type, source_method, recorded_at, ingested_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                dev["case_id"],
                float(latitude),
                float(longitude),
                accuracy_m,
                speed_mps,
                heading_deg,
                altitude_m,
                battery_pct,
                network_type,
                source_method,
                rec_ts,
                now,
            ),
        )
        record_id = cur.lastrowid

        conn.execute(
            """
            UPDATE authorized_devices
            SET battery_pct = COALESCE(?, battery_pct),
                network_type = COALESCE(?, network_type),
                last_accuracy_m = COALESCE(?, last_accuracy_m),
                last_lat = ?,
                last_lon = ?,
                last_seen_at = ?
            WHERE device_id = ?
            """,
            (battery_pct, network_type, accuracy_m, float(latitude), float(longitude), rec_ts, device_id),
        )

        # Evaluate active geofences (global or same case)
        fences = conn.execute(
            "SELECT * FROM geofences WHERE active = 1 AND (case_id IS NULL OR case_id = ?)",
            (dev["case_id"],),
        ).fetchall()
        for gf in fences:
            dist_now = haversine_m(latitude, longitude, gf["center_lat"], gf["center_lon"])
            inside_now = dist_now <= gf["radius_m"]
            if prev_loc is None:
                if inside_now:
                    ev_type = "ENTER"
                else:
                    continue
            else:
                dist_prev = haversine_m(prev_loc["latitude"], prev_loc["longitude"], gf["center_lat"], gf["center_lon"])
                inside_prev = dist_prev <= gf["radius_m"]
                if not inside_prev and inside_now:
                    ev_type = "ENTER"
                elif inside_prev and not inside_now:
                    ev_type = "EXIT"
                else:
                    continue

            ev_cur = conn.execute(
                """
                INSERT INTO geofence_events
                    (geofence_id, device_id, case_id, event_type, latitude, longitude, distance_m, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (gf["geofence_id"], device_id, dev["case_id"], ev_type, float(latitude), float(longitude), round(dist_now, 2), rec_ts),
            )
            triggered_events.append(
                {
                    "event_id": ev_cur.lastrowid,
                    "geofence_id": gf["geofence_id"],
                    "geofence_name": gf["name"],
                    "event_type": ev_type,
                    "distance_m": round(dist_now, 2),
                    "recorded_at": rec_ts,
                }
            )

    return {
        "record_id": record_id,
        "device_id": device_id,
        "case_id": dev["case_id"],
        "latitude": float(latitude),
        "longitude": float(longitude),
        "accuracy_m": accuracy_m,
        "recorded_at": rec_ts,
        "geofence_events": triggered_events,
    }


def list_authorized_devices(case_id: Optional[str] = None, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    query = "SELECT * FROM authorized_devices WHERE 1=1"
    params: List[Any] = []
    if case_id:
        query += " AND case_id = ?"
        params.append(case_id)
    query += " ORDER BY created_at DESC"
    with db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [
        {
            "device_id": r["device_id"],
            "case_id": r["case_id"],
            "label": r["label"],
            "platform": r["platform"],
            "owner_label": r["owner_label"],
            "consent_granted": bool(r["consent_granted"]),
            "consent_statement": r["consent_statement"],
            "consent_timestamp": r["consent_timestamp"],
            "consent_revoked_at": r["consent_revoked_at"],
            "sharing_active": bool(r["sharing_active"]),
            "battery_pct": r["battery_pct"],
            "network_type": r["network_type"],
            "last_accuracy_m": r["last_accuracy_m"],
            "last_lat": r["last_lat"],
            "last_lon": r["last_lon"],
            "last_seen_at": r["last_seen_at"],
        }
        for r in rows
    ]


def get_location_history(
    device_id: Optional[str] = None,
    case_id: Optional[str] = None,
    start_ts: Optional[str] = None,
    end_ts: Optional[str] = None,
    limit: int = 500,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    query = "SELECT * FROM location_records WHERE 1=1"
    params: List[Any] = []
    if device_id:
        query += " AND device_id = ?"
        params.append(device_id)
    if case_id:
        query += " AND case_id = ?"
        params.append(case_id)
    if start_ts:
        query += " AND recorded_at >= ?"
        params.append(start_ts)
    if end_ts:
        query += " AND recorded_at <= ?"
        params.append(end_ts)
    query += " ORDER BY recorded_at ASC, record_id ASC LIMIT ?"
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def list_geofences(case_id: Optional[str] = None, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    query = "SELECT * FROM geofences WHERE 1=1"
    params: List[Any] = []
    if case_id:
        query += " AND case_id = ?"
        params.append(case_id)
    query += " ORDER BY created_at DESC"
    with db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def list_geofence_events(case_id: Optional[str] = None, device_id: Optional[str] = None, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    query = """
        SELECT e.*, g.name AS geofence_name
        FROM geofence_events e
        JOIN geofences g ON g.geofence_id = e.geofence_id
        WHERE 1=1
    """
    params: List[Any] = []
    if case_id:
        query += " AND e.case_id = ?"
        params.append(case_id)
    if device_id:
        query += " AND e.device_id = ?"
        params.append(device_id)
    query += " ORDER BY e.recorded_at ASC, e.event_id ASC"
    with db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def analyze_geospatial_track(
    records: List[Dict[str, Any]],
    cluster_radius_m: float = 250.0,
    min_cluster_points: int = 2,
    grid_step_deg: float = 0.005,
) -> Dict[str, Any]:
    """Compute distance travelled, speed stats, bounding box, DBSCAN clusters, and density bins."""
    if not records:
        return {
            "point_count": 0,
            "total_distance_m": 0.0,
            "total_distance_km": 0.0,
            "avg_speed_mps": 0.0,
            "max_speed_mps": 0.0,
            "centroid": None,
            "bounding_box": None,
            "clusters": [],
            "density_grid": [],
            "segments": [],
        }

    total_dist = 0.0
    max_speed = 0.0
    speeds: List[float] = []
    segments: List[Dict[str, Any]] = []

    def _parse_ts(ts: str) -> Optional[datetime]:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            return None

    for i in range(1, len(records)):
        a, b = records[i - 1], records[i]
        d = haversine_m(a["latitude"], a["longitude"], b["latitude"], b["longitude"])
        total_dist += d
        t1, t2 = _parse_ts(a["recorded_at"]), _parse_ts(b["recorded_at"])
        dt_s = (t2 - t1).total_seconds() if (t1 and t2) else 0.0
        calc_speed = (d / dt_s) if dt_s > 0 else (b.get("speed_mps") or 0.0)
        if calc_speed > 0:
            speeds.append(calc_speed)
            max_speed = max(max_speed, calc_speed)
        segments.append(
            {
                "from_ts": a["recorded_at"],
                "to_ts": b["recorded_at"],
                "distance_m": round(d, 2),
                "bearing_deg": round(bearing_deg(a["latitude"], a["longitude"], b["latitude"], b["longitude"]), 1),
                "speed_mps": round(calc_speed, 2),
            }
        )

    lats = [r["latitude"] for r in records]
    lons = [r["longitude"] for r in records]
    centroid = {"lat": round(sum(lats) / len(lats), 6), "lon": round(sum(lons) / len(lons), 6)}
    bbox = {
        "min_lat": round(min(lats), 6),
        "max_lat": round(max(lats), 6),
        "min_lon": round(min(lons), 6),
        "max_lon": round(max(lons), 6),
    }

    # Pure-Python DBSCAN spatial clustering
    n = len(records)
    visited = [False] * n
    cluster_id = [-1] * n
    cid = 0

    def _neighbors(idx: int) -> List[int]:
        lat0, lon0 = records[idx]["latitude"], records[idx]["longitude"]
        return [
            j for j in range(n)
            if haversine_m(lat0, lon0, records[j]["latitude"], records[j]["longitude"]) <= cluster_radius_m
        ]

    for i in range(n):
        if visited[i]:
            continue
        visited[i] = True
        nbrs = _neighbors(i)
        if len(nbrs) < min_cluster_points:
            continue
        cluster_id[i] = cid
        queue = list(nbrs)
        while queue:
            j = queue.pop(0)
            if not visited[j]:
                visited[j] = True
                jnbrs = _neighbors(j)
                if len(jnbrs) >= min_cluster_points:
                    queue.extend(jnbrs)
            if cluster_id[j] == -1:
                cluster_id[j] = cid
        cid += 1

    clusters_map: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for idx, c in enumerate(cluster_id):
        if c >= 0:
            clusters_map[c].append(records[idx])

    clusters: List[Dict[str, Any]] = []
    for c_idx, pts in sorted(clusters_map.items()):
        clat = sum(p["latitude"] for p in pts) / len(pts)
        clon = sum(p["longitude"] for p in pts) / len(pts)
        max_r = max(haversine_m(clat, clon, p["latitude"], p["longitude"]) for p in pts)
        clusters.append(
            {
                "cluster_id": f"CL-{c_idx + 1}",
                "point_count": len(pts),
                "center_lat": round(clat, 6),
                "center_lon": round(clon, 6),
                "radius_m": round(max_r, 1),
                "first_seen": pts[0]["recorded_at"],
                "last_seen": pts[-1]["recorded_at"],
            }
        )

    # Geographic density bins
    bins: Dict[Tuple[int, int], int] = defaultdict(int)
    for r in records:
        bi = int(math.floor(r["latitude"] / grid_step_deg))
        bj = int(math.floor(r["longitude"] / grid_step_deg))
        bins[(bi, bj)] += 1
    density_grid = [
        {
            "cell_lat": round((bi + 0.5) * grid_step_deg, 5),
            "cell_lon": round((bj + 0.5) * grid_step_deg, 5),
            "count": cnt,
        }
        for (bi, bj), cnt in sorted(bins.items(), key=lambda kv: kv[1], reverse=True)
    ]

    return {
        "point_count": len(records),
        "total_distance_m": round(total_dist, 2),
        "total_distance_km": round(total_dist / 1000.0, 3),
        "avg_speed_mps": round(sum(speeds) / len(speeds), 2) if speeds else 0.0,
        "max_speed_mps": round(max_speed, 2),
        "centroid": centroid,
        "bounding_box": bbox,
        "clusters": clusters,
        "density_grid": density_grid,
        "segments": segments,
    }
