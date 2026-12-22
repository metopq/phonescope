"""Explainable Analytical Engine for PhoneScope v2.0.1."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from .forensics import get_investigation, reconstruct_case_timeline, verify_evidence_integrity
from .geospatial import analyze_geospatial_track, get_location_history, list_geofence_events


def run_case_analytics(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Produce explainable cross-pillar intelligence analytics for an investigation case."""
    case = get_investigation(case_id, db_path=db_path)
    phones = case["phone_investigations"]
    devices = case["authorized_devices"]
    evidence = case["evidence_items"]
    locs = get_location_history(case_id=case_id, db_path=db_path)
    gf_events = list_geofence_events(case_id=case_id, db_path=db_path)
    timeline = reconstruct_case_timeline(case_id=case_id, db_path=db_path)

    # 1. Phone OSINT synthesis
    risk_scores = [p["risk_score"] for p in phones]
    conf_scores = [p["confidence_score"] for p in phones]
    carriers = Counter(
        ((p.get("result") or {}).get("metadata") or {}).get("carrier_original", "Unknown")
        for p in phones
    )
    countries = Counter(
        ((p.get("result") or {}).get("metadata") or {}).get("country_name", "Unknown")
        for p in phones
    )
    high_risk_phones = [p["e164"] for p in phones if p["risk_level"] == "HIGH"]

    # 2. Geospatial synthesis
    geo_stats = analyze_geospatial_track(locs)

    # 3. Evidence integrity check (non-mutating summary)
    verified_results = [
        verify_evidence_integrity(ev["evidence_id"], actor="analytics_engine", role="analyst", db_path=db_path)
        for ev in evidence
    ]
    all_evidence_intact = all(v["intact"] for v in verified_results) if verified_results else True

    # 4. Missing data & uncertainty disclosure
    uncertainties: List[str] = []
    if not phones:
        uncertainties.append("No phone numbers attached to this case yet.")
    if not devices:
        uncertainties.append("No authorized GPS sharing devices attached; live location telemetry unavailable.")
    elif not locs:
        uncertainties.append("Authorized devices registered, but zero GPS telemetry points have been synchronized.")
    if phones and all(
        not ((p.get("result") or {}).get("source_attribution") or {}).get("provider_supplied")
        for p in phones
    ):
        uncertainties.append("Phone carrier fields rely on offline pre-MNP numbering-plan allocations; live MNP/CNAM API not configured.")
    if not evidence:
        uncertainties.append("No digital evidence files have been vaulted yet.")

    # 5. Overall data confidence
    avg_phone_conf = round(sum(conf_scores) / len(conf_scores), 2) if conf_scores else 0.0
    overall_conf = round(
        min(
            1.0,
            (0.45 * avg_phone_conf)
            + (0.25 if locs else 0.0)
            + (0.20 if (evidence and all_evidence_intact) else 0.0)
            + (0.10 if gf_events else 0.0),
        ),
        2,
    )

    explanations: List[str] = [
        f"Evaluated {len(phones)} phone intelligence record(s): average risk {round(sum(risk_scores)/len(risk_scores), 1) if risk_scores else 0}/100, {len(high_risk_phones)} HIGH risk.",
        f"Analyzed {geo_stats['point_count']} authorized GPS point(s) spanning {geo_stats['total_distance_km']} km across {len(geo_stats['clusters'])} spatial cluster(s).",
        f"Detected {len(gf_events)} geofence transition event(s) (ENTER/EXIT) across authorized devices.",
        f"Verified SHA-256 integrity on {len(verified_results)} evidence item(s): {'ALL INTACT' if all_evidence_intact else 'INTEGRITY ANOMALY DETECTED'}.",
    ]

    return {
        "case_id": case_id,
        "title": case["title"],
        "overall_confidence": overall_conf,
        "phone_analytics": {
            "count": len(phones),
            "avg_risk_score": round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0.0,
            "max_risk_score": max(risk_scores) if risk_scores else 0,
            "high_risk_numbers": high_risk_phones,
            "carrier_distribution": dict(carriers),
            "country_distribution": dict(countries),
        },
        "geospatial_analytics": geo_stats,
        "geofence_summary": {
            "total_events": len(gf_events),
            "enter_count": sum(1 for e in gf_events if e["event_type"] == "ENTER"),
            "exit_count": sum(1 for e in gf_events if e["event_type"] == "EXIT"),
        },
        "evidence_integrity": {
            "total_items": len(verified_results),
            "all_intact": all_evidence_intact,
            "items": verified_results,
        },
        "timeline_event_count": len(timeline),
        "explanations": explanations,
        "uncertainties_and_limitations": uncertainties,
    }
