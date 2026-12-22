"""Upgraded Phone OSINT & Intelligence Engine extending phonescope.py (v2.0.1)."""

from __future__ import annotations

import json
import secrets
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure repo root is importable so we directly wrap existing phonescope.py
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import phonescope as legacy_ps  # noqa: E402

from .database import db_session
from .security import record_audit_event, utc_now_iso


def build_source_attribution(result: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Classify every intelligence field into verified, provider_supplied, inferred, or unavailable."""
    if not result.get("parsed"):
        return {
            "verified": {},
            "provider_supplied": {},
            "inferred": {},
            "unavailable": {
                "all_fields": "Input could not be parsed as a valid international or regional phone number."
            },
        }

    fmts = result["formats"]
    meta = result["metadata"]
    disp = result["disposable_check"]
    api_data = result.get("api_enrichment") or {}

    verified: Dict[str, Any] = {
        "e164_format": fmts["e164"],
        "is_valid_numbering_plan": result["is_valid"],
        "is_possible_length": result["is_possible"],
        "country_calling_code": meta["country_code"],
        "iso_region": meta["iso_region"],
        "country_name": meta["country_name"],
        "area_or_ndc_code": meta["area_code"],
        "subscriber_number": meta["subscriber_number"],
    }

    provider_supplied: Dict[str, Any] = {}
    if disp.get("checked") and "Unavailable" not in str(disp.get("source", "")):
        provider_supplied["disposable_burner_feed"] = {
            "is_disposable_burner": disp["is_disposable_burner"],
            "source": disp["source"],
        }

    twilio = api_data.get("twilio_lookup_v2")
    if isinstance(twilio, dict) and "error" not in twilio:
        provider_supplied["twilio_lookup_v2"] = twilio
    numverify = api_data.get("numverify")
    if isinstance(numverify, dict) and "error" not in numverify:
        provider_supplied["numverify"] = numverify
    abstract = api_data.get("abstractapi")
    if isinstance(abstract, dict) and "error" not in abstract:
        provider_supplied["abstractapi"] = abstract

    inferred: Dict[str, Any] = {
        "registered_city_or_circle_pre_mnp": meta["city_or_region"],
        "carrier_original_pre_mnp": meta["carrier_original"],
        "line_type_classification": meta["line_type"],
        "timezones": meta["timezones"],
        "fraud_risk_score": result["risk"]["score"],
        "fraud_risk_level": result["risk"]["level"],
        "fraud_risk_reasons": result["risk"]["reasons"],
    }

    unavailable: Dict[str, str] = {
        "live_gps_coordinates": "Unavailable from a phone number alone. Requires an explicitly authorized device sharing session.",
        "physical_home_address": "Unavailable from telecom numbering-plan metadata.",
    }
    if not (isinstance(twilio, dict) and twilio.get("caller_name")):
        unavailable["subscriber_identity_cnam"] = "Unavailable without an authorized CNAM API provider (e.g., Twilio Lookup v2)."
    if not (isinstance(twilio, dict) and twilio.get("carrier_live")):
        unavailable["live_mnp_portability_status"] = "Unavailable without an authorized live carrier portability API."

    return {
        "verified": verified,
        "provider_supplied": provider_supplied,
        "inferred": inferred,
        "unavailable": unavailable,
    }


def compute_confidence_assessment(result: Dict[str, Any], attribution: Dict[str, Any]) -> Dict[str, Any]:
    """Compute a transparent 0.0-1.0 data confidence score with itemized factors."""
    if not result.get("parsed"):
        return {
            "score": 0.0,
            "band": "NONE",
            "factors": ["Unparseable input — zero intelligence confidence."],
        }

    score = 0.0
    factors: List[str] = []

    if result.get("is_valid"):
        score += 0.35
        factors.append("+0.35 Valid ITU-T / libphonenumber numbering-plan structure (verified)")
    elif result.get("is_possible"):
        score += 0.15
        factors.append("+0.15 Possible length but failed strict region validity")

    meta = result["metadata"]
    if meta.get("country_name") and meta["country_name"] != "Unknown":
        score += 0.15
        factors.append(f"+0.15 Country identified ({meta['country_name']})")
    if meta.get("city_or_region") and meta["city_or_region"] != "Not mapped in numbering plan":
        score += 0.15
        factors.append(f"+0.15 Registered area/circle mapped ({meta['city_or_region']})")
    if meta.get("carrier_original") and "Unknown" not in meta["carrier_original"]:
        score += 0.10
        factors.append(f"+0.10 Original carrier block identified ({meta['carrier_original']})")

    prov = attribution.get("provider_supplied") or {}
    if "disposable_burner_feed" in prov:
        score += 0.10
        factors.append("+0.10 Checked against live/cached Castle disposable SMS threat feed")
    if any(k in prov for k in ("twilio_lookup_v2", "numverify", "abstractapi")):
        score += 0.15
        factors.append("+0.15 Enriched by live authorized telecom API provider")
    else:
        factors.append("+0.00 Live MNP/CNAM API not configured (carrier reflects pre-MNP allocation)")

    score = round(min(1.0, score), 2)
    band = "HIGH" if score >= 0.75 else ("MEDIUM" if score >= 0.45 else "LOW")
    return {"score": score, "band": band, "factors": factors}


def compare_carrier_portability(result: Dict[str, Any]) -> Dict[str, Any]:
    """Compare offline pre-MNP carrier allocation against any live provider-supplied carrier."""
    if not result.get("parsed"):
        return {"status": "UNAVAILABLE", "reason": "Number not parsed."}

    orig = result["metadata"].get("carrier_original") or "Unknown"
    api_data = result.get("api_enrichment") or {}
    live_carrier = None
    provider_used = None

    twilio = api_data.get("twilio_lookup_v2")
    if isinstance(twilio, dict) and twilio.get("carrier_live"):
        live_carrier = twilio["carrier_live"]
        provider_used = "twilio_lookup_v2"
    elif isinstance(api_data.get("numverify"), dict) and api_data["numverify"].get("carrier"):
        live_carrier = api_data["numverify"]["carrier"]
        provider_used = "numverify"
    elif isinstance(api_data.get("abstractapi"), dict) and api_data["abstractapi"].get("carrier"):
        live_carrier = api_data["abstractapi"]["carrier"]
        provider_used = "abstractapi"

    if not live_carrier:
        return {
            "status": "PRE_MNP_ONLY",
            "original_carrier_inferred": orig,
            "live_carrier_provider_supplied": None,
            "provider_used": None,
            "porting_detected": None,
            "note": "No live carrier portability API configured; carrier reflects original numbering-plan allocation.",
        }

    ported = orig.lower() not in live_carrier.lower() and live_carrier.lower() not in orig.lower()
    return {
        "status": "PORTED_LIKELY" if ported else "MATCHED_ORIGINAL",
        "original_carrier_inferred": orig,
        "live_carrier_provider_supplied": live_carrier,
        "provider_used": provider_used,
        "porting_detected": ported,
        "note": "Carrier mismatch between original numbering block and live provider suggests MNP porting." if ported else "Live provider matches original numbering-plan carrier.",
    }


def investigate_phone_number(
    raw_input: str,
    default_region: Optional[str] = None,
    include_dorks: bool = True,
    include_variants: bool = True,
    check_disposable: bool = True,
    use_apis: bool = False,
    case_id: Optional[str] = None,
    notes: str = "",
    actor: str = "cli",
    role: str = "investigator",
    persist: bool = True,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run full PhoneScope v2.0.1 phone intelligence with attribution, confidence, and optional persistence."""
    base = legacy_ps.analyze_number(
        raw_input=raw_input,
        default_region=default_region,
        include_dorks=include_dorks,
        include_variants=include_variants,
        check_disposable=check_disposable,
        use_apis=use_apis,
    )
    attribution = build_source_attribution(base)
    confidence = compute_confidence_assessment(base, attribution)
    carrier_comparison = compare_carrier_portability(base)

    enriched = dict(base)
    enriched["source_attribution"] = attribution
    enriched["confidence"] = confidence
    enriched["carrier_comparison"] = carrier_comparison
    enriched["data_freshness"] = {
        "analyzed_at_utc": base.get("timestamp_utc") or utc_now_iso(),
        "numbering_plan_source": "offline_libphonenumber_and_trai_2554",
        "disposable_feed_status": (base.get("disposable_check") or {}).get("source", "Not checked"),
        "live_api_used": bool(use_apis),
    }
    enriched["attribution_limitations"] = list(attribution.get("unavailable", {}).values())
    enriched["case_id"] = case_id
    enriched["notes"] = notes

    lookup_id = f"PH-{secrets.token_hex(4).upper()}"
    enriched["lookup_id"] = lookup_id

    if persist:
        e164 = (base.get("formats") or {}).get("e164") or raw_input.strip()
        risk = base.get("risk") or {"score": 0, "level": "UNKNOWN"}
        now = utc_now_iso()
        with db_session(db_path) as conn:
            conn.execute(
                """
                INSERT INTO phone_investigations
                    (lookup_id, case_id, e164, raw_input, result_json, attribution_json,
                     confidence_score, risk_score, risk_level, notes, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lookup_id,
                    case_id,
                    e164,
                    raw_input.strip(),
                    json.dumps(enriched, ensure_ascii=False),
                    json.dumps(attribution, ensure_ascii=False),
                    confidence["score"],
                    int(risk.get("score", 0)),
                    str(risk.get("level", "UNKNOWN")),
                    notes,
                    actor,
                    now,
                ),
            )
        record_audit_event(
            actor=actor,
            role=role,
            action="PHONE_INVESTIGATION",
            resource_type="phone_investigation",
            resource_id=lookup_id,
            details={"e164": e164, "case_id": case_id, "risk_score": risk.get("score", 0)},
            db_path=db_path,
        )

    return enriched


def compare_phone_numbers(
    raw_numbers: List[str],
    default_region: Optional[str] = None,
    check_disposable: bool = True,
    use_apis: bool = False,
) -> Dict[str, Any]:
    """Compare multiple phone numbers for shared countries, carriers, area codes, and risk spread."""
    records = [
        investigate_phone_number(
            n,
            default_region=default_region,
            include_dorks=False,
            include_variants=False,
            check_disposable=check_disposable,
            use_apis=use_apis,
            persist=False,
        )
        for n in raw_numbers
        if n and n.strip()
    ]
    parsed = [r for r in records if r.get("parsed")]
    countries = Counter(r["metadata"]["country_name"] for r in parsed)
    carriers = Counter(r["metadata"]["carrier_original"] for r in parsed)
    line_types = Counter(r["metadata"]["line_type"] for r in parsed)
    area_codes = Counter(r["metadata"]["area_code"] for r in parsed if r["metadata"].get("area_code"))
    risk_scores = [r["risk"]["score"] for r in parsed]

    shared_countries = [k for k, v in countries.items() if v > 1]
    shared_carriers = [k for k, v in carriers.items() if v > 1 and "Unknown" not in k]
    shared_areas = [k for k, v in area_codes.items() if v > 1]

    return {
        "total_submitted": len(raw_numbers),
        "parsed_count": len(parsed),
        "invalid_count": len(records) - len(parsed),
        "country_distribution": dict(countries),
        "carrier_distribution": dict(carriers),
        "line_type_distribution": dict(line_types),
        "shared_attributes": {
            "countries": shared_countries,
            "carriers": shared_carriers,
            "area_codes": shared_areas,
        },
        "risk_summary": {
            "min_score": min(risk_scores) if risk_scores else None,
            "max_score": max(risk_scores) if risk_scores else None,
            "avg_score": round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else None,
            "high_risk_count": sum(1 for r in parsed if r["risk"]["level"] == "HIGH"),
        },
        "records": records,
    }


def list_phone_investigations(
    case_id: Optional[str] = None,
    e164_filter: Optional[str] = None,
    limit: int = 50,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    query = "SELECT * FROM phone_investigations WHERE 1=1"
    params: List[Any] = []
    if case_id:
        query += " AND case_id = ?"
        params.append(case_id)
    if e164_filter:
        query += " AND e164 LIKE ?"
        params.append(f"%{e164_filter}%")
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "lookup_id": r["lookup_id"],
                "case_id": r["case_id"],
                "e164": r["e164"],
                "raw_input": r["raw_input"],
                "confidence_score": r["confidence_score"],
                "risk_score": r["risk_score"],
                "risk_level": r["risk_level"],
                "notes": r["notes"],
                "created_by": r["created_by"],
                "created_at": r["created_at"],
                "result": json.loads(r["result_json"]),
            }
        )
    return out


def update_phone_investigation_notes(
    lookup_id: str,
    notes: str,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> bool:
    with db_session(db_path) as conn:
        cur = conn.execute("UPDATE phone_investigations SET notes = ? WHERE lookup_id = ?", (notes, lookup_id))
        updated = cur.rowcount > 0
    if updated:
        record_audit_event(
            actor=actor,
            role=role,
            action="PHONE_NOTES_UPDATED",
            resource_type="phone_investigation",
            resource_id=lookup_id,
            details={"notes_length": len(notes)},
            db_path=db_path,
        )
    return updated
