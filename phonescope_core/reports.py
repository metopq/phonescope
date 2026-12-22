"""Multi-format Digital Forensics Report Generator (PDF, HTML, JSON, CSV, TXT) for PhoneScope v2.0.1."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .analytics import run_case_analytics
from .forensics import get_investigation, reconstruct_case_timeline
from .geospatial import get_location_history, list_geofence_events
from .security import record_audit_event, utc_now_iso

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


TECHNICAL_LIMITATIONS = [
    "Telecom numbering-plan metadata (country, area code, city/circle, original carrier) reflects pre-MNP allocation unless enriched via an authorized live carrier API.",
    "Phone numbers alone cannot reveal live GPS coordinates or a subscriber's physical address.",
    "Real-time location records in this report originate strictly from explicitly consented, authorized devices and terminate immediately upon user revocation.",
    "Risk scores and spatial clusters are analytical interpretations intended to assist qualified investigators and do not constitute standalone legal proof.",
]


def build_forensic_dossier_payload(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    case = get_investigation(case_id, db_path=db_path)
    analytics = run_case_analytics(case_id, db_path=db_path)
    locations = get_location_history(case_id=case_id, db_path=db_path)
    geofence_events = list_geofence_events(case_id=case_id, db_path=db_path)
    timeline = reconstruct_case_timeline(case_id=case_id, db_path=db_path)

    return {
        "platform": f"PhoneScope v{__version__}",
        "generated_at_utc": utc_now_iso(),
        "investigation": {
            "case_id": case["case_id"],
            "title": case["title"],
            "classification": case["classification"],
            "status": case["status"],
            "lead_investigator": case["lead_investigator"],
            "summary": case["summary"],
            "created_at": case["created_at"],
            "updated_at": case["updated_at"],
        },
        "verified_facts": {
            "phone_numbers": [
                {
                    "lookup_id": p["lookup_id"],
                    "e164": p["e164"],
                    "verified_fields": ((p.get("result") or {}).get("source_attribution") or {}).get("verified", {}),
                    "provider_supplied": ((p.get("result") or {}).get("source_attribution") or {}).get("provider_supplied", {}),
                }
                for p in case["phone_investigations"]
            ],
            "authorized_devices": case["authorized_devices"],
            "authorized_location_records": locations,
            "evidence_items": [
                {
                    "evidence_id": e["evidence_id"],
                    "title": e["title"],
                    "evidence_type": e["evidence_type"],
                    "source": e["source"],
                    "methodology": e["methodology"],
                    "sha256_hash": e["sha256_hash"],
                    "byte_size": e["byte_size"],
                    "collected_at": e["collected_at"],
                    "last_verified_at": e["last_verified_at"],
                }
                for e in case["evidence_items"]
            ],
        },
        "analytical_interpretations": {
            "overall_confidence": analytics["overall_confidence"],
            "phone_risk_and_inferred": [
                {
                    "lookup_id": p["lookup_id"],
                    "e164": p["e164"],
                    "risk_score": p["risk_score"],
                    "risk_level": p["risk_level"],
                    "confidence_score": p["confidence_score"],
                    "inferred_fields": ((p.get("result") or {}).get("source_attribution") or {}).get("inferred", {}),
                    "unavailable_fields": ((p.get("result") or {}).get("source_attribution") or {}).get("unavailable", {}),
                }
                for p in case["phone_investigations"]
            ],
            "geospatial_analytics": analytics["geospatial_analytics"],
            "geofence_events": geofence_events,
            "explanations": analytics["explanations"],
            "uncertainties": analytics["uncertainties_and_limitations"],
            "investigator_notes": case["notes"],
        },
        "timeline_reconstruction": timeline,
        "collection_methodology": "Offline ITU-T/libphonenumber + TRAI telecom numbering intelligence, optional authorized carrier APIs, explicitly consented GPS synchronization, and SHA-256 read-only evidence vaulting.",
        "technical_limitations": TECHNICAL_LIMITATIONS,
    }


def render_forensic_html(payload: Dict[str, Any]) -> str:
    inv = payload["investigation"]
    vf = payload["verified_facts"]
    ai = payload["analytical_interpretations"]
    tl = payload["timeline_reconstruction"]

    phone_rows = "".join(
        f"<tr><td>{html.escape(p['e164'])}</td><td>{html.escape(str(p['verified_fields'].get('country_name', 'N/A')))}</td>"
        f"<td>{html.escape(str(p['verified_fields'].get('iso_region', 'N/A')))}</td>"
        f"<td>{html.escape(str(p['verified_fields'].get('is_valid_numbering_plan', '')))}</td></tr>"
        for p in vf["phone_numbers"]
    ) or "<tr><td colspan='4'>No phone intelligence records attached.</td></tr>"

    risk_rows = "".join(
        f"<tr><td>{html.escape(p['e164'])}</td><td><strong>{p['risk_score']}/100 ({html.escape(p['risk_level'])})</strong></td>"
        f"<td>{p['confidence_score']:.2f}</td><td>{html.escape(str(p['inferred_fields'].get('carrier_original_pre_mnp', 'N/A')))}</td>"
        f"<td>{html.escape(str(p['inferred_fields'].get('registered_city_or_circle_pre_mnp', 'N/A')))}</td></tr>"
        for p in ai["phone_risk_and_inferred"]
    ) or "<tr><td colspan='5'>No analytical phone assessments available.</td></tr>"

    ev_rows = "".join(
        f"<tr><td>{html.escape(e['evidence_id'])}</td><td>{html.escape(e['title'])}</td><td>{html.escape(e['source'])}</td>"
        f"<td><code>{html.escape(e['sha256_hash'])}</code></td><td>{e['byte_size']} B</td></tr>"
        for e in vf["evidence_items"]
    ) or "<tr><td colspan='5'>No evidence items vaulted.</td></tr>"

    tl_rows = "".join(
        f"<tr><td>{html.escape(e['timestamp'])}</td><td>{html.escape(e['event_type'])}</td>"
        f"<td>{html.escape(e['fact_class'])}</td><td>{html.escape(e['title'])}</td><td>{html.escape(e['summary'])}</td></tr>"
        for e in tl
    ) or "<tr><td colspan='5'>No timeline events recorded.</td></tr>"

    lim_li = "".join(f"<li>{html.escape(x)}</li>" for x in payload["technical_limitations"])
    exp_li = "".join(f"<li>{html.escape(x)}</li>" for x in ai["explanations"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PhoneScope Forensic Report — {html.escape(inv['case_id'])}</title>
<style>
  body {{ margin:0; padding:28px; background:#0b0f17; color:#e5ecf6; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.5; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  .hdr {{ border-bottom:2px solid #1f6feb; padding-bottom:14px; margin-bottom:20px; display:flex; justify-content:space-between; flex-wrap:wrap; }}
  h1 {{ margin:0; color:#58a6ff; font-size:1.55rem; }}
  h2 {{ color:#79c0ff; font-size:1.1rem; margin-top:24px; border-left:4px solid #1f6feb; padding-left:10px; }}
  .badge {{ display:inline-block; padding:3px 10px; border-radius:999px; background:#1f2937; border:1px solid #374151; font-size:.8rem; }}
  .box {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px; margin:12px 0; }}
  table {{ width:100%; border-collapse:collapse; margin:10px 0; font-size:.86rem; }}
  th, td {{ border:1px solid #1f2937; padding:8px; text-align:left; vertical-align:top; }}
  th {{ background:#161f30; color:#93c5fd; }}
  code {{ font-family:ui-monospace,Consolas,monospace; font-size:.78rem; color:#34d399; word-break:break-all; }}
  .warn {{ border-left:4px solid #f59e0b; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>PhoneScope v{__version__} &mdash; Digital Forensics &amp; Intelligence Report</h1>
      <div>Case ID: <strong>{html.escape(inv['case_id'])}</strong> &middot; {html.escape(inv['title'])}</div>
    </div>
    <div>
      <span class="badge">{html.escape(inv['classification'])}</span>
      <span class="badge">Status: {html.escape(inv['status'])}</span>
      <span class="badge">Confidence: {ai['overall_confidence']:.2f}</span>
    </div>
  </div>
  <div class="box">
    <strong>Lead Investigator:</strong> {html.escape(inv['lead_investigator'])} &middot;
    <strong>Generated (UTC):</strong> {html.escape(payload['generated_at_utc'])}<br>
    <strong>Overview:</strong> {html.escape(inv['summary'] or 'N/A')}
  </div>

  <h2>Section 1: Verified Facts &amp; Cryptographic Evidence</h2>
  <table>
    <thead><tr><th>E.164 Number</th><th>Country</th><th>ISO</th><th>Valid Plan</th></tr></thead>
    <tbody>{phone_rows}</tbody>
  </table>
  <table>
    <thead><tr><th>Evidence ID</th><th>Title</th><th>Source</th><th>SHA-256 Hash</th><th>Size</th></tr></thead>
    <tbody>{ev_rows}</tbody>
  </table>

  <h2>Section 2: Analytical Interpretations (Non-Verified / Inferred)</h2>
  <div class="box"><ul>{exp_li}</ul></div>
  <table>
    <thead><tr><th>Number</th><th>Risk Assessment</th><th>Confidence</th><th>Inferred Carrier (Pre-MNP)</th><th>Registered Area / Circle</th></tr></thead>
    <tbody>{risk_rows}</tbody>
  </table>
  <div class="box">
    <strong>Authorized Geospatial Summary:</strong>
    Points: {ai['geospatial_analytics']['point_count']} &middot;
    Distance: {ai['geospatial_analytics']['total_distance_km']} km &middot;
    Clusters: {len(ai['geospatial_analytics']['clusters'])} &middot;
    Geofence Events: {len(ai['geofence_events'])}
  </div>

  <h2>Section 3: Unified Chronological Timeline Reconstruction</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Type</th><th>Classification</th><th>Event</th><th>Details</th></tr></thead>
    <tbody>{tl_rows}</tbody>
  </table>

  <h2>Section 4: Methodology &amp; Technical Limitations</h2>
  <div class="box warn">
    <p><strong>Collection Methodology:</strong> {html.escape(payload['collection_methodology'])}</p>
    <ul>{lim_li}</ul>
  </div>
</div>
</body>
</html>
"""


def render_forensic_txt(payload: Dict[str, Any]) -> str:
    inv = payload["investigation"]
    vf = payload["verified_facts"]
    ai = payload["analytical_interpretations"]
    lines = [
        f"PHONESCOPE v{__version__} DIGITAL FORENSICS REPORT",
        "=" * 72,
        f"Case ID            : {inv['case_id']}",
        f"Title              : {inv['title']}",
        f"Classification     : {inv['classification']} | Status: {inv['status']}",
        f"Lead Investigator  : {inv['lead_investigator']}",
        f"Generated (UTC)    : {payload['generated_at_utc']}",
        f"Overall Confidence : {ai['overall_confidence']:.2f}",
        "",
        "[1. VERIFIED FACTS — PHONE NUMBERS & EVIDENCE SHA-256]",
    ]
    for p in vf["phone_numbers"]:
        lines.append(f"  - {p['e164']} | Country: {p['verified_fields'].get('country_name')} | Valid: {p['verified_fields'].get('is_valid_numbering_plan')}")
    for e in vf["evidence_items"]:
        lines.append(f"  - Evidence {e['evidence_id']}: {e['title']} | SHA-256: {e['sha256_hash']}")
    lines.append("")
    lines.append("[2. ANALYTICAL INTERPRETATIONS — RISK, CARRIER & GEOSPATIAL]")
    for x in ai["explanations"]:
        lines.append(f"  * {x}")
    lines.append("")
    lines.append("[3. TIMELINE RECONSTRUCTION]")
    for t in payload["timeline_reconstruction"]:
        lines.append(f"  {t['timestamp']} | {t['event_type']:20} | {t['title']} — {t['summary']}")
    lines.append("")
    lines.append("[4. TECHNICAL LIMITATIONS]")
    for lim in payload["technical_limitations"]:
        lines.append(f"  - {lim}")
    return "\n".join(lines) + "\n"


def render_forensic_csv(payload: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=["case_id", "timestamp", "event_type", "fact_class", "source", "ref_id", "title", "summary"],
    )
    writer.writeheader()
    cid = payload["investigation"]["case_id"]
    for ev in payload["timeline_reconstruction"]:
        writer.writerow(
            {
                "case_id": cid,
                "timestamp": ev["timestamp"],
                "event_type": ev["event_type"],
                "fact_class": ev["fact_class"],
                "source": ev["source"],
                "ref_id": ev["ref_id"],
                "title": ev["title"],
                "summary": ev["summary"],
            }
        )
    return buf.getvalue()


def render_forensic_pdf_bytes(payload: Dict[str, Any]) -> bytes:
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError("ReportLab is required for PDF generation. Install with: pip install reportlab")

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=0.65 * inch, rightMargin=0.65 * inch, topMargin=0.65 * inch, bottomMargin=0.65 * inch)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("PSTitle", parent=styles["Title"], fontSize=16, textColor=colors.HexColor("#0f172a"), spaceAfter=6)
    h2_style = ParagraphStyle("PSH2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#1d4ed8"), spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("PSBody", parent=styles["Normal"], fontSize=9, leading=13)
    mono = ParagraphStyle("PSMono", parent=styles["Normal"], fontName="Courier", fontSize=7.5, leading=10)

    inv = payload["investigation"]
    vf = payload["verified_facts"]
    ai = payload["analytical_interpretations"]
    story: List[Any] = [
        Paragraph(f"PhoneScope v{__version__} — Digital Forensics &amp; Intelligence Report", title_style),
        Paragraph(
            f"<b>Case ID:</b> {html.escape(inv['case_id'])} &nbsp;|&nbsp; "
            f"<b>Classification:</b> {html.escape(inv['classification'])} &nbsp;|&nbsp; "
            f"<b>Lead:</b> {html.escape(inv['lead_investigator'])} &nbsp;|&nbsp; "
            f"<b>Generated:</b> {html.escape(payload['generated_at_utc'])}",
            body,
        ),
        Spacer(1, 6),
        Paragraph(f"<b>Investigation Overview:</b> {html.escape(inv['summary'] or inv['title'])}", body),
        Paragraph("1. Verified Facts &amp; Cryptographic Evidence", h2_style),
    ]

    ev_table_data = [["Evidence ID", "Title", "Source", "SHA-256 Digest"]]
    for e in vf["evidence_items"]:
        ev_table_data.append([e["evidence_id"], e["title"][:28], e["source"][:22], Paragraph(e["sha256_hash"], mono)])
    if len(ev_table_data) == 1:
        ev_table_data.append(["-", "No evidence vaulted", "-", "-"])
    t_ev = Table(ev_table_data, colWidths=[1.0 * inch, 1.8 * inch, 1.5 * inch, 2.9 * inch])
    t_ev.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(t_ev)

    story.append(Paragraph("2. Analytical Interpretations (Inferred / Non-Verified)", h2_style))
    for exp in ai["explanations"]:
        story.append(Paragraph(f"&bull; {html.escape(exp)}", body))
    story.append(Spacer(1, 4))

    ph_data = [["E.164", "Risk", "Conf.", "Inferred Carrier (Pre-MNP)", "Registered Area"]]
    for p in ai["phone_risk_and_inferred"]:
        ph_data.append([
            p["e164"],
            f"{p['risk_score']}/100 ({p['risk_level']})",
            f"{p['confidence_score']:.2f}",
            str(p["inferred_fields"].get("carrier_original_pre_mnp", "N/A"))[:22],
            str(p["inferred_fields"].get("registered_city_or_circle_pre_mnp", "N/A"))[:28],
        ])
    if len(ph_data) == 1:
        ph_data.append(["-", "-", "-", "No phone records", "-"])
    t_ph = Table(ph_data, colWidths=[1.3 * inch, 1.1 * inch, 0.55 * inch, 1.85 * inch, 2.4 * inch])
    t_ph.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ]
        )
    )
    story.append(t_ph)

    story.append(Paragraph("3. Unified Timeline Reconstruction (Top 25 Events)", h2_style))
    tl_data = [["Timestamp (UTC)", "Type", "Event / Summary"]]
    for ev in payload["timeline_reconstruction"][:25]:
        tl_data.append([ev["timestamp"], ev["event_type"], Paragraph(f"<b>{html.escape(ev['title'])}</b> — {html.escape(ev['summary'])}", body)])
    if len(tl_data) == 1:
        tl_data.append(["-", "-", "No timeline events recorded"])
    t_tl = Table(tl_data, colWidths=[1.4 * inch, 1.45 * inch, 4.35 * inch])
    t_tl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(t_tl)

    story.append(Paragraph("4. Collection Methodology &amp; Technical Limitations", h2_style))
    story.append(Paragraph(html.escape(payload["collection_methodology"]), body))
    for lim in payload["technical_limitations"]:
        story.append(Paragraph(f"&bull; {html.escape(lim)}", body))

    doc.build(story)
    return buf.getvalue()


def generate_case_report(
    case_id: str,
    fmt: str,
    out_dir: Optional[Path] = None,
    actor: str = "investigator",
    role: str = "investigator",
    db_path: Optional[Path] = None,
) -> Tuple[bytes, str, str, Optional[Path]]:
    """Generate forensic report in pdf, html, json, csv, or txt; returns (bytes, media_type, filename, saved_path)."""
    fmt = fmt.lower().strip()
    if fmt not in {"pdf", "html", "json", "csv", "txt"}:
        raise ValueError(f"Unsupported report format '{fmt}'. Choose from pdf, html, json, csv, txt.")

    payload = build_forensic_dossier_payload(case_id, db_path=db_path)
    filename = f"phonescope_forensic_{case_id}.{fmt}"

    if fmt == "pdf":
        raw = render_forensic_pdf_bytes(payload)
        mime = "application/pdf"
    elif fmt == "html":
        raw = render_forensic_html(payload).encode("utf-8")
        mime = "text/html; charset=utf-8"
    elif fmt == "json":
        raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        mime = "application/json"
    elif fmt == "csv":
        raw = render_forensic_csv(payload).encode("utf-8")
        mime = "text/csv; charset=utf-8"
    else:
        raw = render_forensic_txt(payload).encode("utf-8")
        mime = "text/plain; charset=utf-8"

    saved_path: Optional[Path] = None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        saved_path = out_dir / filename
        saved_path.write_bytes(raw)

    record_audit_event(
        actor=actor,
        role=role,
        action="FORENSIC_REPORT_GENERATED",
        resource_type="investigation",
        resource_id=case_id,
        details={"format": fmt, "bytes": len(raw)},
        db_path=db_path,
    )
    return raw, mime, filename, saved_path
