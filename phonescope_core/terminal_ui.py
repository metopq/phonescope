"""Interactive 15-module Terminal UI for PhoneScope v2.0.1 (Termux & Windows)."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import __version__


def _has_module(name: str) -> bool:
    try:
        importlib.import_module(name)
        return True
    except ImportError:
        return False


class _UI:
    def __init__(self, use_color: bool = True) -> None:
        self.use_color = use_color

    def c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.use_color else text

    def cyan(self, t: str) -> str: return self.c("96", t)
    def green(self, t: str) -> str: return self.c("92", t)
    def yellow(self, t: str) -> str: return self.c("93", t)
    def red(self, t: str) -> str: return self.c("91", t)
    def bold(self, t: str) -> str: return self.c("1", t)
    def dim(self, t: str) -> str: return self.c("2", t)

    def ask(self, prompt: str, default: str = "") -> str:
        val = input(prompt).strip()
        return val if val else default

    def table(self, headers: List[str], rows: List[List[Any]]) -> None:
        widths = [len(str(h)) for h in headers]
        str_rows = [[str(cell) for cell in r] for r in rows]
        for r in str_rows:
            for i, cell in enumerate(r):
                if i < len(widths):
                    widths[i] = max(widths[i], min(len(cell), 48))
        fmt_row = lambda r: " | ".join(str(r[i])[:48].ljust(widths[i]) for i in range(len(headers)))
        sep = "-+-".join("-" * w for w in widths)
        print("  " + self.bold(fmt_row(headers)))
        print("  " + self.dim(sep))
        for r in str_rows:
            print("  " + fmt_row(r))


def _print_enriched_intel(ui: _UI, res: Dict[str, Any], ps_mod: Any) -> None:
    ps_mod.print_result(res)
    if not res.get("parsed"):
        return
    conf = res.get("confidence") or {}
    comp = res.get("carrier_comparison") or {}
    attr = res.get("source_attribution") or {}
    print(ui.bold("[ Confidence & Source Attribution ]"))
    print(f"  Confidence    : {int(conf.get('score', 0) * 100)}% ({conf.get('band', 'N/A')})")
    print(f"  Portability   : {comp.get('status', 'N/A')} — {comp.get('note', '')}")
    print(f"  Verified      : {', '.join((attr.get('verified') or {}).keys())}")
    prov = list((attr.get('provider_supplied') or {}).keys())
    print(f"  Provider Data : {', '.join(prov) if prov else 'None (offline numbering-plan mode)'}")
    print(f"  Unavailable   : {', '.join((attr.get('unavailable') or {}).keys())}")
    print(ui.cyan("=" * 66))


def _offer_export(ui: _UI, results: List[Dict[str, Any]], ps_mod: Any) -> None:
    ans = ui.ask("Export report? (html/json/csv/txt/pdf/all or Enter to skip): ").lower()
    if ans in {"html", "json", "csv", "txt", "pdf", "all"}:
        out_dir = Path(ui.ask("Output directory [reports]: ", "reports"))
        saved = ps_mod.export_reports(results, ans, out_dir)
        for f in saved:
            print(ui.green(f"[+] Saved: {f}"))


def run_interactive_menu(
    ps_mod: Any,
    db_path: Optional[Path] = None,
    offline_default: bool = False,
    use_color: bool = True,
) -> None:
    """Run the 15-option interactive terminal interface for Termux and Windows."""
    from .analytics import run_case_analytics
    from .api_providers import list_providers_status, save_provider_config
    from .diagnostics import print_diagnostics_report, run_diagnostics
    from .forensics import (
        add_investigation_note,
        create_investigation,
        get_evidence_item,
        get_investigation,
        ingest_evidence_file,
        list_evidence_items,
        list_investigations,
        reconstruct_case_timeline,
        verify_evidence_integrity,
    )
    from .geospatial import (
        analyze_geospatial_track,
        bearing_deg,
        convert_coordinates,
        create_geofence,
        get_location_history,
        haversine_m,
        list_authorized_devices,
        list_geofence_events,
        list_geofences,
        register_authorized_device,
        revoke_device_sharing,
    )
    from .phone_intel import compare_phone_numbers, investigate_phone_number, list_phone_investigations
    from .reports import REPORTLAB_AVAILABLE, generate_case_report
    from .security import ensure_default_admin, set_user_password, verify_audit_chain
    from .termux_location import (
        check_termux_api_availability,
        get_termux_self_location,
        record_termux_self_location,
    )

    ui = _UI(use_color=use_color)
    offline_mode = offline_default
    ensure_default_admin(db_path=db_path)

    print(ui.cyan(ps_mod.BANNER))
    print(ui.dim("  240+ Countries | 2,554 TRAI India Circles | Forensics & GeoIntel | Termux & Windows\n"))

    while True:
        tapi = check_termux_api_availability()
        pdf_tag = "" if REPORTLAB_AVAILABLE else ui.dim(" [PDF needs reportlab]")
        gps_tag = ui.green(" [Termux:API Ready]") if tapi["available"] else ui.dim(" [Termux:API N/A]")
        mode_tag = ui.yellow("OFFLINE") if offline_mode else ui.green("ONLINE")

        print(ui.bold(f"Main Menu (Mode: {mode_tag})"))
        print("  [1]  Phone Number Intelligence")
        print("  [2]  Advanced Number Analysis (Compare, Portability & Variants)")
        print("  [3]  Indian Telecom Intelligence (2,554 TRAI Circles)")
        print("  [4]  Bulk Number Analysis (File / Log Extraction)")
        print("  [5]  Fraud Risk Assessment & Burner Check")
        print("  [6]  OSINT Search (Dorks, Messaging & Area Maps)")
        print("  [7]  Investigation Cases & Notes")
        print("  [8]  Geospatial Intelligence (Coords, Distance, DBSCAN & Geofences)")
        print("  [9]  Digital Forensics (Timeline, Analytics & Audit Chain)")
        print("  [10] Evidence Management (SHA-256 Vault & Chain of Custody)")
        print(f"  [11] Reports and Exports{pdf_tag}")
        print(f"  [12] Location Sharing (Explicit Consent){gps_tag}")
        print("  [13] Settings and API Configuration")
        print("  [14] System Diagnostics (PASS/FAIL)")
        print("  [15] Help and Documentation")
        print("  [0]  Exit")

        try:
            choice = input(ui.cyan("\nphonescope > ")).strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting PhoneScope.")
            return

        try:
            if choice == "0":
                print("Goodbye!")
                return

            elif choice == "1":
                num = ui.ask("Phone number (e.g. +16502530000 or +919864012345): ")
                reg = ui.ask("Optional ISO-2 region (Enter to auto-detect): ") or None
                cid = ui.ask("Optional Case ID to attach (Enter to skip): ") or None
                res = investigate_phone_number(
                    raw_input=num,
                    default_region=reg,
                    include_dorks=True,
                    include_variants=True,
                    check_disposable=not offline_mode,
                    use_apis=not offline_mode,
                    case_id=cid,
                    persist=True,
                    db_path=db_path,
                )
                _print_enriched_intel(ui, res, ps_mod)
                _offer_export(ui, [res], ps_mod)

            elif choice == "2":
                print("  [a] Multi-number comparison  [b] Carrier portability & format variants")
                sub = ui.ask("Choose (a/b): ", "a").lower()
                if sub == "a":
                    raw = ui.ask("Enter numbers separated by commas: ")
                    nums = [x.strip() for x in raw.split(",") if x.strip()]
                    if len(nums) < 2:
                        print(ui.red("[!] Enter at least 2 numbers."))
                        continue
                    cmp_res = compare_phone_numbers(nums, check_disposable=not offline_mode, use_apis=not offline_mode)
                    rows = []
                    for r in cmp_res["records"]:
                        fmts = r.get("formats") or {}
                        meta = r.get("metadata") or {}
                        risk = r.get("risk") or {}
                        conf = r.get("confidence") or {}
                        rows.append([
                            fmts.get("e164", r.get("input")),
                            meta.get("country_name", "Unknown"),
                            meta.get("carrier_original", "Unknown"),
                            f"{risk.get('score', 0)} ({risk.get('level', 'N/A')})",
                            f"{int(conf.get('score', 0) * 100)}%",
                        ])
                    ui.table(["E.164", "Country", "Carrier (Pre-MNP)", "Risk", "Confidence"], rows)
                    sa = cmp_res["shared_attributes"]
                    print(ui.dim(f"  Shared Countries: {sa['countries']} | Shared Carriers: {sa['carriers']}\n"))
                else:
                    num = ui.ask("Phone number: ")
                    res = investigate_phone_number(
                        raw_input=num, include_dorks=False, include_variants=True,
                        check_disposable=not offline_mode, use_apis=not offline_mode,
                        persist=False, db_path=db_path,
                    )
                    _print_enriched_intel(ui, res, ps_mod)

            elif choice == "3":
                num = ui.ask("Indian phone number (10-digit or +91...): ")
                res = investigate_phone_number(
                    raw_input=num, default_region="IN", include_dorks=False,
                    include_variants=True, check_disposable=False, use_apis=False,
                    persist=False, db_path=db_path,
                )
                _print_enriched_intel(ui, res, ps_mod)

            elif choice == "4":
                print("  [a] Extract from log/text/CSV/HTML  [b] Batch list file (one per line)")
                sub = ui.ask("Choose (a/b): ", "a").lower()
                fpath = Path(ui.ask("File path: ")).expanduser()
                if not fpath.is_file():
                    print(ui.red(f"[!] File not found: {fpath}\n"))
                    continue
                reg = ui.ask("Default ISO-2 region [US]: ", "US")
                if sub == "a":
                    nums = ps_mod.extract_numbers_from_file(fpath, reg)
                else:
                    nums = [
                        ln.strip() for ln in fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
                        if ln.strip() and not ln.strip().startswith("#")
                    ]
                if not nums:
                    print(ui.yellow("[!] No phone numbers found.\n"))
                    continue
                results = []
                total = len(nums)
                for idx, n in enumerate(nums, 1):
                    print(f"\r[*] Analyzing {idx}/{total}: {n}...", end="", flush=True)
                    results.append(ps_mod.analyze_number(n, default_region=reg, check_disposable=not offline_mode, include_dorks=True))
                print()
                rows = [
                    [
                        (r.get("formats") or {}).get("e164", r.get("input")),
                        "YES" if r.get("is_valid") else "NO",
                        (r.get("metadata") or {}).get("country_name", "Unknown"),
                        (r.get("metadata") or {}).get("line_type", "Unknown"),
                        f"{(r.get('risk') or {}).get('score', 0)} ({(r.get('risk') or {}).get('level', 'N/A')})",
                    ]
                    for r in results
                ]
                ui.table(["Number", "Valid", "Country", "Line Type", "Risk"], rows)
                _offer_export(ui, results, ps_mod)

            elif choice == "5":
                num = ui.ask("Phone number for fraud risk assessment: ")
                reg = ui.ask("Optional ISO-2 region (Enter to auto-detect): ") or None
                res = investigate_phone_number(
                    raw_input=num, default_region=reg, include_dorks=False, include_variants=False,
                    check_disposable=not offline_mode, use_apis=False, persist=False, db_path=db_path,
                )
                if not res.get("parsed"):
                    print(ui.red(f"[!] {res.get('error')}"))
                    continue
                risk = res["risk"]
                disp = res["disposable_check"]
                print(ui.bold(f"\nRisk Score: {risk['score']}/100 ({risk['level']})"))
                print(f"Burner Check: {disp['is_disposable_burner']} ({disp['source']})")
                for rsn in risk["reasons"]:
                    print(f"  * {rsn}")
                print()

            elif choice == "6":
                num = ui.ask("Phone number for OSINT links: ")
                reg = ui.ask("Optional ISO-2 region (Enter to auto-detect): ") or None
                res = ps_mod.analyze_number(num, default_region=reg, include_dorks=True, include_variants=True)
                if not res.get("parsed"):
                    print(ui.red(f"[!] {res.get('error')}"))
                    continue
                if res["metadata"].get("area_map_url"):
                    print(ui.cyan("Area-Code Map: ") + res["metadata"]["area_map_url"])
                for cat, links in (res.get("osint_dorks") or {}).items():
                    print(ui.bold(f"\n[{cat}]"))
                    for item in links:
                        print(f"  - {item['label']}: {item['url']}")
                print()

            elif choice == "7":
                print("  [a] List cases  [b] Create case  [c] View case  [d] Add note  [e] Recent phone history")
                sub = ui.ask("Choose: ", "a").lower()
                if sub == "a":
                    cases = list_investigations(db_path=db_path)
                    ui.table(
                        ["Case ID", "Status", "Title", "Phones", "Evidence"],
                        [[c["case_id"], c["status"], c["title"], c["phone_count"], c["evidence_count"]] for c in cases],
                    )
                elif sub == "b":
                    title = ui.ask("Case title: ")
                    lead = ui.ask("Lead investigator [admin]: ", "admin")
                    summary = ui.ask("Summary: ")
                    c = create_investigation(title=title, lead_investigator=lead, summary=summary, db_path=db_path)
                    print(ui.green(f"[+] Created case: {c['case_id']}"))
                elif sub == "c":
                    cid = ui.ask("Case ID: ")
                    c = get_investigation(cid, db_path=db_path)
                    print(json.dumps({k: v for k, v in c.items() if k != "phone_investigations"}, indent=2, default=str))
                elif sub == "d":
                    cid = ui.ask("Case ID: ")
                    note = ui.ask("Note content: ")
                    n = add_investigation_note(cid, note, db_path=db_path)
                    print(ui.green(f"[+] Added note #{n['note_id']} to {cid}"))
                elif sub == "e":
                    hist = list_phone_investigations(limit=15, db_path=db_path)
                    ui.table(
                        ["Lookup ID", "E.164", "Risk", "Conf", "Case ID"],
                        [[h["lookup_id"], h["e164"], f"{h['risk_score']} ({h['risk_level']})", f"{h['confidence_score']:.2f}", h["case_id"] or "-"] for h in hist],
                    )

            elif choice == "8":
                print("  [a] Convert coords (DD/DMS/UTM)  [b] Distance & bearing  [c] Track DBSCAN analysis  [d] Create geofence")
                sub = ui.ask("Choose: ", "a").lower()
                if sub == "a":
                    lat = float(ui.ask("Latitude: "))
                    lon = float(ui.ask("Longitude: "))
                    print(json.dumps(convert_coordinates(lat, lon), indent=2))
                elif sub == "b":
                    lat1, lon1 = float(ui.ask("Lat 1: ")), float(ui.ask("Lon 1: "))
                    lat2, lon2 = float(ui.ask("Lat 2: ")), float(ui.ask("Lon 2: "))
                    d = haversine_m(lat1, lon1, lat2, lon2)
                    b = bearing_deg(lat1, lon1, lat2, lon2)
                    print(ui.green(f"[+] Distance: {d:.2f} m ({d/1000:.4f} km) | Initial Bearing: {b:.1f} deg"))
                elif sub == "c":
                    cid = ui.ask("Case ID (Enter for all): ") or None
                    recs = get_location_history(case_id=cid, db_path=db_path)
                    stats = analyze_geospatial_track(recs)
                    print(json.dumps({k: v for k, v in stats.items() if k != "segments"}, indent=2))
                elif sub == "d":
                    name = ui.ask("Geofence name: ")
                    lat, lon = float(ui.ask("Center Lat: ")), float(ui.ask("Center Lon: "))
                    rad = float(ui.ask("Radius (meters) [250]: ", "250"))
                    cid = ui.ask("Optional Case ID: ") or None
                    gf = create_geofence(name, lat, lon, rad, case_id=cid, db_path=db_path)
                    print(ui.green(f"[+] Geofence created: {gf['geofence_id']}"))

            elif choice == "9":
                print("  [a] Case timeline  [b] Cross-pillar analytics  [c] Verify audit chain")
                sub = ui.ask("Choose: ", "a").lower()
                if sub == "a":
                    cid = ui.ask("Case ID: ")
                    tl = reconstruct_case_timeline(cid, db_path=db_path)
                    ui.table(["Timestamp", "Type", "Title"], [[e["timestamp"], e["event_type"], e["title"]] for e in tl[:30]])
                elif sub == "b":
                    cid = ui.ask("Case ID: ")
                    an = run_case_analytics(cid, db_path=db_path)
                    print(json.dumps(an, indent=2))
                elif sub == "c":
                    ver = verify_audit_chain(db_path=db_path)
                    print(ui.green(f"[+] Audit chain intact: {ver['intact']} ({ver['total_entries']} entries)"))

            elif choice == "10":
                print("  [a] Ingest file to SHA-256 vault  [b] List evidence  [c] Verify integrity  [d] Chain of custody")
                sub = ui.ask("Choose: ", "b").lower()
                if sub == "a":
                    cid = ui.ask("Case ID: ")
                    fp = Path(ui.ask("Source file path: ")).expanduser()
                    title = ui.ask("Evidence title: ", fp.name)
                    ev = ingest_evidence_file(cid, fp, title, "FILE", "Local CLI Intake", "Read-only SHA-256 vault", "CLI ingested", db_path=db_path)
                    print(ui.green(f"[+] Vaulted {ev['evidence_id']} | SHA-256: {ev['sha256_hash']}"))
                elif sub == "b":
                    cid = ui.ask("Case ID (Enter for all): ") or None
                    evs = list_evidence_items(case_id=cid, db_path=db_path)
                    ui.table(["Evidence ID", "Case", "Title", "SHA-256 (prefix)"], [[e["evidence_id"], e["case_id"], e["title"], e["sha256_hash"][:16]] for e in evs])
                elif sub == "c":
                    eid = ui.ask("Evidence ID: ")
                    v = verify_evidence_integrity(eid, db_path=db_path)
                    print(ui.green("[+] INTEGRITY INTACT") if v["intact"] else ui.red("[!] INTEGRITY MISMATCH"))
                    print(json.dumps(v, indent=2))
                elif sub == "d":
                    eid = ui.ask("Evidence ID: ")
                    ev = get_evidence_item(eid, db_path=db_path)
                    ui.table(["Timestamp", "Action", "Actor", "Notes"], [[c["timestamp"], c["action"], c["actor"], c["notes"]] for c in ev["chain_of_custody"]])

            elif choice == "11":
                cid = ui.ask("Case ID for forensic report: ")
                fmt = ui.ask("Format (html/json/csv/txt/pdf) [html]: ", "html").lower()
                if fmt == "pdf" and not REPORTLAB_AVAILABLE:
                    print(ui.yellow("[!] PDF export unavailable (reportlab not installed). Falling back to HTML."))
                    fmt = "html"
                out_dir = Path(ui.ask("Output directory [reports]: ", "reports"))
                _, _, _, saved = generate_case_report(cid, fmt, out_dir=out_dir, db_path=db_path)
                print(ui.green(f"[+] Forensic report generated: {saved}"))

            elif choice == "12":
                print("  [a] Check Termux:API GPS  [b] List authorized devices  [c] Register own device (explicit consent)")
                print("  [d] Record Termux:API fix to device  [e] Revoke sharing immediately")
                sub = ui.ask("Choose: ", "a").lower()
                if sub == "a":
                    fix = get_termux_self_location()
                    print(json.dumps(fix, indent=2))
                elif sub == "b":
                    devs = list_authorized_devices(db_path=db_path)
                    ui.table(["Device ID", "Label", "Consent", "Sharing", "Last Seen"], [[d["device_id"], d["label"], d["consent_granted"], d["sharing_active"], d["last_seen_at"] or "-"] for d in devs])
                elif sub == "c":
                    lbl = ui.ask("Device label: ")
                    stmt = ui.ask("Explicit consent statement (>=10 chars): ")
                    cid = ui.ask("Optional Case ID: ") or None
                    dev = register_authorized_device(lbl, True, stmt, case_id=cid, db_path=db_path)
                    print(ui.green(f"[+] Registered {dev['device_id']} (Token: {dev['device_token']})"))
                elif sub == "d":
                    did = ui.ask("Authorized Device ID: ")
                    res = record_termux_self_location(did, db_path=db_path)
                    print(json.dumps(res, indent=2))
                elif sub == "e":
                    did = ui.ask("Device ID to revoke: ")
                    rev = revoke_device_sharing(did, db_path=db_path)
                    print(ui.yellow(f"[!] Revoked sharing for {rev['device_id']} at {rev['consent_revoked_at']}"))

            elif choice == "13":
                print("  [a] View API providers  [b] Configure API key (encrypted)  [c] Toggle offline mode  [d] Set admin password")
                sub = ui.ask("Choose: ", "a").lower()
                if sub == "a":
                    provs = list_providers_status(db_path=db_path)
                    ui.table(["Provider", "Paid", "Configured", "Source", "Status"], [[p["provider_name"], p["requires_paid_subscription"], p["configured"], p["credential_source"], p["health_status"]] for p in provs])
                elif sub == "b":
                    pname = ui.ask("Provider (twilio_lookup_v2 / numverify / abstractapi): ")
                    if pname == "twilio_lookup_v2":
                        creds = {"TWILIO_ACCOUNT_SID": ui.ask("TWILIO_ACCOUNT_SID: "), "TWILIO_AUTH_TOKEN": ui.ask("TWILIO_AUTH_TOKEN: ")}
                    elif pname == "numverify":
                        creds = {"NUMVERIFY_API_KEY": ui.ask("NUMVERIFY_API_KEY: ")}
                    elif pname == "abstractapi":
                        creds = {"ABSTRACT_API_KEY": ui.ask("ABSTRACT_API_KEY: ")}
                    else:
                        print(ui.red("[!] Unknown provider."))
                        continue
                    save_provider_config(pname, creds, db_path=db_path)
                    print(ui.green(f"[+] Encrypted credentials saved for {pname}"))
                elif sub == "c":
                    offline_mode = not offline_mode
                    print(ui.green(f"[+] Offline mode is now {'ON' if offline_mode else 'OFF'}"))
                elif sub == "d":
                    pw = ui.ask("New admin password (>=8 chars): ")
                    if set_user_password("admin", pw, db_path=db_path):
                        print(ui.green("[+] Admin password updated and old sessions revoked."))
                    else:
                        print(ui.red("[!] Admin user not found."))

            elif choice == "14":
                rep = run_diagnostics(db_path=db_path)
                print_diagnostics_report(rep, use_color=use_color)

            elif choice == "15":
                print(ui.cyan(f"\nPhoneScope v{__version__} — Help & Ethical/Technical Boundaries"))
                print("  * Phone numbers alone CANNOT reveal live GPS coordinates or physical addresses.")
                print("  * Numbering-plan metadata reflects pre-MNP allocation unless a live API is configured.")
                print("  * Location sharing is strictly opt-in with explicit consent and immediate revocation.")
                print("  * CLI flags: phonescope <number> --full | --compare N1 N2 | --diagnostics | --dashboard\n")

            else:
                print(ui.red("[!] Invalid choice. Enter 0-15.\n"))

        except Exception as exc:
            print(ui.red(f"[!] Error: {exc}\n"))
