#!/usr/bin/env python3
"""
PhoneScope - Global Phone Number OSINT & Metadata Toolkit for Termux & Linux
Zero-bloat, offline-first phone intelligence supporting 240+ countries & territories
via Google's libphonenumber: country & registered area-code city/state extraction,
area-code / subscriber split, live timezone calculation, international dialing guide,
public business & OSINT search links, optional official API enrichment (Twilio Lookup
v2 CNAM/Caller Name, Numverify, AbstractAPI), batch scanning, and JSON/CSV/TXT export.

Note: Telecom metadata reflects the registered numbering-plan region/city, never a
live physical address or GPS location. For authorized research and fraud triage only.
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from zoneinfo import ZoneInfo
except ImportError:  # Python < 3.9 fallback
    ZoneInfo = None  # type: ignore

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, number_type, timezone as pn_timezone
    from phonenumbers.phonenumberutil import (
        NumberParseException,
        PhoneNumberType,
        ValidationResult,
        format_out_of_country_calling_number,
        length_of_geographical_area_code,
        length_of_national_destination_code,
        national_significant_number,
    )
except ImportError:
    print(
        "\n[!] Missing required library: 'phonenumbers'\n"
        "    Install it with: pip install phonenumbers\n"
    )
    sys.exit(1)

__version__ = "1.2.1"


class Colors:
    ENABLED = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    @classmethod
    def disable(cls) -> None:
        cls.ENABLED = False

    @classmethod
    def _wrap(cls, code: str, text: str) -> str:
        if not cls.ENABLED:
            return text
        return f"\033[{code}m{text}\033[0m"

    @classmethod
    def cyan(cls, text: str) -> str:
        return cls._wrap("96", text)

    @classmethod
    def green(cls, text: str) -> str:
        return cls._wrap("92", text)

    @classmethod
    def yellow(cls, text: str) -> str:
        return cls._wrap("93", text)

    @classmethod
    def red(cls, text: str) -> str:
        return cls._wrap("91", text)

    @classmethod
    def bold(cls, text: str) -> str:
        return cls._wrap("1", text)

    @classmethod
    def dim(cls, text: str) -> str:
        return cls._wrap("2", text)


LINE_TYPE_MAP = {
    PhoneNumberType.FIXED_LINE: "Fixed Line (Landline)",
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.TOLL_FREE: "Toll-Free",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.VOIP: "VoIP (Virtual / Internet Number)",
    PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "Universal Access Number (UAN)",
    PhoneNumberType.VOICEMAIL: "Voicemail",
    PhoneNumberType.UNKNOWN: "Unknown",
}

VALIDATION_REASON_MAP = {
    ValidationResult.IS_POSSIBLE: "Possible",
    ValidationResult.IS_POSSIBLE_LOCAL_ONLY: "Possible (Local Only)",
    ValidationResult.INVALID_COUNTRY_CODE: "Invalid Country Code",
    ValidationResult.TOO_SHORT: "Too Short",
    ValidationResult.INVALID_LENGTH: "Invalid Length",
    ValidationResult.TOO_LONG: "Too Long",
}

BANNER = r"""
  ____  _                      ____
 |  _ \| |__   ___  _ __   ___/ ___|  ___ ___  _ __   ___
 | |_) | '_ \ / _ \| '_ \ / _ \___ \ / __/ _ \| '_ \ / _ \
 |  __/| | | | (_) | | | |  __/___) | (_| (_) | |_) |  __/
 |_|   |_| |_|\___/|_| |_|\___|____/ \___\___/| .__/ \___|
                                              |_|   v1.2.1 Global
"""


def normalize_global_input(raw_input: str, region: Optional[str]) -> str:
    """Normalize international prefixes ('00' -> '+') for global numbers."""
    cleaned = raw_input.strip()
    if not cleaned:
        return ""
    if not region and cleaned.startswith("00") and len(re.sub(r"\D", "", cleaned)) >= 8:
        cleaned = "+" + cleaned[2:].lstrip()
    return cleaned


def parse_global_number(raw_input: str, region: Optional[str]) -> phonenumbers.PhoneNumber:
    """Parse any global phone number, auto-detecting missing '+' when country code is included."""
    normalized = normalize_global_input(raw_input, region)
    try:
        return phonenumbers.parse(normalized, region)
    except NumberParseException as first_exc:
        if not region and not normalized.startswith("+"):
            digits = re.sub(r"\D", "", normalized)
            if len(digits) >= 7:
                try:
                    candidate = phonenumbers.parse("+" + digits, None)
                    if phonenumbers.is_possible_number(candidate):
                        return candidate
                except NumberParseException:
                    pass
        raise first_exc


def get_local_times(tz_names: List[str]) -> List[str]:
    """Compute current local time for each IANA timezone name."""
    results: List[str] = []
    if not ZoneInfo:
        return results
    now_utc = datetime.now(dt_timezone.utc)
    for tz_name in tz_names:
        try:
            local_dt = now_utc.astimezone(ZoneInfo(tz_name))
            results.append(f"{tz_name} ({local_dt.strftime('%Y-%m-%d %H:%M %Z')})")
        except Exception:
            results.append(tz_name)
    return results


def extract_area_and_subscriber(parsed: phonenumbers.PhoneNumber) -> Dict[str, Optional[str]]:
    """Extract geographical area code or national destination code (NDC) and subscriber number."""
    nsn = national_significant_number(parsed)
    geo_len = length_of_geographical_area_code(parsed)
    ndc_len = length_of_national_destination_code(parsed)

    if geo_len > 0:
        return {
            "area_code": nsn[:geo_len],
            "area_code_type": "Geographical Area Code",
            "subscriber_number": nsn[geo_len:],
        }
    if ndc_len > 0:
        return {
            "area_code": nsn[:ndc_len],
            "area_code_type": "National Destination Code (NDC)",
            "subscriber_number": nsn[ndc_len:],
        }
    return {
        "area_code": None,
        "area_code_type": None,
        "subscriber_number": nsn,
    }


def build_area_map_url(city_or_region: str, country_name: str) -> Optional[str]:
    """Build a public OpenStreetMap link for the registered area-code city/region (not live GPS)."""
    if not city_or_region or city_or_region == "Not mapped in numbering plan":
        return None
    query = city_or_region
    if country_name and country_name.lower() not in city_or_region.lower():
        query = f"{city_or_region}, {country_name}"
    return "https://www.openstreetmap.org/search?query=" + urllib.parse.quote_plus(query)


def build_osint_dorks(e164: str, international: str, national: str) -> Dict[str, List[Dict[str, str]]]:
    """Generate categorized, URL-encoded public search links (no scraping)."""
    digits_only = re.sub(r"\D", "", e164)
    national_digits = re.sub(r"\D", "", national)
    base_query = f'"{e164}" OR "{international}" OR "{national}"'
    if national_digits and national_digits != digits_only:
        base_query += f' OR "{national_digits}"'

    dork_specs = {
        "General Web": [
            ("Google Broad Search", "https://www.google.com/search?q=", base_query),
            ("DuckDuckGo Broad Search", "https://duckduckgo.com/?q=", base_query),
            ("Bing Broad Search", "https://www.bing.com/search?q=", base_query),
        ],
        "Public Business & Maps Listings": [
            ("Google Maps Public Business Search", "https://www.google.com/maps/search/?api=1&query=", international),
            ("Business Directories & Contact Pages", "https://www.google.com/search?q=", f'({base_query}) ("contact" OR "support" OR "office" OR "company" OR "address")'),
        ],
        "Social & Developer Profiles": [
            ("LinkedIn / X / GitHub", "https://www.google.com/search?q=", f'({base_query}) (site:linkedin.com OR site:x.com OR site:twitter.com OR site:github.com)'),
            ("Facebook / Instagram", "https://www.google.com/search?q=", f'({base_query}) (site:facebook.com OR site:instagram.com)'),
            ("Telegram / WhatsApp Links", "https://www.google.com/search?q=", f'"{digits_only}" (site:t.me OR site:wa.me)'),
        ],
        "Documents & Pastes": [
            ("Public Docs (PDF/CSV/XLSX)", "https://www.google.com/search?q=", f'({base_query}) (filetype:pdf OR filetype:csv OR filetype:xlsx OR filetype:txt)'),
            ("Public Paste Sites", "https://www.google.com/search?q=", f'({base_query}) (site:pastebin.com OR site:ghostbin.com OR site:dpaste.org)'),
        ],
        "Reputation & Spam Reports": [
            ("Spam / Scam / Telemarketer Reports", "https://www.google.com/search?q=", f'({base_query}) ("spam" OR "scam" OR "fraud" OR "robocall" OR "telemarketer")'),
        ],
    }

    encoded: Dict[str, List[Dict[str, str]]] = {}
    for category, items in dork_specs.items():
        encoded[category] = [
            {
                "label": label,
                "query": query,
                "url": base_url + urllib.parse.quote_plus(query),
            }
            for label, base_url, query in items
        ]
    return encoded


def query_optional_apis(e164: str) -> Dict[str, Any]:
    """Query optional user-configured official APIs (Twilio CNAM, Numverify, AbstractAPI)."""
    enrichment: Dict[str, Any] = {}
    digits = e164.lstrip("+")

    # 1. Official Twilio Lookup v2 (Caller Name / CNAM + live carrier & line type)
    twilio_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    twilio_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if twilio_sid and twilio_token:
        url = (
            f"https://lookups.twilio.com/v2/PhoneNumbers/{urllib.parse.quote(e164)}"
            f"?Fields=caller_name,line_type_intelligence"
        )
        auth_b64 = base64.b64encode(f"{twilio_sid}:{twilio_token}".encode("utf-8")).decode("ascii")
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": f"Basic {auth_b64}",
                    "User-Agent": f"PhoneScope/{__version__}",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                cnam = data.get("caller_name") or {}
                lti = data.get("line_type_intelligence") or {}
                enrichment["twilio_lookup_v2"] = {
                    "valid": data.get("valid"),
                    "caller_name": cnam.get("caller_name"),
                    "caller_type": cnam.get("caller_type"),
                    "carrier_live": lti.get("carrier_name"),
                    "line_type_live": lti.get("type"),
                }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            enrichment["twilio_lookup_v2"] = {"error": str(exc)}

    # 2. Official Numverify API
    numverify_key = os.environ.get("NUMVERIFY_API_KEY", "").strip()
    if numverify_key:
        url = f"http://apilayer.net/api/validate?access_key={urllib.parse.quote(numverify_key)}&number={urllib.parse.quote(digits)}&format=1"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"PhoneScope/{__version__}"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if data.get("success") is False:
                    enrichment["numverify"] = {"error": data.get("error", {}).get("info", "API error")}
                else:
                    enrichment["numverify"] = {
                        "valid": data.get("valid"),
                        "carrier": data.get("carrier"),
                        "line_type": data.get("line_type"),
                        "location": data.get("location"),
                        "country_name": data.get("country_name"),
                    }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            enrichment["numverify"] = {"error": str(exc)}

    # 3. Official AbstractAPI Phone Validation
    abstract_key = os.environ.get("ABSTRACT_API_KEY", "").strip()
    if abstract_key:
        url = f"https://phonevalidation.abstractapi.com/v1/?api_key={urllib.parse.quote(abstract_key)}&phone={urllib.parse.quote(digits)}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"PhoneScope/{__version__}"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                enrichment["abstractapi"] = {
                    "valid": data.get("valid"),
                    "carrier": data.get("carrier"),
                    "type": data.get("type"),
                    "location": data.get("location"),
                    "country": (data.get("country") or {}).get("name"),
                }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            enrichment["abstractapi"] = {"error": str(exc)}

    return enrichment


def analyze_number(
    raw_input: str,
    default_region: Optional[str] = None,
    include_dorks: bool = False,
    use_apis: bool = False,
) -> Dict[str, Any]:
    """Parse and analyze any worldwide phone number with rich offline telecom metadata."""
    cleaned = raw_input.strip()
    region = default_region.strip().upper() if default_region else None
    result: Dict[str, Any] = {
        "input": cleaned,
        "default_region": region or "Global Auto-Detect",
        "timestamp_utc": datetime.now(dt_timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "parsed": False,
    }

    if not cleaned:
        result["error"] = "Empty phone number input."
        return result

    try:
        parsed = parse_global_number(cleaned, region)
    except NumberParseException as exc:
        result["error"] = (
            f"Parse failed ({exc}). Include country code like '+16502530000' "
            f"or '+442079460958', or pass --region (e.g., --region US)."
        )
        return result

    is_possible = phonenumbers.is_possible_number(parsed)
    possible_reason_code = phonenumbers.is_possible_number_with_reason(parsed)
    is_valid = phonenumbers.is_valid_number(parsed)

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    rfc3966 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)

    iso_region = phonenumbers.region_code_for_number(parsed) or "Unknown"
    country_name = geocoder.country_name_for_number(parsed, "en") or "Unknown"
    city_or_region = geocoder.description_for_number(parsed, "en") or "Not mapped in numbering plan"
    carrier_name = carrier.name_for_number(parsed, "en") or "Unknown / Not publicly allocated"
    num_type_code = number_type(parsed)
    num_type_label = LINE_TYPE_MAP.get(num_type_code, "Unknown")
    tz_list = list(pn_timezone.time_zones_for_number(parsed))
    local_times = get_local_times(tz_list)
    area_parts = extract_area_and_subscriber(parsed)
    area_map_url = build_area_map_url(city_or_region, country_name)

    dial_from = {
        "US": format_out_of_country_calling_number(parsed, "US"),
        "GB": format_out_of_country_calling_number(parsed, "GB"),
        "DE": format_out_of_country_calling_number(parsed, "DE"),
        "IN": format_out_of_country_calling_number(parsed, "IN"),
    }

    signals: List[str] = []
    if not is_valid:
        signals.append("Invalid number pattern for its region")
    if num_type_code == PhoneNumberType.VOIP:
        signals.append("VoIP / virtual line (higher spoofing or burner probability)")
    elif num_type_code == PhoneNumberType.TOLL_FREE:
        signals.append("Toll-free commercial or service line")
    elif num_type_code == PhoneNumberType.PREMIUM_RATE:
        signals.append("Premium-rate billing line")
    if area_parts["area_code_type"] == "Geographical Area Code":
        signals.append(f"Geographically assigned area code ({area_parts['area_code']} -> {city_or_region})")
    if not signals:
        signals.append("Standard valid telecom numbering allocation")

    result.update(
        {
            "parsed": True,
            "is_valid": is_valid,
            "is_possible": is_possible,
            "possible_reason": VALIDATION_REASON_MAP.get(possible_reason_code, "Unknown"),
            "formats": {
                "e164": e164,
                "international": international,
                "national": national,
                "rfc3966": rfc3966,
                "dial_from": dial_from,
            },
            "metadata": {
                "country_name": country_name,
                "country_code": f"+{parsed.country_code}",
                "iso_region": iso_region,
                "city_or_region": city_or_region,
                "area_code": area_parts["area_code"],
                "area_code_type": area_parts["area_code_type"],
                "subscriber_number": area_parts["subscriber_number"],
                "area_map_url": area_map_url,
                "carrier_original": carrier_name,
                "line_type": num_type_label,
                "timezones": tz_list,
                "local_times": local_times,
                "extension": parsed.extension or None,
            },
            "signals": signals,
            "notes": [
                "City/Area and map link reflect the registered telecom numbering-plan area, not a live physical address or GPS location.",
                "Caller Name (CNAM) and live ported carrier (MNP) require an official API key (e.g., TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN with --api).",
            ],
        }
    )

    if include_dorks:
        result["osint_dorks"] = build_osint_dorks(e164, international, national)

    if use_apis:
        api_data = query_optional_apis(e164)
        result["api_enrichment"] = api_data if api_data else {
            "info": "No API keys detected. Set TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN (for CNAM/live carrier), NUMVERIFY_API_KEY, or ABSTRACT_API_KEY."
        }

    return result


def print_supported_countries() -> None:
    """List all supported global ISO region codes and their calling codes."""
    regions = sorted(phonenumbers.SUPPORTED_REGIONS)
    print(Colors.cyan(f"Supported Global Regions ({len(regions)} countries & territories):"))
    cols = []
    for r in regions:
        cc = phonenumbers.country_code_for_region(r)
        cols.append(f"{r} (+{cc})")
    for i in range(0, len(cols), 6):
        print("  " + "  ".join(f"{item:<11}" for item in cols[i : i + 6]))


def print_result(data: Dict[str, Any]) -> None:
    """Pretty-print a single analysis result to the terminal."""
    print(Colors.cyan("=" * 64))
    print(f"{Colors.bold('Target Input:')} {data.get('input')}")

    if not data.get("parsed"):
        print(f"{Colors.red('[!] Error:')} {data.get('error')}")
        print(Colors.cyan("=" * 64))
        return

    valid_badge = Colors.green("VALID") if data["is_valid"] else Colors.red("INVALID")
    possible_badge = Colors.green("YES") if data["is_possible"] else Colors.yellow("NO")
    fmts = data["formats"]
    meta = data["metadata"]

    print(f"{Colors.bold('Status:')}       {valid_badge}  |  Possible: {possible_badge} ({data['possible_reason']})")
    print(Colors.cyan("-" * 64))
    print(Colors.bold("[ Formats & Dialing ]"))
    print(f"  E.164         : {Colors.green(fmts['e164'])}")
    print(f"  International : {fmts['international']}")
    print(f"  National      : {fmts['national']}")
    print(f"  RFC3966 URI   : {fmts['rfc3966']}")
    df = fmts["dial_from"]
    print(f"  Dial From     : US: {df['US']} | UK: {df['GB']} | DE: {df['DE']}")

    print(Colors.bold("\n[ Telecom & Registered Area Metadata ]"))
    print(f"  Country       : {meta['country_name']} ({meta['country_code']} / ISO: {meta['iso_region']})")
    print(f"  City / Area   : {Colors.green(meta['city_or_region'])}")
    if meta["area_code"]:
        print(f"  Area / NDC    : {meta['area_code']} ({meta['area_code_type']}) | Subscriber: {meta['subscriber_number']}")
    else:
        print(f"  Subscriber    : {meta['subscriber_number']}")
    print(f"  Carrier (Orig): {meta['carrier_original']}")
    print(f"  Line Type     : {meta['line_type']}")
    if meta["extension"]:
        print(f"  Extension     : {meta['extension']}")
    if meta["local_times"]:
        print(f"  Timezone(s)   : {', '.join(meta['local_times'])}")
    elif meta["timezones"]:
        print(f"  Timezone(s)   : {', '.join(meta['timezones'])}")
    if meta["area_map_url"]:
        print(f"  Area-Code Map : {Colors.dim(meta['area_map_url'])}")

    print(Colors.bold("\n[ Signals ]"))
    for sig in data["signals"]:
        print(f"  • {Colors.yellow(sig)}")

    if "api_enrichment" in data:
        print(Colors.bold("\n[ Live API / CNAM Enrichment ]"))
        for provider, payload in data["api_enrichment"].items():
            print(f"  {provider}: {json.dumps(payload)}")

    if "osint_dorks" in data:
        print(Colors.bold("\n[ Public OSINT & Business Lookup Links ]"))
        for category, links in data["osint_dorks"].items():
            print(f"  {Colors.cyan(category)}:")
            for item in links:
                print(f"    - {item['label']}:")
                print(f"      {Colors.dim(item['url'])}")

    print(Colors.dim("\nNote: City/Area reflects numbering-plan registration only (never live GPS); CNAM needs --api + Twilio credentials."))
    print(Colors.cyan("=" * 64))


def export_reports(results: List[Dict[str, Any]], fmt: str, out_dir: Path) -> List[Path]:
    """Export results to JSON, CSV, and/or TXT inside out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    saved: List[Path] = []
    formats = ["json", "csv", "txt"] if fmt == "all" else [fmt]

    if "json" in formats:
        p = out_dir / f"phonescope_{stamp}.json"
        p.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        saved.append(p)

    if "csv" in formats:
        p = out_dir / f"phonescope_{stamp}.csv"
        fieldnames = [
            "input", "parsed", "is_valid", "e164", "international",
            "country_name", "iso_region", "city_or_region", "area_code",
            "subscriber_number", "carrier_original", "line_type",
            "timezones", "area_map_url", "caller_name_cnam", "signals", "error",
        ]
        with p.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                fmts = r.get("formats", {})
                meta = r.get("metadata", {})
                cnam_val = ((r.get("api_enrichment") or {}).get("twilio_lookup_v2") or {}).get("caller_name") or ""
                writer.writerow({
                    "input": r.get("input", ""),
                    "parsed": r.get("parsed", False),
                    "is_valid": r.get("is_valid", ""),
                    "e164": fmts.get("e164", ""),
                    "international": fmts.get("international", ""),
                    "country_name": meta.get("country_name", ""),
                    "iso_region": meta.get("iso_region", ""),
                    "city_or_region": meta.get("city_or_region", ""),
                    "area_code": meta.get("area_code") or "",
                    "subscriber_number": meta.get("subscriber_number") or "",
                    "carrier_original": meta.get("carrier_original", ""),
                    "line_type": meta.get("line_type", ""),
                    "timezones": "; ".join(meta.get("timezones", [])),
                    "area_map_url": meta.get("area_map_url") or "",
                    "caller_name_cnam": cnam_val,
                    "signals": "; ".join(r.get("signals", [])),
                    "error": r.get("error", ""),
                })
        saved.append(p)

    if "txt" in formats:
        p = out_dir / f"phonescope_{stamp}.txt"
        lines: List[str] = [f"PhoneScope v{__version__} Report ({stamp})", "=" * 54]
        for r in results:
            lines.append(f"Input: {r.get('input')}")
            if not r.get("parsed"):
                lines.append(f"  Error: {r.get('error')}")
            else:
                fmts = r["formats"]
                meta = r["metadata"]
                lines.append(f"  Valid       : {r['is_valid']} ({r['possible_reason']})")
                lines.append(f"  E.164       : {fmts['e164']}")
                lines.append(f"  Country     : {meta['country_name']} ({meta['iso_region']})")
                lines.append(f"  City / Area : {meta['city_or_region']}")
                if meta["area_code"]:
                    lines.append(f"  Area / NDC  : {meta['area_code']} ({meta['area_code_type']})")
                lines.append(f"  Carrier     : {meta['carrier_original']}")
                lines.append(f"  Line Type   : {meta['line_type']}")
                lines.append(f"  Timezones   : {', '.join(meta['timezones'])}")
                if meta["area_map_url"]:
                    lines.append(f"  Area Map    : {meta['area_map_url']}")
                lines.append(f"  Signals     : {'; '.join(r['signals'])}")
                if "api_enrichment" in r:
                    lines.append(f"  API / CNAM  : {json.dumps(r['api_enrichment'])}")
                if "osint_dorks" in r:
                    lines.append("  OSINT Links :")
                    for cat, links in r["osint_dorks"].items():
                        for item in links:
                            lines.append(f"    [{cat}] {item['label']}: {item['url']}")
            lines.append("-" * 54)
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        saved.append(p)

    return saved


def interactive_menu() -> None:
    """Beginner-friendly interactive Termux menu supporting 240+ countries worldwide."""
    print(Colors.cyan(BANNER))
    print(Colors.dim("  Global Phone Metadata & Public OSINT Toolkit — 240+ Countries Supported\n"))

    while True:
        print(Colors.bold("Select an option:"))
        print("  [1] Analyze any global phone number (+1, +44, +49, +81, ...)")
        print("  [2] Analyze + generate public OSINT & business lookup links")
        print("  [3] Batch analyze global numbers from a text file")
        print("  [4] Analyze with official API / CNAM (Twilio / Numverify / Abstract)")
        print("  [5] List all 240+ supported country codes")
        print("  [0] Exit")

        try:
            choice = input(Colors.cyan("\nphonescope > ")).strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting PhoneScope.")
            return

        if choice == "0":
            print("Goodbye!")
            return

        if choice == "5":
            print_supported_countries()
            print()
            continue

        if choice in {"1", "2", "4"}:
            try:
                num = input("Enter global phone number (e.g., +16502530000 or 00442079460958): ").strip()
                reg = input("Optional 2-letter region for local numbers (Enter to auto-detect, e.g., US, GB): ").strip() or None
            except (KeyboardInterrupt, EOFError):
                print("\nCancelled.")
                continue

            res = analyze_number(
                num,
                default_region=reg,
                include_dorks=(choice in {"2", "4"}),
                use_apis=(choice == "4"),
            )
            print_result(res)

            try:
                save_ans = input("Export report? (json/csv/txt/all or Enter to skip): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                save_ans = ""
            if save_ans in {"json", "csv", "txt", "all"}:
                files = export_reports([res], save_ans, Path("reports"))
                for f in files:
                    print(Colors.green(f"[+] Saved: {f}"))

        elif choice == "3":
            try:
                file_path = input("Path to file (one phone number per line): ").strip()
                reg = input("Optional default 2-letter region (Enter to auto-detect): ").strip() or None
            except (KeyboardInterrupt, EOFError):
                print("\nCancelled.")
                continue

            path_obj = Path(file_path).expanduser()
            if not path_obj.is_file():
                print(Colors.red(f"[!] File not found: {path_obj}\n"))
                continue

            numbers = [
                line.strip()
                for line in path_obj.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            if not numbers:
                print(Colors.yellow("[!] No phone numbers found in file.\n"))
                continue

            batch_results = [analyze_number(n, default_region=reg) for n in numbers]
            for r in batch_results:
                print_result(r)

            files = export_reports(batch_results, "all", Path("reports"))
            for f in files:
                print(Colors.green(f"[+] Batch report saved: {f}"))
        else:
            print(Colors.red("[!] Invalid choice. Enter 1, 2, 3, 4, 5, or 0.\n"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phonescope",
        description="PhoneScope: Global Phone Number OSINT & Metadata Toolkit (240+ countries) for Termux & Linux.",
    )
    parser.add_argument("number", nargs="?", help="Global phone number (e.g., +16502530000, +442079460958, 0016502530000)")
    parser.add_argument("-r", "--region", help="Default ISO-2 region code for local numbers without '+' (e.g., US, GB, DE, JP)")
    parser.add_argument("-f", "--file", help="Batch-scan global phone numbers from a text file (one per line)")
    parser.add_argument("-d", "--dorks", action="store_true", help="Generate categorized public OSINT & business search URLs")
    parser.add_argument("--api", action="store_true", help="Query optional Twilio CNAM / Numverify / AbstractAPI keys")
    parser.add_argument(
        "-e", "--export",
        choices=["json", "csv", "txt", "all"],
        help="Export results into ./reports/",
    )
    parser.add_argument("-o", "--out-dir", default="reports", help="Output directory for exported reports")
    parser.add_argument("--countries", action="store_true", help="List all 240+ supported ISO country & calling codes")
    parser.add_argument("--json", action="store_true", dest="json_stdout", help="Print raw JSON output to stdout")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    parser.add_argument("-v", "--version", action="version", version=f"PhoneScope {__version__}")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.no_color or args.json_stdout:
        Colors.disable()

    if args.countries:
        print_supported_countries()
        return 0

    if not args.number and not args.file:
        interactive_menu()
        return 0

    results: List[Dict[str, Any]] = []

    if args.file:
        p = Path(args.file).expanduser()
        if not p.is_file():
            print(f"[!] File not found: {p}", file=sys.stderr)
            return 1
        lines = [
            line.strip()
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for line in lines:
            results.append(
                analyze_number(
                    line,
                    default_region=args.region,
                    include_dorks=args.dorks,
                    use_apis=args.api,
                )
            )
    elif args.number:
        results.append(
            analyze_number(
                args.number,
                default_region=args.region,
                include_dorks=args.dorks,
                use_apis=args.api,
            )
        )

    if args.json_stdout:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2, ensure_ascii=False))
    else:
        for res in results:
            print_result(res)

    if args.export:
        saved = export_reports(results, args.export, Path(args.out_dir))
        if not args.json_stdout:
            for s in saved:
                print(Colors.green(f"[+] Report exported: {s}"))

    return 0


if __name__ == "__main__":
    sys.exit(main())
