#!/usr/bin/env python3
"""
PhoneScope v2.0.0 - Global Phone Number OSINT, Risk & Metadata Toolkit (Termux & Linux)
Zero-bloat, single-file, pure-Python intelligence engine supporting 240+ countries:
  • Offline Global Telecom Metadata + 2,102 TRAI Indian State/Metro Circle prefixes
  • Live Disposable / Burner SMS Threat Feed check (Castle daily MIT list, 24h local cache)
  • Explainable Fraud & Risk Scoring (0-100) with visual breakdown
  • Bulk Phone Extractor (--extract) from logs, CSVs, HTML, or text files
  • Format Permutation Engine (--variants) for OSINT/grep/forensics
  • Categorized Public OSINT, WhatsApp/Telegram, Maps & Spam Dork Links (--dorks)
  • Optional Official Live API Enrichment (Twilio Lookup v2 CNAM, Numverify, AbstractAPI)
  • Exports: Dark-Mode HTML Dossier, JSON, CSV, and TXT

Note: Telecom metadata reflects registered numbering-plan area, never live GPS or home address.
For authorized security research, fraud triage, and educational use only.
"""

from __future__ import annotations

import argparse
import base64
import csv
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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

__version__ = "2.0.0"

CASTLE_DISPOSABLE_URL = (
    "https://raw.githubusercontent.com/castle/disposable-phone-numbers/master/disposable-phone-numbers.txt"
)
CACHE_DIR = Path.home() / ".cache" / "phonescope"
DISPOSABLE_CACHE_FILE = CACHE_DIR / "castle_disposable.txt"
CACHE_TTL_SECONDS = 86400  # 24 hours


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
    def magenta(cls, text: str) -> str:
        return cls._wrap("95", text)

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
                                              |_|   v2.0.0 Global OSINT
"""

# Embedded TRAI/DoT 4-digit Indian Mobile Telecom Circle / State lookup (2,102 prefixes, 100% offline)
_IN_CIRCLE_NAMES = {
    "AP": "Andhra Pradesh & Telangana",
    "AS": "Assam",
    "BR": "Bihar & Jharkhand",
    "CH": "Chennai Metro, Tamil Nadu",
    "DL": "Delhi NCR",
    "GJ": "Gujarat",
    "HP": "Himachal Pradesh",
    "HR": "Haryana",
    "JK": "Jammu & Kashmir & Ladakh",
    "KA": "Karnataka",
    "KL": "Kerala & Lakshadweep",
    "KO": "Kolkata Metro, West Bengal",
    "MH": "Maharashtra & Goa",
    "MP": "Madhya Pradesh & Chhattisgarh",
    "MU": "Mumbai Metro, Maharashtra",
    "NE": "North East India (Arunachal, Manipur, Meghalaya, Mizoram, Nagaland, Tripura)",
    "OR": "Odisha",
    "PB": "Punjab & Chandigarh",
    "RJ": "Rajasthan",
    "TN": "Tamil Nadu & Puducherry",
    "UE": "Uttar Pradesh (East)",
    "UP": "Uttar Pradesh",
    "UW": "Uttar Pradesh (West) & Uttarakhand",
    "WB": "West Bengal & Sikkim"
}
_IN_PREFIX_B64 = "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"
_IN_PREFIX_MAP: Optional[Dict[str, str]] = None
_DISPOSABLE_SET: Optional[Set[str]] = None
_DISPOSABLE_SOURCE: str = "Not checked"


def lookup_india_telecom_circle(nsn: str) -> Optional[str]:
    """Resolve Indian 10-digit mobile number 4-digit MSC prefix to TRAI State / Metro Circle."""
    global _IN_PREFIX_MAP
    if _IN_PREFIX_MAP is None:
        try:
            _IN_PREFIX_MAP = json.loads(zlib.decompress(base64.b64decode(_IN_PREFIX_B64)).decode("utf-8"))
        except Exception:
            _IN_PREFIX_MAP = {}
    if len(nsn) >= 4:
        code = _IN_PREFIX_MAP.get(nsn[:4])
        if code:
            return _IN_CIRCLE_NAMES.get(code)
    return None


def load_disposable_feed(force_refresh: bool = False) -> Tuple[Set[str], str]:
    """Load Castle's daily-updated MIT disposable/burner SMS number list with 24h local cache."""
    global _DISPOSABLE_SET, _DISPOSABLE_SOURCE
    if _DISPOSABLE_SET is not None and not force_refresh:
        return _DISPOSABLE_SET, _DISPOSABLE_SOURCE

    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass

    # Use local cache if fresh (< 24 hours)
    if not force_refresh and DISPOSABLE_CACHE_FILE.is_file():
        age = time.time() - DISPOSABLE_CACHE_FILE.stat().st_mtime
        if age < CACHE_TTL_SECONDS:
            lines = DISPOSABLE_CACHE_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
            _DISPOSABLE_SET = {ln.strip() for ln in lines if ln.strip().startswith("+")}
            _DISPOSABLE_SOURCE = f"Castle Disposable SMS Feed (cached, {len(_DISPOSABLE_SET)} active burners)"
            return _DISPOSABLE_SET, _DISPOSABLE_SOURCE

    # Fetch fresh daily list from GitHub
    try:
        req = urllib.request.Request(
            CASTLE_DISPOSABLE_URL,
            headers={"User-Agent": f"PhoneScope/{__version__}"},
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
            nums = {ln.strip() for ln in text.splitlines() if ln.strip().startswith("+")}
            if nums:
                try:
                    DISPOSABLE_CACHE_FILE.write_text("\n".join(sorted(nums)) + "\n", encoding="utf-8")
                except OSError:
                    pass
                _DISPOSABLE_SET = nums
                _DISPOSABLE_SOURCE = f"Castle Disposable SMS Feed (live, {len(nums)} active burners)"
                return _DISPOSABLE_SET, _DISPOSABLE_SOURCE
    except Exception as exc:
        # Fallback to stale cache if offline
        if DISPOSABLE_CACHE_FILE.is_file():
            lines = DISPOSABLE_CACHE_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
            _DISPOSABLE_SET = {ln.strip() for ln in lines if ln.strip().startswith("+")}
            _DISPOSABLE_SOURCE = f"Castle Feed (offline cache, {len(_DISPOSABLE_SET)} numbers)"
            return _DISPOSABLE_SET, _DISPOSABLE_SOURCE
        _DISPOSABLE_SET = set()
        _DISPOSABLE_SOURCE = f"Unavailable ({exc})"
        return _DISPOSABLE_SET, _DISPOSABLE_SOURCE

    _DISPOSABLE_SET = set()
    _DISPOSABLE_SOURCE = "Empty feed"
    return _DISPOSABLE_SET, _DISPOSABLE_SOURCE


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


def generate_format_variants(e164: str, international: str, national: str) -> List[str]:
    """Generate common real-world formatting permutations for OSINT / log / grep searches."""
    digits = re.sub(r"\D", "", e164)
    nat_digits = re.sub(r"\D", "", national)
    dashed = re.sub(r"[\s()]+", "-", national).strip("-")
    dotted = re.sub(r"[\s()-]+", ".", national).strip(".")
    spaced = re.sub(r"[()-]+", " ", national).strip()
    spaced = re.sub(r"\s+", " ", spaced)
    candidates = [
        e164,
        digits,
        f"00{digits}",
        international,
        national,
        nat_digits,
        dashed,
        dotted,
        spaced,
    ]
    seen: Set[str] = set()
    unique: List[str] = []
    for c in candidates:
        c = c.strip()
        if c and c not in seen:
            seen.add(c)
            unique.append(c)
    return unique


def build_area_map_url(city_or_region: str, country_name: str) -> Optional[str]:
    """Build a clean OpenStreetMap link for the registered area-code city/state (not live GPS)."""
    if not city_or_region or city_or_region == "Not mapped in numbering plan":
        return None
    query = city_or_region.replace(" (Telecom Circle / State)", "").strip()
    if country_name and country_name.lower() not in query.lower():
        query = f"{query}, {country_name}"
    return "https://www.openstreetmap.org/search?query=" + urllib.parse.quote_plus(query)


def build_osint_dorks(e164: str, international: str, national: str) -> Dict[str, List[Dict[str, str]]]:
    """Generate categorized, URL-encoded public search & messaging links (zero scraping)."""
    digits_only = re.sub(r"\D", "", e164)
    national_digits = re.sub(r"\D", "", national)
    base_query = f'"{e164}" OR "{international}" OR "{national}"'
    if national_digits and national_digits != digits_only:
        base_query += f' OR "{national_digits}"'

    dork_specs = {
        "Direct Messaging Checks (Manual Open)": [
            ("WhatsApp Direct Link", "https://wa.me/", digits_only),
            ("Telegram Direct Link", "https://t.me/+", digits_only),
        ],
        "Public Business & Maps Listings": [
            ("Google Maps Public Business Search", "https://www.google.com/maps/search/?api=1&query=", international),
            ("Business Directories & Contact Pages", "https://www.google.com/search?q=", f'({base_query}) ("contact" OR "support" OR "office" OR "company" OR "address")'),
        ],
        "General Web": [
            ("Google Broad Search", "https://www.google.com/search?q=", base_query),
            ("DuckDuckGo Broad Search", "https://duckduckgo.com/?q=", base_query),
            ("Bing Broad Search", "https://www.bing.com/search?q=", base_query),
        ],
        "Social & Developer Profiles": [
            ("LinkedIn / X / GitHub", "https://www.google.com/search?q=", f'({base_query}) (site:linkedin.com OR site:x.com OR site:twitter.com OR site:github.com)'),
            ("Facebook / Instagram", "https://www.google.com/search?q=", f'({base_query}) (site:facebook.com OR site:instagram.com)'),
            ("Telegram / WhatsApp Web Mentions", "https://www.google.com/search?q=", f'"{digits_only}" (site:t.me OR site:wa.me)'),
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
        encoded[category] = []
        for label, base_url, query in items:
            url = (base_url + query) if base_url in {"https://wa.me/", "https://t.me/+"} else (base_url + urllib.parse.quote_plus(query))
            encoded[category].append({"label": label, "query": query, "url": url})
    return encoded


def query_optional_apis(e164: str) -> Dict[str, Any]:
    """Query optional user-configured official APIs (Twilio CNAM, Numverify, AbstractAPI)."""
    enrichment: Dict[str, Any] = {}
    digits = e164.lstrip("+")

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
                headers={"Authorization": f"Basic {auth_b64}", "User-Agent": f"PhoneScope/{__version__}"},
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


def compute_risk_assessment(
    is_valid: bool,
    num_type_code: int,
    is_disposable: bool,
    area_parts: Dict[str, Optional[str]],
    city_or_region: str,
) -> Dict[str, Any]:
    """Compute an explainable, auditable 0-100 risk score with clear contributing signals."""
    score = 0
    reasons: List[str] = []

    if is_disposable:
        score += 65
        reasons.append("+65 Matched active disposable/burner SMS threat feed (Castle)")
    if not is_valid:
        score += 35
        reasons.append("+35 Invalid phone number pattern for its assigned region")
    if num_type_code == PhoneNumberType.VOIP:
        score += 30
        reasons.append("+30 VoIP / virtual internet line (higher spoofing or burner probability)")
    elif num_type_code == PhoneNumberType.PREMIUM_RATE:
        score += 25
        reasons.append("+25 Premium-rate billing number")
    elif num_type_code == PhoneNumberType.TOLL_FREE:
        score += 10
        reasons.append("+10 Toll-free commercial/service number")
    elif num_type_code == PhoneNumberType.UNKNOWN:
        score += 15
        reasons.append("+15 Unclassified telecom line type")

    if area_parts.get("area_code_type") == "Geographical Area Code":
        reasons.append(f"+0  Geographically assigned area code ({area_parts['area_code']} -> {city_or_region})")
    if not reasons:
        reasons.append("+0  Standard valid telecom numbering allocation")

    score = min(100, score)
    if score >= 60:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {"score": score, "level": level, "reasons": reasons}


def analyze_number(
    raw_input: str,
    default_region: Optional[str] = None,
    include_dorks: bool = False,
    include_variants: bool = False,
    check_disposable: bool = False,
    use_apis: bool = False,
) -> Dict[str, Any]:
    """Parse and analyze any worldwide phone number with full offline + optional live intelligence."""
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
            f"or '+919864012345', or pass --region (e.g., --region US)."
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

    # Resolve India TRAI State / Metro Circle when libphonenumber only returns "India"
    if iso_region == "IN" and city_or_region.lower() in {"india", "not mapped in numbering plan", ""}:
        in_circle = lookup_india_telecom_circle(national_significant_number(parsed))
        if in_circle:
            city_or_region = f"{in_circle} (Telecom Circle / State)"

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

    is_disposable = False
    disposable_source = "Not checked (use --disposable or --full)"
    if check_disposable:
        disp_set, disposable_source = load_disposable_feed()
        is_disposable = e164 in disp_set

    risk = compute_risk_assessment(is_valid, num_type_code, is_disposable, area_parts, city_or_region)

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
            "disposable_check": {
                "checked": check_disposable,
                "is_disposable_burner": is_disposable,
                "source": disposable_source,
            },
            "risk": risk,
        }
    )

    if include_variants:
        result["format_variants"] = generate_format_variants(e164, international, national)

    if include_dorks:
        result["osint_dorks"] = build_osint_dorks(e164, international, national)

    if use_apis:
        api_data = query_optional_apis(e164)
        result["api_enrichment"] = api_data if api_data else {
            "info": "No API keys detected. Set TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN, NUMVERIFY_API_KEY, or ABSTRACT_API_KEY."
        }

    return result


def extract_numbers_from_file(file_path: Path, default_region: Optional[str] = None) -> List[str]:
    """Scan any text, log, HTML, or CSV file and extract deduplicated global phone numbers."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    region = default_region.strip().upper() if default_region else "US"
    found: List[str] = []
    seen: Set[str] = set()
    for match in phonenumbers.PhoneNumberMatcher(text, region):
        e164 = phonenumbers.format_number(match.number, phonenumbers.PhoneNumberFormat.E164)
        if e164 not in seen:
            seen.add(e164)
            found.append(e164)
    return found


def print_supported_countries() -> None:
    """List all supported global ISO region codes and their calling codes."""
    regions = sorted(phonenumbers.SUPPORTED_REGIONS)
    print(Colors.cyan(f"Supported Global Regions ({len(regions)} countries & territories):"))
    cols = [f"{r} (+{phonenumbers.country_code_for_region(r)})" for r in regions]
    for i in range(0, len(cols), 6):
        print("  " + "  ".join(f"{item:<11}" for item in cols[i : i + 6]))


def render_risk_bar(score: int, level: str) -> str:
    filled = round(score / 10)
    bar = "[" + ("#" * filled) + ("-" * (10 - filled)) + f"] {score}/100 ({level})"
    if level == "HIGH":
        return Colors.red(bar)
    if level == "MEDIUM":
        return Colors.yellow(bar)
    return Colors.green(bar)


def print_result(data: Dict[str, Any]) -> None:
    """Pretty-print a single analysis result to the terminal."""
    print(Colors.cyan("=" * 66))
    print(f"{Colors.bold('Target Input:')} {data.get('input')}")

    if not data.get("parsed"):
        print(f"{Colors.red('[!] Error:')} {data.get('error')}")
        print(Colors.cyan("=" * 66))
        return

    valid_badge = Colors.green("VALID") if data["is_valid"] else Colors.red("INVALID")
    possible_badge = Colors.green("YES") if data["is_possible"] else Colors.yellow("NO")
    fmts = data["formats"]
    meta = data["metadata"]
    risk = data["risk"]
    disp = data["disposable_check"]

    print(f"{Colors.bold('Status:')}       {valid_badge}  |  Possible: {possible_badge} ({data['possible_reason']})")
    print(f"{Colors.bold('Risk Score:')}   {render_risk_bar(risk['score'], risk['level'])}")
    print(Colors.cyan("-" * 66))

    print(Colors.bold("[ Formats & Dialing ]"))
    print(f"  E.164         : {Colors.green(fmts['e164'])}")
    print(f"  International : {fmts['international']}")
    print(f"  National      : {fmts['national']}")
    print(f"  RFC3966 URI   : {fmts['rfc3966']}")
    df = fmts["dial_from"]
    print(f"  Dial From     : US: {df['US']} | UK: {df['GB']} | DE: {df['DE']} | IN: {df['IN']}")

    print(Colors.bold("\n[ Telecom & Registered Area Metadata ]"))
    print(f"  Country       : {meta['country_name']} ({meta['country_code']} / ISO: {meta['iso_region']})")
    print(f"  City / State  : {Colors.green(meta['city_or_region'])}")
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

    print(Colors.bold("\n[ Threat & Risk Breakdown ]"))
    if disp["checked"]:
        burner_str = Colors.red("YES — ACTIVE DISPOSABLE / BURNER SMS") if disp["is_disposable_burner"] else Colors.green("No match")
        print(f"  Burner Check  : {burner_str} ({disp['source']})")
    for rsn in risk["reasons"]:
        print(f"  • {Colors.yellow(rsn)}")

    if "format_variants" in data:
        print(Colors.bold("\n[ Search / Grep Format Variants ]"))
        print("  " + "  |  ".join(data["format_variants"]))

    if "api_enrichment" in data:
        print(Colors.bold("\n[ Live API / CNAM Enrichment ]"))
        for provider, payload in data["api_enrichment"].items():
            print(f"  {provider}: {json.dumps(payload)}")

    if "osint_dorks" in data:
        print(Colors.bold("\n[ Public OSINT, Messaging & Business Links ]"))
        for category, links in data["osint_dorks"].items():
            print(f"  {Colors.cyan(category)}:")
            for item in links:
                print(f"    - {item['label']}:")
                print(f"      {Colors.dim(item['url'])}")

    print(Colors.dim("\nNote: Registered area/circle reflects telecom allocation (pre-MNP), never live GPS or home address."))
    print(Colors.cyan("=" * 66))


def build_html_report(results: List[Dict[str, Any]], stamp: str) -> str:
    """Build a sleek, zero-dependency, dark-mode HTML OSINT Dossier for Android/PC browsers."""
    total = len(results)
    valid_cnt = sum(1 for r in results if r.get("is_valid"))
    high_risk = sum(1 for r in results if (r.get("risk") or {}).get("level") == "HIGH")
    burners = sum(1 for r in results if (r.get("disposable_check") or {}).get("is_disposable_burner"))

    cards_html: List[str] = []
    for r in results:
        if not r.get("parsed"):
            cards_html.append(
                f'<div class="card err"><h3>{html.escape(str(r.get("input")))}</h3>'
                f'<p>{html.escape(str(r.get("error")))}</p></div>'
            )
            continue
        fmts = r["formats"]
        meta = r["metadata"]
        risk = r["risk"]
        disp = r["disposable_check"]
        badge_cls = risk["level"].lower()
        map_btn = (
            f'<a class="btn" target="_blank" href="{html.escape(meta["area_map_url"])}">Open Area Map</a>'
            if meta.get("area_map_url") else ""
        )
        dorks_html = ""
        if "osint_dorks" in r:
            links_parts = []
            for cat, links in r["osint_dorks"].items():
                btns = "".join(
                    f'<a class="btn-sm" target="_blank" href="{html.escape(it["url"])}">{html.escape(it["label"])}</a>'
                    for it in links
                )
                links_parts.append(f'<div class="dork-cat"><strong>{html.escape(cat)}:</strong><div class="btn-row">{btns}</div></div>')
            dorks_html = f'<div class="dorks"><h4>Public OSINT &amp; Messaging Links</h4>{"".join(links_parts)}</div>'

        reasons_li = "".join(f"<li>{html.escape(x)}</li>" for x in risk["reasons"])
        burner_badge = (
            '<span class="pill high">BURNER SMS MATCH</span>'
            if disp.get("is_disposable_burner")
            else ('<span class="pill low">Not on Burner List</span>' if disp.get("checked") else "")
        )
        cards_html.append(f"""
        <div class="card">
          <div class="card-head">
            <div>
              <h2>{html.escape(fmts['e164'])}</h2>
              <span class="sub">{html.escape(fmts['international'])} &middot; {html.escape(meta['country_name'])} ({html.escape(meta['iso_region'])})</span>
            </div>
            <div class="badges">
              <span class="pill {badge_cls}">RISK {risk['score']}/100 ({risk['level']})</span>
              {burner_badge}
            </div>
          </div>
          <div class="grid">
            <div><span>City / State</span><strong>{html.escape(meta['city_or_region'])}</strong></div>
            <div><span>Carrier (Orig)</span><strong>{html.escape(meta['carrier_original'])}</strong></div>
            <div><span>Line Type</span><strong>{html.escape(meta['line_type'])}</strong></div>
            <div><span>Area / NDC</span><strong>{html.escape(str(meta['area_code'] or 'N/A'))}</strong></div>
            <div><span>Timezones</span><strong>{html.escape(', '.join(meta['local_times'] or meta['timezones']) or 'N/A')}</strong></div>
            <div><span>Validation</span><strong>{'VALID' if r['is_valid'] else 'INVALID'} ({html.escape(r['possible_reason'])})</strong></div>
          </div>
          <ul class="reasons">{reasons_li}</ul>
          <div class="actions">{map_btn}</div>
          {dorks_html}
        </div>
        """)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhoneScope v{__version__} OSINT Report ({stamp})</title>
<style>
  :root {{ --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --cyan:#58a6ff; --green:#3fb950; --yellow:#d29922; --red:#f85149; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.5; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }}
  h1 {{ margin:0; font-size:1.5rem; color:var(--cyan); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:22px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
  .kpi span {{ display:block; font-size:.8rem; color:var(--muted); }}
  .kpi strong {{ font-size:1.4rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:18px; }}
  .card.err {{ border-color:var(--red); }}
  .card-head {{ display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:10px; margin-bottom:14px; }}
  .card-head h2 {{ margin:0; font-size:1.25rem; }}
  .sub {{ color:var(--muted); font-size:.9rem; }}
  .pill {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:.78rem; font-weight:700; margin-left:6px; }}
  .pill.low {{ background:rgba(63,185,80,.18); color:var(--green); }}
  .pill.medium {{ background:rgba(210,153,34,.2); color:var(--yellow); }}
  .pill.high {{ background:rgba(248,81,73,.2); color:var(--red); }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:10px; margin-bottom:12px; }}
  .grid div {{ background:#0d1117; border:1px solid var(--border); border-radius:8px; padding:10px; }}
  .grid span {{ display:block; font-size:.75rem; color:var(--muted); text-transform:uppercase; }}
  .reasons {{ margin:10px 0; padding-left:18px; color:var(--yellow); font-size:.9rem; }}
  .actions {{ margin-top:10px; }}
  .btn, .btn-sm {{ display:inline-block; text-decoration:none; color:#fff; background:#1f6feb; padding:7px 12px; border-radius:6px; font-size:.85rem; margin:4px 6px 4px 0; }}
  .btn-sm {{ background:#21262d; border:1px solid var(--border); color:var(--cyan); font-size:.8rem; padding:5px 9px; }}
  .btn-sm:hover {{ background:#30363d; }}
  .dorks {{ margin-top:14px; border-top:1px solid var(--border); padding-top:12px; }}
  .dorks h4 {{ margin:0 0 8px 0; font-size:.95rem; color:var(--cyan); }}
  .dork-cat {{ margin-bottom:8px; font-size:.85rem; }}
  footer {{ text-align:center; color:var(--muted); font-size:.8rem; margin-top:24px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>PhoneScope v{__version__} &mdash; Intelligence Dossier</h1>
    <span class="sub">Generated: {html.escape(stamp)} UTC</span>
  </header>
  <div class="kpis">
    <div class="kpi"><span>Total Analyzed</span><strong>{total}</strong></div>
    <div class="kpi"><span>Valid Numbers</span><strong style="color:var(--green)">{valid_cnt}</strong></div>
    <div class="kpi"><span>High Risk</span><strong style="color:var(--red)">{high_risk}</strong></div>
    <div class="kpi"><span>Burner SMS Matches</span><strong style="color:var(--yellow)">{burners}</strong></div>
  </div>
  {"".join(cards_html)}
  <footer>PhoneScope Global OSINT &mdash; Registered telecom area/circle only (never live GPS or home address). For authorized research &amp; fraud triage.</footer>
</div>
</body>
</html>
"""


def export_reports(results: List[Dict[str, Any]], fmt: str, out_dir: Path) -> List[Path]:
    """Export results to HTML, JSON, CSV, and/or TXT inside out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    saved: List[Path] = []
    formats = ["html", "json", "csv", "txt"] if fmt == "all" else [fmt]

    if "html" in formats:
        p = out_dir / f"phonescope_{stamp}.html"
        p.write_text(build_html_report(results, stamp), encoding="utf-8")
        saved.append(p)

    if "json" in formats:
        p = out_dir / f"phonescope_{stamp}.json"
        p.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        saved.append(p)

    if "csv" in formats:
        p = out_dir / f"phonescope_{stamp}.csv"
        fieldnames = [
            "input", "parsed", "is_valid", "risk_score", "risk_level", "is_disposable_burner",
            "e164", "international", "country_name", "iso_region", "city_or_region",
            "area_code", "subscriber_number", "carrier_original", "line_type",
            "timezones", "area_map_url", "caller_name_cnam", "error",
        ]
        with p.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                fmts = r.get("formats", {})
                meta = r.get("metadata", {})
                risk = r.get("risk", {})
                disp = r.get("disposable_check", {})
                cnam_val = ((r.get("api_enrichment") or {}).get("twilio_lookup_v2") or {}).get("caller_name") or ""
                writer.writerow({
                    "input": r.get("input", ""),
                    "parsed": r.get("parsed", False),
                    "is_valid": r.get("is_valid", ""),
                    "risk_score": risk.get("score", ""),
                    "risk_level": risk.get("level", ""),
                    "is_disposable_burner": disp.get("is_disposable_burner", ""),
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
                    "error": r.get("error", ""),
                })
        saved.append(p)

    if "txt" in formats:
        p = out_dir / f"phonescope_{stamp}.txt"
        lines: List[str] = [f"PhoneScope v{__version__} Report ({stamp})", "=" * 58]
        for r in results:
            lines.append(f"Input: {r.get('input')}")
            if not r.get("parsed"):
                lines.append(f"  Error: {r.get('error')}")
            else:
                fmts = r["formats"]
                meta = r["metadata"]
                risk = r["risk"]
                disp = r["disposable_check"]
                lines.append(f"  Valid        : {r['is_valid']} ({r['possible_reason']})")
                lines.append(f"  Risk Score   : {risk['score']}/100 ({risk['level']})")
                if disp["checked"]:
                    lines.append(f"  Burner SMS   : {disp['is_disposable_burner']} ({disp['source']})")
                lines.append(f"  E.164        : {fmts['e164']}")
                lines.append(f"  Country      : {meta['country_name']} ({meta['iso_region']})")
                lines.append(f"  City / State : {meta['city_or_region']}")
                if meta["area_code"]:
                    lines.append(f"  Area / NDC   : {meta['area_code']} ({meta['area_code_type']})")
                lines.append(f"  Carrier      : {meta['carrier_original']}")
                lines.append(f"  Line Type    : {meta['line_type']}")
                lines.append(f"  Timezones    : {', '.join(meta['timezones'])}")
                if meta["area_map_url"]:
                    lines.append(f"  Area Map     : {meta['area_map_url']}")
                lines.append(f"  Risk Reasons : {'; '.join(risk['reasons'])}")
            lines.append("-" * 58)
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        saved.append(p)

    return saved


def interactive_menu() -> None:
    """Beginner-friendly interactive Termux menu."""
    print(Colors.cyan(BANNER))
    print(Colors.dim("  240+ Countries | TRAI India State/Circles | Burner SMS Feed | HTML Dossiers\n"))

    while True:
        print(Colors.bold("Select an option:"))
        print("  [1] Quick global lookup (city/state, carrier, timezone, risk score)")
        print("  [2] Full OSINT scan (burner SMS check + OSINT/WhatsApp/Maps links + variants)")
        print("  [3] Extract & analyze all phone numbers from a text/log/HTML file")
        print("  [4] Batch scan phone numbers from a list file (one per line)")
        print("  [5] Official API / CNAM lookup (Twilio / Numverify / Abstract)")
        print("  [6] List all 240+ supported ISO country & calling codes")
        print("  [0] Exit")

        try:
            choice = input(Colors.cyan("\nphonescope > ")).strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting PhoneScope.")
            return

        if choice == "0":
            print("Goodbye!")
            return
        if choice == "6":
            print_supported_countries()
            print()
            continue

        if choice in {"1", "2", "5"}:
            try:
                num = input("Enter global phone number (e.g., +16502530000 or +919864012345): ").strip()
                reg = input("Optional 2-letter region for local numbers (Enter to auto-detect): ").strip() or None
            except (KeyboardInterrupt, EOFError):
                print("\nCancelled.")
                continue

            res = analyze_number(
                num,
                default_region=reg,
                include_dorks=(choice in {"2", "5"}),
                include_variants=(choice == "2"),
                check_disposable=(choice in {"2", "5"}),
                use_apis=(choice == "5"),
            )
            print_result(res)

            try:
                save_ans = input("Export report? (html/json/csv/txt/all or Enter to skip): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                save_ans = ""
            if save_ans in {"html", "json", "csv", "txt", "all"}:
                files = export_reports([res], save_ans, Path("reports"))
                for f in files:
                    print(Colors.green(f"[+] Saved: {f}"))

        elif choice in {"3", "4"}:
            try:
                file_path = input("Path to input file: ").strip()
                reg = input("Default 2-letter region for local numbers (Enter for US): ").strip() or "US"
            except (KeyboardInterrupt, EOFError):
                print("\nCancelled.")
                continue

            path_obj = Path(file_path).expanduser()
            if not path_obj.is_file():
                print(Colors.red(f"[!] File not found: {path_obj}\n"))
                continue

            if choice == "3":
                numbers = extract_numbers_from_file(path_obj, reg)
                print(Colors.green(f"[+] Extracted {len(numbers)} unique phone number(s) from {path_obj.name}\n"))
            else:
                numbers = [
                    ln.strip()
                    for ln in path_obj.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                ]

            if not numbers:
                print(Colors.yellow("[!] No phone numbers found.\n"))
                continue

            batch_results = [
                analyze_number(n, default_region=reg, check_disposable=True, include_dorks=True)
                for n in numbers
            ]
            for r in batch_results:
                print_result(r)
            files = export_reports(batch_results, "all", Path("reports"))
            for f in files:
                print(Colors.green(f"[+] Batch report saved: {f}"))
        else:
            print(Colors.red("[!] Invalid choice. Enter 0-6.\n"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phonescope",
        description="PhoneScope v2.0.0: Global Phone OSINT, Risk Scoring, Burner SMS Detection & Metadata Toolkit.",
    )
    parser.add_argument("number", nargs="?", help="Global phone number (e.g., +16502530000, +919864012345, 00442079460958)")
    parser.add_argument("-r", "--region", help="Default ISO-2 region code for local numbers without '+' (e.g., US, IN, GB)")
    parser.add_argument("-f", "--file", help="Batch-scan phone numbers from a list file (one per line)")
    parser.add_argument("-x", "--extract", help="Auto-extract and analyze all phone numbers inside any text/log/HTML/CSV file")
    parser.add_argument("--full", action="store_true", help="Enable all free intelligence modules (--disposable + --dorks + --variants)")
    parser.add_argument("--disposable", action="store_true", help="Check against Castle's daily disposable/burner SMS threat feed")
    parser.add_argument("-d", "--dorks", action="store_true", help="Generate categorized public OSINT, WhatsApp/Telegram & business links")
    parser.add_argument("--variants", action="store_true", help="Print formatting permutations for log/grep/OSINT searches")
    parser.add_argument("--api", action="store_true", help="Query optional Twilio CNAM / Numverify / AbstractAPI keys")
    parser.add_argument(
        "-e", "--export",
        choices=["html", "json", "csv", "txt", "all"],
        help="Export reports into ./reports/ (includes dark-mode HTML dossier)",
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

    if not args.number and not args.file and not args.extract:
        interactive_menu()
        return 0

    do_dorks = args.dorks or args.full
    do_variants = args.variants or args.full
    do_disp = args.disposable or args.full

    targets: List[str] = []
    if args.extract:
        p = Path(args.extract).expanduser()
        if not p.is_file():
            print(f"[!] File not found: {p}", file=sys.stderr)
            return 1
        targets = extract_numbers_from_file(p, args.region)
        if not args.json_stdout:
            print(Colors.green(f"[+] Extracted {len(targets)} unique number(s) from {p.name}"))
    elif args.file:
        p = Path(args.file).expanduser()
        if not p.is_file():
            print(f"[!] File not found: {p}", file=sys.stderr)
            return 1
        targets = [
            ln.strip()
            for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
    elif args.number:
        targets = [args.number]

    results = [
        analyze_number(
            t,
            default_region=args.region,
            include_dorks=do_dorks,
            include_variants=do_variants,
            check_disposable=do_disp,
            use_apis=args.api,
        )
        for t in targets
    ]

    if args.json_stdout:
        print(json.dumps(results if len(results) > 1 else (results[0] if results else {}), indent=2, ensure_ascii=False))
    else:
        for res in results:
            print_result(res)

    if args.export and results:
        saved = export_reports(results, args.export, Path(args.out_dir))
        if not args.json_stdout:
            for s in saved:
                print(Colors.green(f"[+] Report exported: {s}"))

    return 0


if __name__ == "__main__":
    sys.exit(main())
