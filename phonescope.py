#!/usr/bin/env python3
"""
PhoneScope v2.0.1 - Global Phone Number OSINT, Risk & Metadata Toolkit (Termux & Linux)
Zero-bloat, single-file, pure-Python intelligence engine supporting 240+ countries:
  • Offline Global Telecom Metadata + 2,554 TRAI Indian State/Metro Circle prefixes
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

__version__ = "2.0.1"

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
                                              |_|   v2.0.1 Global OSINT
"""

# Embedded TRAI/DoT 4-digit Indian Mobile Telecom Circle / State lookup (2,554 prefixes, 100% offline)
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
            if "/" in code:
                names = [_IN_CIRCLE_NAMES.get(part, part) for part in code.split("/")]
                return " / ".join(names)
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
                    if phonenumbers.is_valid_number(candidate):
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

    if "pdf" in formats:
        try:
            from io import BytesIO
            from reportlab.lib import colors as rl_colors
            from reportlab.lib.pagesizes import letter
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

            pdf_path = out_dir / f"phonescope_{stamp}.pdf"
            buf = BytesIO()
            doc = SimpleDocTemplate(buf, pagesize=letter, title=f"PhoneScope v{__version__} Report")
            styles = getSampleStyleSheet()
            story = [
                Paragraph(f"<b>PhoneScope v{__version__} — Phone Intelligence Report</b>", styles["Title"]),
                Paragraph(f"Generated: {stamp} | Entries: {len(results)} | Version: {__version__}", styles["Normal"]),
                Spacer(1, 12),
            ]
            rows = [["Input", "E.164", "Country", "Carrier", "Line Type", "Risk"]]
            for r in results:
                if not r.get("parsed"):
                    rows.append([str(r.get("input", "")), "INVALID", "-", "-", "-", r.get("error", "Parse error")])
                else:
                    fmts = r["formats"]
                    meta = r["metadata"]
                    risk = r["risk"]
                    rows.append([
                        str(r.get("input", "")),
                        str(fmts.get("e164", "")),
                        f"{meta.get('country_name', '')} ({meta.get('iso_region', '')})",
                        str(meta.get("carrier_original", "")),
                        str(meta.get("line_type", "")),
                        f"{risk.get('score', 0)}/100 ({risk.get('level', '')})",
                    ])
            tbl = Table(rows, repeatRows=1)
            tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), rl_colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), rl_colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, rl_colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [rl_colors.white, rl_colors.HexColor("#f8fafc")]),
            ]))
            story.append(tbl)
            doc.build(story)
            pdf_path.write_bytes(buf.getvalue())
            saved.append(pdf_path)
        except Exception as exc:
            print(f"[!] PDF export skipped (install reportlab): {exc}", file=sys.stderr)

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
        description="PhoneScope v2.0.1: Global Phone OSINT, Risk Scoring, Burner SMS Detection & Metadata Toolkit.",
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
        choices=["html", "json", "csv", "txt", "pdf", "all"],
        help="Export reports into ./reports/ (supports HTML, JSON, CSV, TXT, PDF, or all)",
    )
    parser.add_argument("-o", "--out-dir", default="reports", help="Output directory for exported reports")
    parser.add_argument("--countries", action="store_true", help="List all 240+ supported ISO country & calling codes")
    parser.add_argument("--json", action="store_true", dest="json_stdout", help="Print raw JSON output to stdout")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    parser.add_argument("--dashboard", action="store_true", help="Launch the PhoneScope v2.0.1 Intelligence, Geospatial & Digital Forensics web dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface for --dashboard (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port for --dashboard (default: 8080)")
    parser.add_argument("--seed-demo", action="store_true", help="Seed safe synthetic demonstration case (DEMO-CASE-2026-001) into the platform database")
    parser.add_argument("--db", help="Optional custom SQLite database path for platform persistence")
    parser.add_argument("--compare", nargs="+", metavar="NUMBER", help="Compare two or more phone numbers side-by-side with source attribution & confidence")
    parser.add_argument("--case-id", help="Attach CLI phone lookup(s) to a forensic investigation case ID in the platform database")
    parser.add_argument("--offline", action="store_true", help="Run strictly offline (disables remote burner feed & paid APIs; uses local numbering/TRAI/SQLite)")
    parser.add_argument("--lite-server", action="store_true", help="Force pure-Python stdlib dashboard server (Termux ARM64 zero-native-dependency mode)")
    parser.add_argument("--termux-location", action="store_true", help="Read this Android device's own GPS fix via official Termux:API (termux-location)")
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

    db_path = Path(args.db).expanduser() if getattr(args, "db", None) else None

    if getattr(args, "seed_demo", False):
        from phonescope_core.demo_seed import seed_safe_demo_data
        seeded = seed_safe_demo_data(db_path=db_path)
        if not args.json_stdout:
            print(Colors.green(f"[+] Safe demo dataset ready: {seeded.get('case_id')} (v{__version__})"))
        if not getattr(args, "dashboard", False) and not args.number and not args.file and not args.extract and not getattr(args, "compare", None):
            if args.json_stdout:
                print(json.dumps(seeded, indent=2, ensure_ascii=False))
            return 0

    if getattr(args, "termux_location", False):
        from phonescope_core.termux_location import get_termux_self_location
        fix = get_termux_self_location()
        if args.json_stdout:
            print(json.dumps(fix, indent=2, ensure_ascii=False))
        elif fix.get("available"):
            print(Colors.green(f"[+] {fix['source_label']}"))
            print(f"    Coordinates : {fix['latitude']:.6f}, {fix['longitude']:.6f}")
            print(f"    Accuracy    : {fix.get('accuracy_m')} m | Provider: {fix.get('provider')}")
            print(f"    Timestamp   : {fix['timestamp_utc']}")
        else:
            print(Colors.yellow(f"[!] {fix['status']}: {fix.get('error')}"))
            if fix.get("guidance"):
                print(Colors.dim(f"    Guidance: {fix['guidance']}"))
        return 0 if fix.get("available") else 1

    if getattr(args, "dashboard", False):
        use_lite = getattr(args, "lite_server", False)
        if not use_lite:
            try:
                import uvicorn
                from phonescope_core.web_app import create_app
                app = create_app(db_path=db_path)
                print(Colors.green(f"[+] Launching PhoneScope v{__version__} Intelligence Platform at http://{args.host}:{args.port}"))
                uvicorn.run(app, host=args.host, port=args.port, log_level="info")
                return 0
            except ImportError:
                print(Colors.yellow("[i] FastAPI/Uvicorn not installed; switching to pure-Python Termux Lite Dashboard server..."))
        from phonescope_core.lite_server import run_lite_server
        run_lite_server(host=args.host, port=args.port, db_path=db_path)
        return 0

    is_offline = getattr(args, "offline", False)
    use_apis_flag = False if is_offline else args.api

    if getattr(args, "compare", None):
        from phonescope_core.phone_intel import compare_phone_numbers
        comparison = compare_phone_numbers(
            args.compare,
            default_region=args.region,
            check_disposable=args.disposable or args.full,
            use_apis=use_apis_flag,
        )
        if args.json_stdout:
            print(json.dumps(comparison, indent=2, ensure_ascii=False))
        else:
            print(Colors.cyan(f"\nPhoneScope v{__version__} — Multi-Number Intelligence Comparison ({comparison['total_submitted']} numbers)"))
            for rec in comparison["records"]:
                fmts = rec.get("formats") or {}
                meta = rec.get("metadata") or {}
                risk = rec.get("risk") or {}
                conf = rec.get("confidence") or {}
                print(
                    f"  • {fmts.get('e164', rec.get('input'))} | {meta.get('country_name', 'Unknown')} | "
                    f"{meta.get('carrier_original', 'Unknown')} | {meta.get('line_type', 'Unknown')} | "
                    f"Risk: {risk.get('score', 0)}/100 ({risk.get('level', 'N/A')}) | "
                    f"Confidence: {int(conf.get('score', 0) * 100)}%"
                )
            shared = comparison.get("shared_attributes") or {}
            print(Colors.dim(f"  Shared Countries: {shared.get('shared_countries', [])} | Shared Carriers: {shared.get('shared_carriers', [])}"))
        return 0

    if not args.number and not args.file and not args.extract:
        interactive_menu()
        return 0

    is_offline = getattr(args, "offline", False)
    do_dorks = args.dorks or args.full
    do_variants = args.variants or args.full
    do_disp = False if is_offline else (args.disposable or args.full)
    use_apis_flag = False if is_offline else args.api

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
            use_apis=use_apis_flag,
        )
        for t in targets
    ]

    if args.json_stdout:
        print(json.dumps(results if len(results) > 1 else (results[0] if results else {}), indent=2, ensure_ascii=False))
    else:
        for res in results:
            print_result(res)

    if getattr(args, "case_id", None) and targets:
        from phonescope_core.phone_intel import investigate_phone_number
        for t in targets:
            investigate_phone_number(
                raw_number=t,
                default_region=args.region,
                case_id=args.case_id,
                check_disposable=do_disp,
                include_dorks=do_dorks,
                include_variants=do_variants,
                use_apis=use_apis_flag,
                actor="cli",
                db_path=db_path,
            )
        if not args.json_stdout:
            print(Colors.green(f"[+] Recorded {len(targets)} phone intelligence record(s) under case {args.case_id}"))

    if args.export and results:
        saved = export_reports(results, args.export, Path(args.out_dir))
        if not args.json_stdout:
            for s in saved:
                print(Colors.green(f"[+] Report exported: {s}"))

    return 0


if __name__ == "__main__":
    sys.exit(main())
