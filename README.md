# PhoneScope `v2.0.1` — Digital Intelligence, Phone OSINT, Geospatial Intelligence & Digital Forensics Platform

[![Version](https://img.shields.io/badge/version-2.0.1-0ea5e9.svg)](#)
[![Python](https://img.shields.io/badge/python-3.10%2B-3b82f6.svg)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-27%2F27%20passing-10b981.svg)](#testing-instructions)
[![Security](https://img.shields.io/badge/GPS-Consent--Gated%20Only-f59e0b.svg)](#security-ethics--legal-boundaries)

**PhoneScope (`v2.0.1`)** is an integrated open-source **Digital Intelligence, Phone Number OSINT, Authorized Real-Time Location & Geospatial Intelligence, and Digital Forensics** platform engineered by **Rashid (`@metopq`)**.

Built directly inside the existing `v2.0.1` repository with **100% backward compatibility** for every original `phonescope.py` CLI command and interactive menu option, PhoneScope unifies three investigative pillars into a single dark-mode web workspace, REST API, optional Android explicit-consent companion app, and command-line toolkit.

> **Technical & Ethical Boundary:** Phone numbers alone **cannot** reveal a person's live GPS coordinates or physical home address. PhoneScope strictly distinguishes **Verified**, **Provider-Supplied**, **Inferred**, and **Unavailable** intelligence, and **only** ingests live GPS telemetry from devices whose owners have granted explicit opt-in consent with immediate one-click revocation. No covert tracking, spyware, SS7 exploitation, cell-tower triangulation, IMSI-catcher, or SIM-cloning functionality is implemented.

---

## 📸 Live Application Demo

All screenshots below were captured directly from the running PhoneScope `v2.0.1` platform seeded with the clearly labeled synthetic demonstration case **`DEMO-CASE-2026-001`** (using public numbering-plan test numbers and a synthetic San Francisco waterfront route — zero real personal data).

### Live Walkthrough Demo
![PhoneScope v2.0.1 Interactive Walkthrough](docs/screenshots/phonescope-demo.gif)

### 1. Intelligence Dashboard Overview
Unified dark-mode investigative command center featuring active case KPIs, interactive global authorized-device map, live device consent & battery status, SHA-256 evidence vault status, recent phone intelligence lookups, and chained audit-log activity.

![PhoneScope Intelligence Dashboard](docs/screenshots/dashboard.png)

### 2. Phone Number Investigation & Source Attribution
Global 240+ country numbering-plan validation, 2,554-prefix Indian TRAI telecom circle lookup, pre-MNP vs. live carrier portability comparison, confidence scoring, investigation notes, and strict 4-tier Source Attribution (`Verified`, `Provider-Supplied`, `Inferred`, `Unavailable`).

![Phone Number Investigation Workspace](docs/screenshots/phone-investigation.png)

![Detailed Phone Intelligence & 4-Tier Attribution](docs/screenshots/phone-intelligence.png)

### 3. Fraud Risk Analysis & Multi-Number Comparison
Explainable `0–100` fraud risk scoring (disposable/burner SMS threat feed, VoIP/toll-free/premium classification, numbering-plan validity) alongside side-by-side multi-number comparison for shared countries, carriers, and risk spread.

![Fraud Risk Analysis & Multi-Number Comparison](docs/screenshots/fraud-analysis.png)

### 4. Global Interactive Map & Authorized Live Location Intelligence
Consent-gated real-time GPS tracking supporting Street, Satellite, and Terrain map styles, device registration with explicit consent statements, immediate sharing revocation (`HTTP 403` enforcement), geofence perimeters (`ENTER`/`EXIT` alerts), and live battery/network/accuracy telemetry.

![Global Tactical Map — Satellite Overlay](docs/screenshots/global-map.png)

![Live Authorized Location & Consent Management](docs/screenshots/live-location.png)

### 5. Geospatial Analysis & Movement Timeline
Pure-Python DBSCAN spatial clustering, `0.005°` geographic density grids, Haversine distance & bearing calculations, DD/DMS/UTM coordinate conversion, interactive movement playback, and chronological GPS/geofence event logs.

![Geospatial Analysis — Clustering, Density & Coordinates](docs/screenshots/geospatial-analysis.png)

![Authorized Location Movement Timeline & Geofence Events](docs/screenshots/location-timeline.png)

### 6. Digital Forensics, Evidence Vault & Unified Investigation Timeline
End-to-end case management, read-only SHA-256 cryptographic evidence vault (preserving original files untouched with chain-of-custody ledger and tamper detection), cross-pillar explainable analytics with explicit uncertainty reporting, and unified chronological timeline reconstruction.

![Digital Forensics Workspace & Cross-Pillar Analytics](docs/screenshots/forensic-workspace.png)

![Read-Only SHA-256 Evidence Vault & Chain of Custody](docs/screenshots/evidence-management.png)

![Unified Chronological Investigation Timeline](docs/screenshots/investigation-timeline.png)

### 7. Forensic Report Generation (`PDF`, `HTML`, `JSON`, `CSV`, `TXT`) & CLI Compatibility
Court-structured forensic dossiers strictly separating **Section 1: Verified Facts & Cryptographic Evidence** from **Section 2: Analytical Interpretations & Technical Limitations**, plus full preservation of the original terminal CLI and interactive menu.

![Forensic Intelligence Report Generator & Live Preview](docs/screenshots/forensic-report.png)

<details>
<summary>Original CLI & Interactive Menu Screenshots (100% Preserved in v2.0.1)</summary>

![CLI Lookup](screenshot_cli_lookup.png)
![Interactive Menu](screenshot_interactive_menu.png)

</details>

---

## Core Capabilities

### Pillar 1: Phone OSINT & Telecom Intelligence
- **Preserved `phonescope.py` Engine:** 240+ ISO countries & calling codes, international validation (`phonenumbers`), 2,554 embedded TRAI Indian telecom circles, original carrier metadata, VoIP/line-type classification, Castle daily burner/disposable SMS feed, OSINT search dorks, formatting permutations, bulk `--file` / `--extract` scanning, optional Twilio CNAM / Numverify / AbstractAPI enrichment, and interactive CLI menu.
- **Upgraded Intelligence Engine (`phonescope_core/phone_intel.py`):**
  - 4-tier **Source Attribution** (`verified`, `provider_supplied`, `inferred`, `unavailable`) on every lookup.
  - Explainable **Confidence Scoring** (`0.00–1.00`) and **Fraud Risk Scoring** (`0–100`) with factor-by-factor reasons.
  - **Carrier & Number Portability Comparison** (`PRE_MNP_ONLY` vs. `CONFIRMED_UNPORTED` vs. `PORTED` when an authorized live API is configured).
  - **Multi-Number Comparison** (CLI `--compare` & dashboard batch comparison), persistent historical investigation records, and analyst notes.

### Pillar 2: Authorized Real-Time Location & Geospatial Intelligence
- **Consent-Gated Device Tracking (`phonescope_core/geospatial.py`):** Devices cannot be registered without `consent_granted=True` and a recorded consent statement. Each device receives a unique `psdev_*` sync token (`X-Device-Token`).
- **Immediate Sharing Revocation:** One-click revocation disables sharing immediately; any subsequent GPS submission receives `HTTP 403 Forbidden`, automatically halting the Android companion foreground service.
- **Geospatial Analytics:** Haversine distance & initial bearing, DD ↔ DMS ↔ UTM coordinate conversion, pure-Python **DBSCAN spatial clustering**, `0.005°` density grid, geofencing with automatic `ENTER`/`EXIT` alerts, and historical route playback.
- **Optional Android Companion (`android_companion/`):** Native Kotlin app with runtime `ACCESS_FINE_LOCATION` flow, mandatory consent checkbox, persistent foreground notification, battery/network/GPS accuracy telemetry sync to `/api/v1/location/ingest`, and instant Start/Stop controls.

### Pillar 3: Digital Forensics, Analytics & Case Management
- **Investigation Management (`phonescope_core/forensics.py`):** Unique case IDs, lead investigator tracking, linked phone lookups, authorized devices, and timestamped analyst notes.
- **Read-Only SHA-256 Evidence Vault:** Original files are never modified; ingested artifacts are copied into an isolated read-only vault (`chmod 0444`), hashed with SHA-256, tracked in a **Chain-of-Custody** ledger, and re-verified on demand to detect tampering.
- **Unified Timeline Reconstruction:** Merges phone lookups, authorized GPS fixes, geofence `ENTER`/`EXIT` events, evidence collection, and investigation notes into a filterable chronological timeline.
- **Explainable Analytical Engine (`phonescope_core/analytics.py`):** Cross-pillar summaries with explicit `uncertainties_and_limitations` disclosures.
- **Forensic Dossier Exports (`phonescope_core/reports.py`):** Generates **PDF** (ReportLab), **HTML**, **JSON**, **CSV**, and **TXT** reports with case metadata, SHA-256 hashes, data sources, confidence scores, methodology, and clear separation of verified facts vs. analytical interpretations.

---

## Architecture Overview

```text
phonescope/
├── phonescope.py                 # Original v2.0.1 CLI + non-breaking --dashboard, --seed-demo, --compare, --case-id, --export pdf
├── requirements.txt              # Python 3.10+ dependencies
├── phonescope_core/              # Modular v2.0.1 intelligence platform
│   ├── __init__.py               # Version lock: __version__ = "2.0.1"
│   ├── database.py               # 13-table SQLite WAL schema with foreign keys
│   ├── security.py               # PBKDF2-SHA256, Bearer sessions, 4-tier RBAC, Fernet encryption, RateLimiter, chained SHA-256 audit log
│   ├── phone_intel.py            # 4-tier attribution, confidence scoring, portability comparison, multi-number compare, history & notes
│   ├── geospatial.py             # Consent-gated GPS ingest, revocation, geofences, Haversine, DMS/UTM, DBSCAN clustering, density grid
│   ├── forensics.py              # Case management, read-only SHA-256 evidence vault, chain of custody, unified timeline
│   ├── analytics.py              # Cross-pillar explainable analytics & uncertainty disclosures
│   ├── api_providers.py          # Modular API provider registry, encrypted key storage, health checks, Nominatim geocoder
│   ├── reports.py                # PDF (ReportLab), HTML, JSON, CSV, TXT forensic report generator
│   ├── demo_seed.py              # Safe synthetic demonstration dataset (DEMO-CASE-2026-001)
│   ├── web_app.py                # FastAPI REST API (/api/v1/*) + RBAC + device-token ingestion
│   └── static/dashboard.html     # 10-section dark-mode responsive intelligence UI
├── android_companion/            # Optional explicit-consent Kotlin Android companion app
│   ├── README.md
│   └── app/
│       ├── build.gradle.kts      # versionName = "2.0.1"
│       └── src/main/
│           ├── AndroidManifest.xml
│           └── java/com/metopq/phonescope/
│               ├── MainActivity.kt
│               └── LocationSyncService.kt
├── docs/screenshots/             # 12 real high-resolution application screenshots
└── tests/                        # Unit, integration, regression & security test suite (20/20 passing)
    ├── test_existing_cli_regression.py
    ├── test_platform_core.py
    └── test_web_api_integration.py
```

---

## Installation & Quick Start (Windows PowerShell 5.1)

```powershell
# 1. Clone the repository and enter the directory
git clone https://github.com/metopq/phonescope.git
cd phonescope

# 2. Create and activate a Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. Verify CLI version (strictly 2.0.1)
python phonescope.py --version

# 5. Seed the safe synthetic demonstration case (DEMO-CASE-2026-001) and launch the dashboard
python phonescope.py --seed-demo --dashboard --host 127.0.0.1 --port 8080
```

Open **`http://127.0.0.1:8080`** in your browser. On first startup, PhoneScope creates the administrator account (`$env:PHONESCOPE_ADMIN_USER`, default `admin`):
- Set `$env:PHONESCOPE_ADMIN_PASSWORD` before launching to configure your administrator password, **or**
- Leave it unset to have PhoneScope generate a unique one-time bootstrap password printed to the terminal at first launch (no hardcoded default password is ever active).

---


## Installation — Linux, Ubuntu & macOS

```bash
git clone https://github.com/metopq/phonescope.git
cd phonescope
bash setup.sh

# Verify CLI version (strictly 2.0.1)
phonescope --version

# Launch local dashboard (127.0.0.1:8080)
phonescope --seed-demo --dashboard --host 127.0.0.1 --port 8080
```

---

## Android Termux Installation & Usage (No Root Required)

PhoneScope `v2.0.1` is engineered to run natively on **Android ARM64 via Termux without root** using pure-Python dependencies (`requirements-termux.txt`) and a built-in standard-library HTTP server (`phonescope_core/lite_server.py`) — zero Rust or C++ compilation required.

### 1. Fresh Termux Installation
```bash
pkg update
pkg upgrade -y
pkg install git python -y
git clone https://github.com/metopq/phonescope.git
cd phonescope
bash setup.sh
```

### 2. Termux CLI & 15-Module Interactive Menu Verification
```bash
phonescope                  # Launches the 15-module interactive terminal interface
phonescope --diagnostics    # Runs full PASS/FAIL system, Termux, DB & module diagnostics
phonescope --help
phonescope --countries
phonescope +919864012345 --full --export all
phonescope --extract test.log --full --export html
phonescope +16502530000 --full --json
```

### Feature Compatibility Matrix (Windows vs. Android Termux)

| Feature | Windows | Android Termux (No Root) |
| :--- | :--- | :--- |
| **Phone Intelligence (240+ countries)** | Full | Full practical support |
| **Indian Telecom (2,554 TRAI circles)** | Full | Full practical support |
| **Bulk & Log Extraction Analysis** | Full | Supported |
| **OSINT Search Dorks & Variants** | Full | Supported |
| **Fraud Risk & Confidence Scoring** | Full | Supported |
| **Investigation Cases & Notes** | Full | Supported (SQLite WAL) |
| **Geospatial Analysis (DBSCAN / Haversine / DMS / UTM)** | Full | Supported (pure-Python) |
| **Digital Forensics & SHA-256 Vault** | Full | Supported (pure-Python) |
| **Reports (`HTML`, `JSON`, `CSV`, `TXT`)** | Full | Supported |
| **Reports (`PDF`)** | Full (`reportlab`) | Optional (`reportlab` if installed; clean HTML fallback otherwise) |
| **Web Dashboard** | Full (`FastAPI` + `Uvicorn`) | Lightweight mobile-responsive `lite_server.py` (`127.0.0.1`) |
| **Location Sharing** | Authorized devices | `Termux:API` (`termux-location`) where installed & consented |
| **Android Companion App** | Not applicable | Optional Kotlin app (`android_companion/`) |

### 3. Termux Local Dashboard (Mobile-Responsive, Pure Stdlib)
Binds strictly to `127.0.0.1` by default so it is never exposed publicly on your network:
```bash
# Start lightweight local dashboard (automatically uses stdlib server if FastAPI/Uvicorn aren't installed)
phonescope --seed-demo --dashboard --lite-server --host 127.0.0.1 --port 8080
```
Open **`http://127.0.0.1:8080`** in Chrome/Firefox on your Android phone. Press **`Ctrl+C`** in Termux for a clean shutdown.

### 4. Termux:API Own-Device Location (Explicit Local Permission)
To read **your own Android device's GPS** from Termux (never other people's phones):
1. Install the official **Termux:API** companion app from F-Droid or GitHub Releases.
2. Grant **Location** permission to **Termux:API** in Android Settings and turn on Location Services.
3. Inside Termux, install the CLI bridge and test:
```bash
pkg install termux-api -y
phonescope --termux-location
```
If `termux-location` is missing, permissions are denied, or GPS is disabled, PhoneScope reports the exact status cleanly without fabricating coordinates.

### 5. Offline Mode (`--offline`)
Run PhoneScope completely without internet access:
```bash
phonescope +919864012345 --full --offline --export html --json
```
- **Works 100% Offline:** International phone validation, 240+ country detection, 2,554 Indian TRAI telecom circle prefixes, local risk scoring, SQLite case/evidence storage, SHA-256 verification, JSON/CSV/TXT/HTML exports, and local dashboard.
- **Requires Internet:** Castle daily disposable SMS feed, Nominatim geocoding, and optional commercial APIs (Twilio, Numverify, AbstractAPI, Mapbox).

### 6. Termux Power Management & Reliability Notes
- **Battery Optimization:** Android Doze mode may suspend Termux background processes; disable battery optimization for Termux in Android Settings if running a long local dashboard session.
- **Wake Lock:** Run `termux-wake-lock` before starting a local dashboard session and `termux-wake-unlock` when finished.
- **Storage Permissions:** Run `termux-setup-storage` if exporting reports to `/sdcard/Download`.
- **No Guaranteed Background Persistence:** Android OEM task killers may still terminate background processes under memory pressure; PhoneScope uses SQLite WAL mode to prevent database corruption on sudden shutdowns or network interruptions.

---
## CLI Commands Reference

All original `phonescope.py` CLI commands remain 100% compatible:

```powershell
# Single global lookup with full free OSINT modules (burner check + dorks + variants)
python phonescope.py +16502530000 --full

# Indian telecom circle lookup (2,554 TRAI prefixes)
python phonescope.py +919864012345

# Raw JSON output to stdout
python phonescope.py +442079460958 --json

# Auto-extract all phone numbers from logs/CSV/HTML and export HTML/JSON/CSV/TXT
python phonescope.py --extract .\sample_logs.txt --export all --out-dir .\reports

# Export standalone PDF report from CLI
python phonescope.py +16502530000 --export pdf --out-dir .\reports

# Side-by-side multi-number comparison with source attribution & confidence
python phonescope.py --compare +16502530000 +919864012345 +442079460958

# Attach a CLI lookup directly to an active forensic investigation case
python phonescope.py +16502530000 --case-id DEMO-CASE-2026-001

# List all 240+ supported ISO countries & calling codes
python phonescope.py --countries

# Launch the interactive terminal menu (when run with no arguments)
python phonescope.py
```

---

## Configuration & Modular API Integrations

PhoneScope never fabricates API responses. Features requiring commercial subscriptions are explicitly labeled in both the dashboard (**9. API Integrations**) and API responses. Configure keys via environment variables or encrypted SQLite storage (Fernet symmetric encryption):

| Provider | Capability | Subscription Tier | Environment Variable(s) |
| :--- | :--- | :--- | :--- |
| **Twilio Lookup v2** | Live carrier, line type, CNAM caller name, MNP portability | **Paid Subscription** | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` |
| **Numverify** | International carrier & line validation | **Paid / Freemium** | `NUMVERIFY_API_KEY` |
| **AbstractAPI Phone** | Phone validation & carrier metadata | **Paid / Freemium** | `ABSTRACT_API_KEY` (or `ABSTRACTAPI_PHONE_KEY`) |
| **OpenStreetMap Nominatim** | Public forward geocoding (rate-limited with retries) | **Free / Public** | None required |
| **Mapbox / Satellite Tiles** | Licensed high-res satellite & vector basemaps | **Paid / Freemium** | `MAPBOX_ACCESS_TOKEN` |
| **Castle Disposable Feed** | Daily burner / disposable SMS number threat feed | **Free / Public** | None required |

Example PowerShell configuration:
```powershell
$env:PHONESCOPE_ADMIN_PASSWORD = "ReplaceWithStrongPassword!"
$env:PHONESCOPE_SECRET_KEY = "ReplaceWith32ByteBase64FernetKey"
$env:TWILIO_ACCOUNT_SID = "ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
$env:TWILIO_AUTH_TOKEN = "your_twilio_auth_token"
python phonescope.py --dashboard --host 127.0.0.1 --port 8080
```

---

## Dashboard Usage (10 Integrated Sections)

1. **Intelligence Dashboard** — KPI overview, interactive global map, live device status, evidence vault status, recent lookups, and audit activity.
2. **Phone Number Investigation** — Single lookup, 4-tier source attribution, confidence breakdown, carrier portability comparison, analyst notes, and multi-number comparison.
3. **Live Location Intelligence** — Register consent-verified devices, view sync tokens, simulate/receive authorized GPS fixes, create geofences, and revoke sharing immediately.
4. **Geospatial Analysis** — Street/Satellite/Terrain tactical map, historical playback slider, DBSCAN spatial clusters, density grid, Haversine distance, and DD/DMS/UTM converter.
5. **Digital Forensics** — Cross-pillar explainable analytics, uncertainty & missing-data disclosures, and unified chronological timeline with event-type filters.
6. **Investigation Management** — Create and manage cases, attach analyst notes, and inspect case-level records.
7. **Evidence Management** — Upload immutable artifacts into the read-only SHA-256 vault, inspect chain-of-custody logs, and run cryptographic integrity checks.
8. **Intelligence Reports** — Preview and download court-structured `PDF`, `HTML`, `JSON`, `CSV`, and `TXT` forensic dossiers.
9. **API Integrations** — Configure encrypted API credentials, inspect paid vs. free status, run health checks, and test geocoding.
10. **Settings & Security** — Manage RBAC users (`admin`, `investigator`, `analyst`, `viewer`), inspect the audit log, and verify the SHA-256 chained audit trail.

---

## Android Companion & Location-Sharing Workflow

See [`android_companion/README.md`](android_companion/README.md) for full Android Studio setup:
1. Register an authorized device in **3. Live Location Intelligence** with `consent_granted = true` and a recorded consent statement.
2. Copy the generated `device_id` and `psdev_*` sync token into the Android Companion app (`android_companion/`).
3. The device owner checks the explicit consent box, grants `ACCESS_FINE_LOCATION`, and taps **Start Authorized Sharing**.
4. A persistent foreground notification displays live sharing status while syncing coordinates, accuracy, speed, bearing, altitude, battery, and network type to `POST /api/v1/location/ingest` with `X-Device-Token`.
5. Tapping **Stop Sharing Immediately** on the phone — or clicking **Revoke** in the PhoneScope dashboard — immediately halts GPS collection and blocks further uploads (`HTTP 403`).

---

## Security, Ethics & Legal Boundaries

- **Authentication & RBAC:** PBKDF2-HMAC-SHA256 (200,000 iterations) password hashing, Bearer session tokens, and 4-tier role enforcement (`admin` > `investigator` > `analyst` > `viewer`).
- **Encrypted Secrets & Rate Limiting:** API keys are encrypted at rest via `cryptography.fernet`; API endpoints enforce sliding-window rate limiting.
- **Tamper-Evident Audit Chain:** Every sensitive action writes an entry linked by `entry_hash = SHA-256(prev_hash || payload)`, verifiable anytime via `GET /api/v1/audit/verify`.
- **Immutable Evidence Preservation:** Original files are never modified; vaulted copies are stored read-only with SHA-256 integrity verification and chain-of-custody records.
- **Prohibited Capabilities:** PhoneScope does **not** implement covert tracking, spyware, hidden background collection, unauthorized device access, SS7 exploitation, unauthorized cell-tower triangulation, IMSI catchers, or SIM cloning.

---

## Testing Instructions

Run the complete automated test suite (CLI regression, unit, integration, and security tests):

```powershell
# Install pytest if not already installed
pip install pytest

# Run all tests
python -m pytest -v
```

Verified test coverage includes:
- `tests/test_existing_cli_regression.py` — Version lock (`2.0.1`), 240+ countries, US/UK/India TRAI circle validation, VoIP/dorks/variants, `--extract`, `--export all/pdf`, `--json`, `--compare`.
- `tests/test_platform_core.py` — PBKDF2, Fernet encryption, RBAC, rate limiting, chained SHA-256 audit tamper detection, 4-tier attribution, consent enforcement & immediate revocation, Haversine/DMS/UTM/DBSCAN/geofence `ENTER`/`EXIT`, read-only SHA-256 evidence tamper detection, unified timeline, explainable analytics, all 5 report formats, and missing API credentials handling.
- `tests/test_web_api_integration.py` — FastAPI `TestClient` end-to-end workflow, `401` unauthenticated & `403` RBAC viewer enforcement, `X-Device-Token` GPS ingestion, and `403` rejection immediately after device revocation.
- `tests/test_termux_and_offline.py` — `setup.sh` validation, `--offline` CLI mode, stdlib HMAC fallback without `cryptography`, `Termux:API` location handling, and stdlib `lite_server.py` + retention purge.
- `tests/test_v201_comprehensive.py` — Bootstrap admin password security (no hardcoded default), `--diagnostics` & Termux environment simulation, `--case-id` CLI attachment, `lite_server.py` full endpoints, and 15-option interactive menu flow.

---

## Troubleshooting

- **Port `8080` already in use:** Pass `--port 8090` (e.g., `python phonescope.py --dashboard --port 8090`).
- **PDF export skipped:** Ensure `reportlab` is installed (`pip install reportlab`).
- **Paid API returns `MISSING_CREDENTIALS`:** Set the corresponding environment variable (`TWILIO_ACCOUNT_SID`, `NUMVERIFY_API_KEY`, etc.) or save encrypted credentials in **9. API Integrations**.
- **PowerShell script execution policy blocks `.venv\Scripts\Activate.ps1`:** Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in your current PowerShell window before activating.

---

## GitHub Action & Marketplace Usage

Run **PhoneScope OSINT & Forensics Audit** directly in your CI/CD pipelines to audit phone numbers in logs, CSV exports, or pull requests:

```yaml
name: PhoneScope OSINT Audit
on: [push, pull_request]

jobs:
  phonescope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run PhoneScope Audit
        uses: metopq/phonescope@v2.0.1
        with:
          extract-path: './sample_logs.txt'
          full: 'true'
          export-format: 'all'
          out-dir: 'phonescope-reports'
          fail-on-high-risk: 'false'
```

---

## License & Author

Created and maintained by **Rashid (`@metopq`)**. Licensed under the [MIT License](LICENSE).