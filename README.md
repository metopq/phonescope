# PhoneScope v2.0.1

![Version](https://img.shields.io/badge/version-v2.0.1-00d4ff?style=flat-square)
![Python](https://img.shields.io/badge/python-3.8%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Termux%20(No%20Root)%20%7C%20Linux%20%7C%20macOS-2ea44f?style=flat-square)
![Coverage](https://img.shields.io/badge/global-240%2B%20countries-orange?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)

**Zero-bloat, single-file Global Phone Number OSINT, Fraud Risk Scoring & Metadata Toolkit for Termux (Android, no root) and Linux.**

Built in pure Python (zero `tkinter`, `rust`, or `cryptography` compile errors) with offline global numbering intelligence, **2,554 embedded TRAI Indian State/Metro Circle prefixes**, **daily live disposable/burner SMS threat feed detection**, **bulk log phone extraction**, and **dark-mode HTML intelligence dossiers**.

## Screenshots

### USA Number Lookup + Public OSINT Dorks + Export (`+1 650-253-0000`)
![PhoneScope USA CLI Lookup](screenshot_cli_lookup.png)

### Interactive Termux Menu
![PhoneScope Interactive Menu](screenshot_interactive_menu.png)

## What Makes PhoneScope v2.0.1 Different

| Feature | Details |
| :--- | :--- |
| **Global + India State/Circle Engine** | Supports 240+ countries offline via `libphonenumber` (city/state for US, UK, EU, etc.) **plus 2,554 embedded TRAI/DoT 4-digit Indian mobile prefixes (`6xxx`–`9xxx`)** resolving exact Indian States & Metro Circles (`Assam`, `Delhi NCR`, `Mumbai Metro`, `Karnataka`, `Punjab`, etc.). |
| **Live Burner / Disposable SMS Feed (`--disposable`)** | Checks numbers against Castle's daily-updated MIT threat feed of 1,000 actively abused public/burner SMS numbers (auto-cached locally for 24h). |
| **Explainable Risk Score (`0–100`)** | Transparent `LOW / MEDIUM / HIGH` risk scoring combining burner-feed match, validity, VoIP/Toll-Free/Premium line classification, and geographical assignment. |
| **Log / File Phone Extractor (`--extract`)** | Scans any messy text file, server log, HTML dump, or CSV, extracts & deduplicates every global phone number automatically, and analyzes them all. |
| **Format Permutation Engine (`--variants`)** | Outputs every common format (`+16502530000`, `0016502530000`, `(650) 253-0000`, `650-253-0000`, `650.253.0000`) for grep/forensics/OSINT searches. |
| **OSINT, Messaging & Business Links (`--dorks`)** | Direct WhatsApp (`wa.me`) & Telegram (`t.me`) links, Google Maps business search, Google/DuckDuckGo/Bing dorks, social/GitHub profiles, public docs/pastes, and spam reports. |
| **Dark-Mode HTML Dossier (`--export html` / `all`)** | Generates a standalone dark-mode HTML intelligence report with KPI cards, risk badges, and one-click links—plus JSON, CSV, and TXT exports. |
| **Optional Official APIs (`--api`)** | Plug in your own `TWILIO_ACCOUNT_SID`/`TWILIO_AUTH_TOKEN` (CNAM + live ported carrier), `NUMVERIFY_API_KEY`, or `ABSTRACT_API_KEY`. |

## Termux Installation (No Root)

```bash
pkg update && pkg upgrade -y
pkg install git python -y
git clone https://github.com/metopq/phonescope.git
cd phonescope
bash setup.sh
```

## Usage

```bash
# Interactive beginner menu
phonescope

# Full intelligence scan (city/state + live burner SMS check + OSINT links + variants + HTML/JSON/CSV/TXT reports)
phonescope +16502530000 --full --export all
phonescope +919864012345 --full --export all

# Auto-extract & analyze all global phone numbers from a log, HTML, or CSV file
phonescope --extract server.log --full --export html

# Auto-detect '00' prefix or missing '+'
phonescope 00442079460958
phonescope 16502530000

# List all 240+ supported ISO country & calling codes
phonescope --countries

# Pipe clean JSON output to jq
phonescope +16502530000 --full --json
```

## Changelog

- **v2.0.1** — Added live Castle disposable/burner SMS threat feed (`--disposable` / `--full` with 24h cache), explainable 0–100 risk scoring, bulk log/file phone extractor (`--extract`), format permutation generator (`--variants`), direct WhatsApp/Telegram links, and dark-mode HTML OSINT dossier export (`--export html`).
- **v1.3.0** — Embedded 2,554 TRAI/DoT 4-digit Indian mobile prefixes (`6xxx`–`9xxx`) to resolve exact Indian States & Metro Circles offline.
- **v1.2.1** — Added official Twilio Lookup v2 (`caller_name` / CNAM & live carrier) support.
- **v1.2.0** — Added registered city/country split, Area Code/NDC & subscriber extraction, OpenStreetMap area-code link, international dialing guide, and Google Maps business search links.
- **v1.1.0** — Added Global Edition (240+ countries), smart `00`/bare-digit auto-detection, and `--countries` directory.
- **v1.0.0** — Initial Termux/Linux release.

## Accuracy & Ethical Use

- **No live GPS or home address tracking:** Registered city/state/circle reflects telecom numbering-plan allocation (pre-MNP), never a live physical address or GPS location.
- **Authorized use only:** Strictly for educational purposes, defensive fraud triage, authorized security research, or testing your own numbers.

## License

Released under the [MIT License](LICENSE).