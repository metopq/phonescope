# PhoneScope







**Zero-bloat, offline-first Global Phone Number OSINT & Metadata Toolkit for Termux (Android, no root) and Linux.**

Engineered to avoid the breakage common in legacy Termux OSINT scripts—no `tkinter`, no `rust`/`cryptography` compile errors, no `$PREFIX/bin` permission bugs, and zero fragile scrapers.

## Screenshots

### USA Number Lookup + Public OSINT Dorks + Export (`+1 650-253-0000`)


### Interactive Termux Menu (Global v1.2.1)


## Capabilities

| Module | What It Provides |
| :--- | :--- |
| **Global Parser (240+ Countries)** | Accepts `+` international numbers, `00`-prefixed dialing (`0016502530000`), bare country-code digits (`16502530000`), or local numbers with `-r <ISO2>`. |
| **City, Area Code & Subscriber Split** | Separates country name from registered numbering-plan city/state (e.g., `Mountain View, CA`, `London`), extracts exact Area Code / NDC & subscriber number, and generates an OpenStreetMap area-code link. |
| **Telecom & Timezone Intelligence** | Validation, E.164 / International / National / RFC3966 formats, international dialing guide (US/UK/DE/IN), line type (`Mobile`, `Fixed Line`, `VoIP`, `Toll-Free`, `Premium Rate`), original carrier block, and live local time. |
| **Public OSINT & Business Links (`--dorks`)** | URL-encoded Google, DuckDuckGo, Bing, Google Maps public business search, social/developer profiles, public documents/pastes, and spam-report queries. |
| **Official API & CNAM Enrichment (`--api`)** | Optional plug-in support for **Twilio Lookup v2** (official Caller Name / CNAM & live ported carrier), **Numverify**, and **AbstractAPI** via environment variables. |
| **Batch Mode & Clean Exports** | Scan lists of global numbers from a text file (`-f numbers.txt`) and export structured **JSON**, **CSV**, and **TXT** reports into `./reports/`. |

## Termux Installation (No Root Required)

```bash
pkg update && pkg upgrade -y
pkg install git python -y
git clone https://github.com/metopq/phonescope.git
cd phonescope
bash setup.sh
```

## Usage

### Interactive Menu (Beginners)
```bash
phonescope
```

### Direct CLI Commands (Power Users)
```bash
# USA lookup (Mountain View, CA)
phonescope +16502530000

# USA local number without '+' using -r US
phonescope 6502530000 -r US

# Auto-detect '00' prefix or missing '+'
phonescope 0016502530000
phonescope 16502530000

# Full lookup + public OSINT & business links + export JSON/CSV/TXT
phonescope +16502530000 --dorks --export all

# Global lookups (UK, Germany, Japan, Australia)
phonescope +442079460958
phonescope +4930123456
phonescope +81335803311
phonescope +61292507111

# List all 240+ supported ISO country & calling codes
phonescope --countries

# Batch scan global numbers from a file
phonescope -f numbers.txt --export csv

# Pipe raw JSON output to jq or another script
phonescope +16502530000 --json
```

### Official Caller Name (CNAM) & Live Carrier APIs (`--api`)
Export your own official API credentials and run with `--api`:
```bash
# Official Twilio Lookup v2 (Caller Name / CNAM + live ported carrier)
export TWILIO_ACCOUNT_SID="ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
export TWILIO_AUTH_TOKEN="your_auth_token"

# Optional alternative validation APIs
export NUMVERIFY_API_KEY="your_key_here"
export ABSTRACT_API_KEY="your_key_here"

phonescope +16502530000 --api --export all
```

## Changelog

- **v1.2.1** — Added official **Twilio Lookup v2** (`caller_name` / CNAM & `line_type_intelligence`) integration via pure Python and expanded CSV/TXT exports with CNAM fields.
- **v1.2.0** — Added registered city/country split, geographical Area Code / NDC & subscriber extraction, OpenStreetMap area-code map link, international dialing guide (US/UK/DE/IN), and Google Maps public business search links.
- **v1.1.0** — Upgraded to Global Edition (240+ countries), smart `00` and bare-digit prefix auto-detection, `--countries` directory flag, and hardened `setup.sh` path resolution.
- **v1.0.0** — Initial Termux/Linux release with offline `libphonenumber` engine, interactive menu, batch scanning, and JSON/CSV/TXT reporting.

## Accuracy & Ethical Use

- **No GPS or live address tracking:** Registered city/area and map links reflect telecom numbering-plan assignments, never a live physical address or device GPS location.
- **Number portability (MNP):** Offline carrier lookup reflects the original allocated block; live ported carrier and CNAM require an official API (`--api`).
- **Authorized use only:** Use PhoneScope strictly for defensive verification, fraud triage, authorized OSINT research, or testing your own numbers.

## License

Released under the [MIT License](https://www.google.com/search?q=LICENSE).
