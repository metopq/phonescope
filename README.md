# PhoneScope

**Zero-bloat, offline-first Phone Number OSINT & Metadata Toolkit for Termux (Android, no root) and Linux.**

Built to avoid the common breakage in older Termux OSINT repos—no `tkinter`, no `rust`/`cryptography` compile failures, no `$PREFIX/bin` permission bugs, and no broken scrapers.

## Features

- **Beginner + Expert Modes:** Launch `phonescope` with no arguments for a guided interactive menu, or pass CLI flags for fast scripting and automation.
- **Deterministic Offline Metadata:** Uses Google's `libphonenumber` (`phonenumbers`) for instant validation, E.164 / International / National / RFC3966 formatting, ISO region code, numbering-plan area, original carrier block, and line type (`Mobile`, `Fixed Line`, `VoIP`, `Toll-Free`, `Premium Rate`, etc.).
- **Live Local Timezone Calculation:** Automatically resolves IANA timezones and prints the current local time for the target number's region.
- **Explainable Risk Signals:** Flags VoIP/virtual numbers, toll-free/premium lines, and invalid regional patterns transparently.
- **Categorized Public OSINT Dorks (`--dorks`):** Generates URL-encoded Google, DuckDuckGo, and Bing search links across general web, social/developer profiles, public documents, paste sites, and spam reports.
- **Optional Live API Enrichment (`--api`):** Plug in your own `NUMVERIFY_API_KEY` or `ABSTRACT_API_KEY` environment variable for live HLR/carrier checks.
- **Batch Scanning & Report Export:** Scan lists of numbers from a `.txt` file (`-f numbers.txt`) and export clean **JSON**, **CSV**, or **TXT** reports into `./reports/`.

## Termux Installation (No Root)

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
# Basic lookup
phonescope +919876543210

# Lookup without '+' by passing a default region
phonescope 9876543210 -r IN

# Full lookup + public OSINT search links + export all report formats
phonescope +14155552671 --dorks --export all

# Batch scan a list of numbers from a file
phonescope -f numbers.txt --export csv

# Pipe clean JSON output to jq or another script
phonescope +442079460958 --json
```

### Optional Live API Keys
```bash
export NUMVERIFY_API_KEY="your_key_here"
export ABSTRACT_API_KEY="your_key_here"
phonescope +14155552671 --api
```

## Accuracy & Ethical Use

- **No GPS tracking:** Telecom metadata reflects the registered numbering-plan region, not live device location.
- **Number portability (MNP):** Offline carrier lookup shows the original carrier block; ported numbers require a live carrier/HLR API.
- **Authorized use only:** Use PhoneScope strictly for defensive verification, fraud triage, authorized OSINT research, or testing your own numbers.
