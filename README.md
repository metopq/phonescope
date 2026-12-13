# PhoneScope

**Zero-bloat, offline-first Global Phone Number OSINT & Metadata Toolkit for Termux (Android, no root) and Linux — supports 240+ countries & territories worldwide.**

Built to avoid the common breakage in older Termux OSINT repos—no `tkinter`, no `rust`/`cryptography` compile failures, no `$PREFIX/bin` permission bugs, and no broken scrapers.

## Screenshots

### USA Number Lookup + OSINT Dorks + Export (`+1 650-253-0000`)
![PhoneScope USA CLI Lookup](screenshot_cli_lookup.png)

### Global Multi-Country Interactive & Batch Support
![PhoneScope Interactive Menu](screenshot_interactive_menu.png)

## Features

- **Worldwide Coverage (240+ Countries):** Accepts international `+` numbers (`+16502530000`, `+442079460958`, `+4930123456`, `+81335803311`), `00`-prefixed dialing (`0016502530000`), bare country-code digits (`16502530000`), or local numbers with `-r <ISO2>` (e.g., `-r US`, `-r GB`, `-r DE`).
- **Beginner + Expert Modes:** Launch `phonescope` with no arguments for a guided interactive menu, or pass CLI flags for fast scripting and automation.
- **Deterministic Offline Metadata:** Uses Google's `libphonenumber` (`phonenumbers`) for instant validation, E.164 / International / National / RFC3966 formatting, ISO region code, numbering-plan area, original carrier block, and line type (`Mobile`, `Fixed Line`, `VoIP`, `Toll-Free`, `Premium Rate`, etc.).
- **Live Local Timezone Calculation:** Automatically resolves IANA timezones and prints the current local time for the target number's region.
- **Explainable Risk Signals:** Flags VoIP/virtual numbers, toll-free/premium lines, and invalid regional patterns transparently.
- **Categorized Public OSINT Dorks (`--dorks`):** Generates URL-encoded Google, DuckDuckGo, and Bing search links across general web, social/developer profiles, public documents, paste sites, and spam reports.
- **Optional Live API Enrichment (`--api`):** Plug in your own `NUMVERIFY_API_KEY` or `ABSTRACT_API_KEY` environment variable for live HLR/carrier checks.
- **Batch Scanning & Report Export:** Scan lists of global numbers from a `.txt` file (`-f numbers.txt`) and export clean **JSON**, **CSV**, or **TXT** reports into `./reports/`.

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

### Direct CLI Commands (Global Examples)
```bash
# USA lookup (Mountain View, CA)
phonescope +16502530000

# USA local number without '+' using -r US
phonescope 6502530000 -r US

# Auto-detect global numbers with '00' prefix or missing '+'
phonescope 0016502530000
phonescope 16502530000

# Full lookup + public OSINT search links + export all report formats
phonescope +16502530000 --dorks --export all

# UK, Germany, Japan, Australia lookups
phonescope +442079460958
phonescope +4930123456
phonescope +81335803311
phonescope +61292507111

# List all 240+ supported ISO country codes
phonescope --countries

# Batch scan global numbers from a file
phonescope -f numbers.txt --export csv

# Pipe clean JSON output to jq or another script
phonescope +16502530000 --json
```

### Optional Live API Keys
```bash
export NUMVERIFY_API_KEY="your_key_here"
export ABSTRACT_API_KEY="your_key_here"
phonescope +16502530000 --api
```

## Accuracy & Ethical Use

- **No GPS tracking:** Telecom metadata reflects the registered numbering-plan region, not live device location.
- **Number portability (MNP):** Offline carrier lookup shows the original carrier block; ported numbers require a live carrier/HLR API.
- **Authorized use only:** Use PhoneScope strictly for defensive verification, fraud triage, authorized OSINT research, or testing your own numbers.