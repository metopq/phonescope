#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

echo "[*] Installing PhoneScope v2.0.1 from ${SCRIPT_DIR}..."

# Detect Termux (no root) vs standard Linux / Ubuntu / macOS
if [ -n "${PREFIX:-}" ] && [ -d "${PREFIX}/bin" ] && command -v pkg >/dev/null 2>&1; then
    ENV_TYPE="termux"
    BIN_DIR="${PREFIX}/bin"
    echo "[*] Environment detected: Android Termux (no root required)"
    pkg update -y
    pkg install -y python git
    echo "[*] Installing pure-Python Termux dependencies (zero Rust/C++ build issues)..."
    python3 -m pip install --upgrade pip >/dev/null 2>&1 || true
    python3 -m pip install -r "${SCRIPT_DIR}/requirements-termux.txt"
    if ! command -v termux-location >/dev/null 2>&1; then
        echo "[i] Optional: install Termux:API app + 'pkg install termux-api' to read your own device GPS."
    fi
else
    ENV_TYPE="linux"
    BIN_DIR="${HOME}/.local/bin"
    mkdir -p "${BIN_DIR}"
    echo "[*] Environment detected: Linux / Ubuntu / macOS"
    echo "[*] Installing Python dependencies..."
    python3 -m pip install --upgrade pip >/dev/null 2>&1 || true
    if ! python3 -m pip install -r "${SCRIPT_DIR}/requirements.txt"; then
        echo "[!] Full desktop requirements failed to build; falling back to pure-Python core..."
        python3 -m pip install -r "${SCRIPT_DIR}/requirements-termux.txt"
    fi
fi

# Symlink into BIN_DIR so future 'git pull' updates take effect immediately
chmod +x "${SCRIPT_DIR}/phonescope.py"
ln -sf "${SCRIPT_DIR}/phonescope.py" "${BIN_DIR}/phonescope"

echo "[*] Verifying installation..."
python3 "${SCRIPT_DIR}/phonescope.py" --version

echo ""
echo "[+] PhoneScope v2.0.1 installed successfully!"
if [ "${ENV_TYPE}" = "linux" ] && [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo "[!] Add this line to your ~/.bashrc or ~/.zshrc if 'phonescope' is not found:"
    echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
echo "[+] Interactive menu : phonescope"
echo "[+] System diagnostics: phonescope --diagnostics"
echo "[+] Direct CLI scan  : phonescope +919864012345 --full --export all"
echo "[+] Offline CLI scan : phonescope +16502530000 --offline --json"
echo "[+] Local Dashboard  : phonescope --seed-demo --dashboard --host 127.0.0.1 --port 8080"
