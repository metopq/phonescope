#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

echo "[*] Installing PhoneScope Global Edition from ${SCRIPT_DIR}..."

# Detect Termux vs standard Linux
if [ -n "${PREFIX:-}" ] && [ -d "${PREFIX}/bin" ] && command -v pkg >/dev/null 2>&1; then
    ENV_TYPE="termux"
    BIN_DIR="${PREFIX}/bin"
    echo "[*] Environment detected: Termux (no root required)"
    pkg update -y
    pkg install -y python
else
    ENV_TYPE="linux"
    BIN_DIR="${HOME}/.local/bin"
    mkdir -p "${BIN_DIR}"
    echo "[*] Environment detected: Linux/macOS"
fi

echo "[*] Installing Python dependencies (pure-Python, zero Rust/C++ build issues)..."
python3 -m pip install --upgrade pip >/dev/null 2>&1 || true
python3 -m pip install -r "${SCRIPT_DIR}/requirements.txt"

# Fix Termux permission bug: chmod BEFORE copying into $PREFIX/bin
chmod +x "${SCRIPT_DIR}/phonescope.py"
cp "${SCRIPT_DIR}/phonescope.py" "${BIN_DIR}/phonescope"
chmod +x "${BIN_DIR}/phonescope" 2>/dev/null || true

echo ""
echo "[+] PhoneScope installed successfully!"
if [ "${ENV_TYPE}" = "linux" ] && [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo "[!] Add this line to your ~/.bashrc or ~/.zshrc if 'phonescope' is not found:"
    echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
echo "[+] Run interactive menu: phonescope"
echo "[+] Or direct CLI scan : phonescope +16502530000 --dorks"
