#!/usr/bin/env bash
# EZkit-tools launcher for http-attacks
# Usage: ./run.sh [args...]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ""
echo "╔══════════════════════════════════════╗"
echo "║  EZkit http-attacks"
echo "║  github.com/EZkit-tools"
echo "╚══════════════════════════════════════╝"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "[-] Python 3 is required. Install it first."
    exit 1
fi

# Install Python deps if needed
if [[ -f "${SCRIPT_DIR}/requirements.txt" ]]; then
    pip3 install -q -r "${SCRIPT_DIR}/requirements.txt" 2>/dev/null || true
fi


echo ""

# Run the tool
python3 "${SCRIPT_DIR}/src/http_bypass.py" "$@"
