#!/usr/bin/env bash
# GhostRecon installer — Linux (Kali / Ubuntu / Debian).
# Sets up the Python venv + deps and your .env. Active recon tools
# (nmap, subfinder, httpx, katana, gau, ffuf, nuclei) are auto-installed
# by the tool itself on first --mode full run; this script just offers to
# pull them from apt now if you want them ready up front.
set -euo pipefail

cd "$(dirname "$0")"
echo ">> GhostRecon install  ($(pwd))"

# --- Python venv + deps ---------------------------------------------------
PY="$(command -v python3 || true)"
[ -z "$PY" ] && { echo "!! python3 not found. Install it: sudo apt install -y python3 python3-venv python3-pip"; exit 1; }

if [ ! -d .venv ]; then
  echo ">> creating venv (.venv)"
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
. .venv/bin/activate
echo ">> installing Python deps"
pip install -q --upgrade pip
pip install -q -r requirements.txt

# --- .env -----------------------------------------------------------------
if [ ! -f .env ]; then
  cp .env.example .env
  echo ">> created .env from template  --  ADD YOUR GEMINI KEY: edit .env, set GOOGLE_API_KEY="
else
  echo ">> .env already present (left untouched)"
fi

# --- optional: pre-install active tools from Kali/Debian apt --------------
if [ "${1:-}" = "--with-tools" ]; then
  echo ">> installing active recon tools from apt (sudo)"
  sudo apt-get update -y
  # These package names exist in Kali's repos; harmless if already present.
  sudo apt-get install -y nmap ffuf nuclei subfinder httpx-toolkit katana gau 2>/dev/null || \
    echo "!! some apt packages unavailable on this distro; the tool will go-install the rest on first full scan"
fi

echo
echo ">> done. Next:"
echo "   1) nano .env            # paste your free Gemini key into GOOGLE_API_KEY="
echo "   2) source .venv/bin/activate"
echo "   3) python3 ghostrecon.py            # interactive wizard"
echo "      # or headless:"
echo "      python3 ghostrecon.py example.com --mode full --headless --i-am-authorized --operator enkil --scope example.com"
