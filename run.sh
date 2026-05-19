#!/bin/bash
# ══════════════════════════════════════════════════════
#  AI Memory Forensics Framework — Setup & Run Script
# ══════════════════════════════════════════════════════

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

GREEN='\033[0;32m'
AMBER='\033[0;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
  echo ""
  echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║   AI Memory Forensics & Malware Investigation   ║${NC}"
  echo -e "${BOLD}${BLUE}║            Framework v2.1 · Setup               ║${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════╝${NC}"
  echo ""
}

banner

# ── Check Python ──
echo -e "${BOLD}[1/5] Checking Python version...${NC}"
if ! command -v python3 &>/dev/null; then
  echo -e "${RED}✗ Python 3 not found. Please install Python 3.10+${NC}"; exit 1
fi
PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo -e "${GREEN}✓ Python $PY_VER found${NC}"

# ── Virtual environment ──
echo -e "${BOLD}[2/5] Setting up virtual environment...${NC}"
if [ ! -d "venv" ]; then
  python3 -m venv venv
  echo -e "${GREEN}✓ Virtual environment created${NC}"
else
  echo -e "${AMBER}↺ Virtual environment already exists${NC}"
fi

source venv/bin/activate

# ── Install dependencies ──
echo -e "${BOLD}[3/5] Installing Python dependencies...${NC}"
pip install --upgrade pip -q
pip install -r requirements.txt -q

# Try to install yara-python (may need build tools)
if ! python3 -c "import yara" 2>/dev/null; then
  echo -e "${AMBER}⚠ yara-python failed — trying binary wheel...${NC}"
  pip install yara-python --only-binary=:all: -q 2>/dev/null || \
    echo -e "${AMBER}⚠ yara-python not available — YARA will use simulation mode${NC}"
fi

# ── Check Volatility 3 ──
echo -e "${BOLD}[4/5] Checking Volatility 3...${NC}"
if command -v vol &>/dev/null; then
  echo -e "${GREEN}✓ Volatility 3 found — live memory analysis enabled${NC}"
elif command -v vol3 &>/dev/null; then
  echo -e "${GREEN}✓ Volatility 3 found (vol3)${NC}"
  export VOLATILITY_PATH="vol3"
else
  echo -e "${AMBER}⚠ Volatility 3 not found — using simulation mode${NC}"
  echo -e "  To install: pip install volatility3"
  echo -e "  Or: https://github.com/volatilityfoundation/volatility3"
fi

# ── Create directories ──
echo -e "${BOLD}[5/5] Preparing directories...${NC}"
mkdir -p uploads reports yara_rules
echo -e "${GREEN}✓ Directories ready${NC}"

# ── Launch ──
echo ""
echo -e "${BOLD}${GREEN}══════════════════════════════════════════${NC}"
echo -e "${BOLD}${GREEN}  Starting server at http://localhost:8000  ${NC}"
echo -e "${BOLD}${GREEN}══════════════════════════════════════════${NC}"
echo -e "  Press ${BOLD}Ctrl+C${NC} to stop"
echo ""

cd backend
python3 -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
