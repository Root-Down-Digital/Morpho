#!/usr/bin/env bash
#
# Morpho setup — installs the host tools and Python deps for all stages,
# including the Phase 2 hardware lanes (RTL-SDR, CC1352/Sniffle, ESP32/BrakTooth,
# Proxmark3). Idempotent: safe to re-run.
#
# Usage:
#   ./scripts/install.sh            # full setup
#   ./scripts/install.sh --core     # WHAD/BLE core only (skip Phase 2 tools)
#
# What it CAN do: install packaged tools (rtl_433, rtl-sdr, urh, proxmark3,
# esptool), pip deps (whad, scapy, pyusb, killerbee), and clone the source-build
# tools (Sniffle, BrakTooth) into ./tools.
#
# What it CANNOT do: flash firmware onto a board that is not connected. Those
# steps are printed at the end for you to run once the hardware is on the bench.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="$ROOT/tools"
CORE_ONLY=0
[ "${1:-}" = "--core" ] && CORE_ONLY=1

log()  { printf '\033[1;36m[install]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[install]\033[0m %s\n' "$*" >&2; }

# ── package manager ───────────────────────────────────────────────────────────
PKG=""
if command -v brew >/dev/null 2>&1; then
  PKG="brew"
elif command -v apt-get >/dev/null 2>&1; then
  PKG="apt"
else
  warn "No brew or apt-get found. Install host tools manually (see docs/HARDWARE.md)."
fi

pkg_install() {
  # pkg_install <brew-name> <apt-name>
  local b="$1" a="$2"
  case "$PKG" in
    brew) brew list "$b" >/dev/null 2>&1 || brew install "$b" ;;
    apt)  sudo apt-get install -y "$a" ;;
    *)    warn "skip: install '$b'/'$a' yourself" ;;
  esac
}

# ── Python environment ────────────────────────────────────────────────────────
if [ -z "${VIRTUAL_ENV:-}" ]; then
  if [ ! -d "$ROOT/.venv" ]; then
    log "Creating virtualenv at .venv"
    python3 -m venv "$ROOT/.venv"
  fi
  # shellcheck disable=SC1091
  source "$ROOT/.venv/bin/activate"
fi
PIP="python3 -m pip"

log "Upgrading pip"
$PIP install --upgrade pip >/dev/null

log "Installing core Python requirements"
$PIP install -r "$ROOT/requirements.txt"
$PIP install whad pyusb pytest

if [ "$PKG" = "apt" ]; then
  log "Updating apt index"
  sudo apt-get update -y
fi

if [ "$CORE_ONLY" = "1" ]; then
  log "Core-only install complete."
  exit 0
fi

# ── Phase 2: Sub-GHz decode (RTL-SDR + rtl_433 + URH) ─────────────────────────
log "Sub-GHz decode: rtl_433, librtlsdr, URH"
pkg_install rtl_433 rtl-433
pkg_install librtlsdr rtl-sdr
$PIP install urh

# ── Phase 2: NFC/RFID (Proxmark3 client) ──────────────────────────────────────
log "NFC/RFID: Proxmark3 client"
if [ "$PKG" = "brew" ]; then
  brew list proxmark3 >/dev/null 2>&1 || brew install proxmark3 || \
    warn "brew proxmark3 failed — build from source: https://github.com/RfidResearchGroup/proxmark3"
else
  warn "No apt package for Proxmark3. Build from source:"
  warn "  https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/md/Installation_Instructions/Linux-Installation-Instructions.md"
fi

# ── Phase 2: ZigBee (KillerBee) + ESP32 tooling (esptool) ─────────────────────
log "ESP32 tooling: esptool"
$PIP install esptool
log "ZigBee: KillerBee (optional, for CC2531/ApiMote)"
$PIP install killerbee || warn "killerbee install failed — needs libusb; see its README"

# ── Phase 2: Sniffle (CC1352 BLE sniffer) — source clone ──────────────────────
mkdir -p "$TOOLS"
if [ ! -d "$TOOLS/Sniffle" ]; then
  log "Cloning Sniffle into tools/Sniffle"
  git clone --depth 1 https://github.com/nccgroup/Sniffle "$TOOLS/Sniffle"
else
  log "Sniffle already present"
fi
SNIFFLE_RX="$TOOLS/Sniffle/python_cli/sniff_receiver.py"

# ── Phase 2: BrakTooth host tool — source clone (manual build) ────────────────
if [ ! -d "$TOOLS/braktooth" ]; then
  log "Cloning BrakTooth into tools/braktooth"
  git clone --depth 1 https://github.com/Matheus-Garbelini/esp32_bluetooth_classic_sniffer "$TOOLS/braktooth" || \
    warn "BrakTooth clone failed — fetch it manually from the ASSET group release"
fi

# ── Next steps (hardware required) ────────────────────────────────────────────
cat <<EOF

────────────────────────────────────────────────────────────────────────
Setup done. Hardware steps you run once the boards are connected:

1. RTL-SDR        : plug in; verify with 'rtl_test -t'. No flashing needed.
2. CC1352/Sniffle : flash Sniffle firmware per its README, then set in config.py:
                       SNIFFLE_RECEIVER = "$SNIFFLE_RX"
                       SNIFFLE_DEVICE   = "/dev/tty.usbmodem..."  (your port)
3. ESP32/BrakTooth: build the host tool and flash the ESP32 attacker firmware
                     (tools/braktooth README), then set config.BRAKTOOTH_BIN and
                     config.BRAKTOOTH_TARGET (authorised target only).
4. Proxmark3      : verify with 'pm3 --version'; present a card and run stage 30.

Then: python morpho.py --stages 27,28,30 --opt-in     (29 needs a target)
────────────────────────────────────────────────────────────────────────
EOF
