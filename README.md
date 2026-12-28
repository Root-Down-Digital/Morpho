<div align="center">


<img alt="Morpho" src="docs/logo.svg" width="800" />

Morpho is a wireless security audit framework that scans, fingerprints, and
tests short-range RF devices across nine protocols from a single terminal
interface. It runs on Python 3.10+ and [WHAD](https://github.com/whad-team/whad-client).

**BLE · ESB · Logitech Unifying · ZigBee · LoRaWAN · Sub-GHz · Bluetooth Classic · RF4CE · 802.15.4 · NFC/RFID**

</div>

> [!IMPORTANT]
> **Authorization required.** Morpho transmits RF packets and connects to wireless devices. Only run it against equipment you own or have written permission to test.

## What Morpho does

Morpho runs 30 stages, each targeting a different part of the wireless attack surface. It records every result in a SQLite database and writes Markdown, JSON, and SARIF reports at the end of a run.

A run covers:

- Scans for BLE advertisements, classifies each device by vendor and function, and scores its risk on a 0-to-10 scale.
- Sniffs BLE connections from the air and extracts pairing keys (LTK, IRK, CSRK).
- Clones a BLE peripheral's identity and replays its GATT profile to a central.
- Hijacks a live BLE connection, evicts the real central, and opens an interactive GATT shell on the target.
- Injects keystrokes and mouse movements into Logitech Unifying receivers without pairing.
- Plays DuckyScript payloads over the air against unencrypted ESB keyboards.
- Proxies BLE traffic between a device and its host, reading everything in transit.
- Fuzzes every writable GATT handle with malformed payloads and records which ones crash or accept bad data.
- Opens a rogue ZigBee coordinator, joins a real PAN, and proves whether association is open.
- Decodes Sub-GHz protocols (433/868/915 MHz) and flags fixed-code remotes as replayable.
- Enumerates Bluetooth Classic services and flags exposed profiles such as SPP, OBEX Push, and BNEP.
- Identifies NFC/RFID cards and tests MIFARE Classic for default keys and Crypto1 recovery.
- Saves per-stage PCAPs, a SQLite findings database, and Markdown/JSON/SARIF reports.

Every opt-in stage (anything that transmits or could disrupt a device) shows a full-screen confirmation gate before it runs. There is no default "proceed" — the operator must choose **proceed**, **skip**, or **abort** each time.

<img alt="Morpho dashboard — stage list, log pane, target table" src="docs/screenshots/dashboard_annotated.svg" />

**A** Stage list &nbsp; **B** Log pane &nbsp; **C** Target table

<details>
<summary>Launch form</summary>

<img alt="Morpho launch form — banner, config fields, stage selection" src="docs/screenshots/launch_annotated.svg" />

**A** MORPHO banner &nbsp; **B** Engagement config fields &nbsp; **C** Stage selection grouped by protocol

</details>

---

## Table of contents

- [Quick start](#quick-start)
- [Hardware](#hardware)
- [Terminal UI](#terminal-ui)
- [CLI reference](#cli-reference)
- [Stages](#stages)
- [Auto stage selection](#auto-stage-selection)
- [Device classification](#device-classification)
- [Configuration](#configuration)
- [Output](#output)
- [Finding types](#finding-types)
- [Troubleshooting](#troubleshooting)
- [Legal](#legal)

---

## Quick start

One script installs everything: a Python virtual environment, all pip dependencies, and the host tools for every stage (rtl_433, Sniffle, BrakTooth, Proxmark3 client, KillerBee, URH, esptool). The script is idempotent and safe to re-run.

```bash
git clone https://github.com/lukeswitz/Morpho.git
cd Morpho
./scripts/install.sh          # full setup
./scripts/install.sh --core   # WHAD and BLE stages only
```

The script cannot flash firmware onto a board that is not plugged in. It prints the per-board flash commands at the end.

<details>
<summary>Manual install (without the script)</summary>

```bash
git clone https://github.com/lukeswitz/Morpho.git
cd Morpho
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Install WHAD
pip install whad
# Or from source:
git clone https://github.com/whad-team/whad-client.git
cd whad-client && pip install -e . && cd ..

# Flash ButteRFly firmware onto the nRF52840 MDK (one-time)
# See https://github.com/whad-team/butterfly

# Linux only — USB serial permissions (one-time)
sudo usermod -aG dialout $USER && newgrp dialout

# Verify hardware
whadup
```

</details>

**Optional data files** (classification still works without them, using name patterns and service UUIDs):

| File | Source | What it adds |
|------|--------|-------------|
| `oui.csv` | [IEEE MA-L registry](https://regauth.standards.ieee.org/standards-ra-web/pub/view.html#registries) | ~35,000 OUI-to-vendor mappings |
| `company_identifiers.yaml` | [Bluetooth SIG assigned numbers](https://www.bluetooth.com/specifications/assigned-numbers/) | 7,200+ company ID-to-name mappings |

---

## Hardware

An nRF52840 MDK running [ButteRFly firmware](https://github.com/whad-team/butterfly) covers about 90% of the stages. Add more boards to reach more protocols.

| Board | Interface | Protocols covered |
|-------|-----------|-------------------|
| nRF52840 MDK (ButteRFly) | `uart0` | BLE (all modes), ZigBee/802.15.4, ESB scanner |
| RfStorm (nRF24L01+) | `rfstorm0` | ESB sniffer (all channels), Logitech Unifying |
| YARD Stick One | `yardstickone0` | Sub-GHz PHY (300–928 MHz) |
| Ubertooth One | `ubertooth0` | Passive BLE sniff (adds range to S1/S2) |
| RTL-SDR (RTL2832U) | USB / `rtl_433` | Sub-GHz protocol decode — Stage 27 |
| TI CC1352 / CC26x2 (Sniffle fw) | serial | BLE sniffing with connection-following — Stage 28 |
| ESP32-WROVER (BrakTooth fw) | USB | BR/EDR BrakTooth PoC — Stage 29 |
| Proxmark3 (RDV4 or Easy) | USB / `pm3` | NFC/RFID badge assessment — Stage 30 |

Morpho auto-detects every connected device at startup using `whadup`. Each stage uses whichever connected dongle supports it. If a board is missing, its stages are skipped with a warning and the rest of the run continues.

### Stage 27 — RTL-SDR Sub-GHz decode

Any RTL2832U-based dongle (RTL-SDR Blog V4 recommended) and an antenna for 433, 868, or 915 MHz. No firmware flashing needed — the RTL-SDR is receive-only. Confirm the radio is detected with `rtl_test -t`.

| Variable | Default | What it does |
|----------|---------|-------------|
| `RTL433_DEVICE` | `"0"` | RTL-SDR device index or serial for the `-d` flag |
| `RTL433_FREQS` | `[315, 433.92, 868, 915]` | Band centers in MHz to hop across |
| `RTL433_DWELL_SECS` | `30` | Seconds to listen on each frequency |

### Stage 28 — Sniffle BLE sniffing

A TI CC1352 or CC26x2 board (CatSniffer, SONOFF CC2652P, or the TI LAUNCHXL-CC26X2R1). The install script clones Sniffle to `tools/Sniffle`. Flash the Sniffle firmware to the board by following `tools/Sniffle/README.md`.

| Variable | Default | What it does |
|----------|---------|-------------|
| `SNIFFLE_RECEIVER` | `None` (searches PATH) | Full path to `sniff_receiver.py` |
| `SNIFFLE_DEVICE` | `/dev/ttyACM0` | Serial port of the CC1352 |
| `SNIFFLE_CAPTURE_SECS` | `60` | Capture window in seconds |

### Stage 29 — BrakTooth BR/EDR PoC runner

An ESP32-WROVER as the attacker board, plus an authorized BR/EDR target. The install script clones the repo to `tools/braktooth`. Build `bt_exploiter` and flash the attacker firmware by following that repo's instructions.

| Variable | Default | What it does |
|----------|---------|-------------|
| `BRAKTOOTH_BIN` | `None` (searches PATH) | Path to the `bt_exploiter` binary |
| `BRAKTOOTH_SERIAL` | `/dev/ttyUSB1` | Serial port of the ESP32 |
| `BRAKTOOTH_TARGET` | `None` | Authorized target BD address (stage refuses to run without this) |
| `BRAKTOOTH_TIMEOUT` | `120` | Seconds for the PoC suite |

### Stage 30 — Proxmark3 NFC/RFID

Proxmark3 RDV4 or Easy. On macOS: `brew install proxmark3`. On Linux: build from source (the install script prints the link). Confirm the client talks to the device with `pm3 --version`.

| Variable | Default | What it does |
|----------|---------|-------------|
| `PROXMARK_AUTOPWN` | `True` | Attempt MIFARE Classic key recovery |
| `PROXMARK_CMD_TIMEOUT` | `30` | Seconds per identify command |
| `PROXMARK_AUTOPWN_TIMEOUT` | `300` | Seconds for `hf mf autopwn` (key recovery can be slow) |

---

## Terminal UI

Morpho opens a Textual TUI by default when stdout is a terminal. Pass `--plain` to use stdin prompts instead (for SSH or headless use).

### Launch form

The launch form collects engagement name, location, interfaces, scan duration, and stage selection. Stages are grouped by protocol. Each checkbox shows the stage's mode (passive, active, or opt-in) and its hardware tag. Stages whose hardware is not detected are dimmed and disabled.

Three buttons at the top of the stage list set checkboxes in bulk:
- **Recommended** — the default safe set (passive and active stages, no opt-in)
- **All** — every stage whose hardware is present
- **None** — clear all

### Dashboard

The dashboard has three panels:

- **Stage list** (left, 32 columns wide, scrollable) — all 30 stages grouped by protocol, with status icons: pending, running, complete, skipped, or error. Press `Ctrl+S` to focus it, then scroll with arrow keys.
- **Log pane** (center) — timestamped, color-coded framework output. The log pane auto-shows when a non-BLE stage runs. Toggle it with `Ctrl+L`.
- **Target table** (right) — every discovered device with its address, class, RSSI, and finding count. Click a column header to sort.

### Keyboard shortcuts

Press `?` during a run to see these in an overlay.

| Key | What it does |
|-----|-------------|
| `Ctrl+C` | Abort the run |
| `Ctrl+X` | Skip the current stage |
| `Ctrl+L` | Show or hide the log pane |
| `Ctrl+R` | Toggle MAC/name redaction (for screen-sharing) |
| `Ctrl+S` | Focus the stage list for keyboard scrolling |
| `?` | Show the keybindings overlay |

### Target selection

Stages that need a specific target show a modal sorted by risk score. Each row has a **WHY** column explaining what makes the device interesting. You can type to filter by name, class, or address. The buttons are **Smart** (high-risk devices), **All**, and **Skip**. Press `Escape` to cancel and skip the stage.

### Active gate

Every opt-in stage shows a full-screen confirmation before any RF transmission. The operator must choose **proceed**, **skip**, or **abort**. There is no default.

---

## CLI reference

```
python morpho.py [OPTIONS]
```

| Flag | Short | Default | What it does |
|------|-------|---------|-------------|
| `--name` | `-n` | `unnamed` | Engagement name for reports |
| `--location` | `-l` | _(empty)_ | Physical location being tested |
| `--engagement` | `-e` | _(auto)_ | Engagement ID (auto-generated UUID if omitted) |
| `--interface` | `-i` | `uart0` | Primary BLE WHAD interface |
| `--esb-interface` | | _(auto)_ | ESB/Unifying interface (auto-detects `rfstorm0`) |
| `--phy-interface` | | _(auto)_ | Sub-GHz PHY interface (auto-detects `yardstickone0`) |
| `--ubertooth-interface` | | _(auto)_ | Passive BLE sniffer (auto-detects `ubertooth0`) |
| `--proxy-interface` | | `hci0` | Second interface for the Stage 6 MITM proxy |
| `--stages` | | `auto` | Comma-separated stage numbers, or `auto` |
| `--opt-in` | | off | Include all opt-in stages (each still needs gate confirmation) |
| `--no-gate` | | off | Skip the active-stage confirmation prompts |
| `--target` | | _(none)_ | Focus on one BD address (can be repeated) |
| `--scan-duration` | | `60` | Stage 1 BLE scan duration in seconds |
| `--plain` | | off | No TUI — use stdin prompts (for SSH or scripting) |
| `--redact` | | off | Replace MACs and names in all output |
| `--debug` | | off | Enable DEBUG-level logging |

### Examples

```bash
# TUI mode (default when stdout is a terminal)
python morpho.py

# TUI with pre-filled fields
python morpho.py -n "Lobby-Floor1" -l "Building A"

# Plain mode for SSH
python morpho.py --plain -n "Lobby-Floor1" -l "Building A"

# Pick specific stages
python morpho.py --plain -n "Lobby-Floor1" --stages 1,2,5,7,8

# Include all opt-in stages (gate prompts still appear)
python morpho.py -n "Lobby-Floor1" --opt-in

# Focus on one target
python morpho.py -n "Lobby-Floor1" --target <target-addr>

# ESB and Sub-GHz only (no BLE dongle needed)
python morpho.py -n "Lobby-Floor1" --stages 10,14,17

# Long scan, no prompts (scripted use)
python morpho.py -n "Lobby-Floor1" --scan-duration 300 --no-gate

# Debug logging
python morpho.py -n "Lobby-Floor1" --debug
```

---

## Stages

### BLE (uart0 / nRF52840)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 1 | Environment Mapping | Passive | Scans BLE advertisements, classifies devices, and scores risk 0–10. Ubertooth supplements range when connected. |
| 2 | Connection Intelligence | Passive | Sniffs `CONNECT_IND` packets and extracts pairing keys (LTK/IRK/CSRK) with `wanalyze`. Recovers GATT profiles from PCAP. |
| 3 | Identity Cloning | Active | Clones a target's BD address and GATT profile as a rogue peripheral. Records central writes. Optional transparent relay via `wble-spawn`. |
| 4 | Reactive Jamming | **Opt-in** | Disrupts BLE advertising or connections with `reactive_jam`. Target chosen at runtime. |
| 5 | GATT Enum + Shell | Active | Connects, enumerates the full GATT profile, reads Battery/DIS/HR services, and opens a [GATT shell](#gatt-shell). MTU negotiated to 247. |
| 6 | MITM Proxy | **Opt-in** | Transparent BLE man-in-the-middle via `wble-proxy`. Optional link-layer mode intercepts all L2CAP traffic. Needs two RF interfaces. |
| 7 | GATT Fuzzer | Active | Sends oversized and malformed payloads to every writable handle. Records which handles enforce validation. |
| 8 | Semantic PoC | Active | Targeted GATT writes: device rename (0x2A00), alert trigger (0x2A06), HR control reset (0x2A39), proprietary channel probing, raw ATT PDU probe, and inline LESC pairing escalation. |
| 9 | Packet Injection | **Opt-in** | ADV flood/replay via `wsniff`+`winject`, or InjectaBLE PDU injection into a live connection using Stage 2 channel parameters. |
| 13 | SMP Pairing Scan | Active | Tests four pairing modes (LESC/Legacy with Just Works/Bonding). Extracts distributed keys from the security database. |
| 16 | L2CAP CoC | **Opt-in** | Tests LE L2CAP Connection-Oriented Channels. Probes PSMs 0x0023–0x00FF for unauthenticated channels and fuzzes accepted ones with malformed SDUs. |
| 20 | Connection Hijacker | **Opt-in** | InjectaBLE technique: syncs to a live BLE connection from Stage 2 parameters, evicts the central via `LL_TERMINATE`, and opens a [GATT shell](#gatt-shell). The dongle must support `can_reactive_jam`. |

### 802.15.4 (uart0 / nRF52840)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 11 | ZigBee Recon | Passive/Active | Passive channel survey, PAN ID extraction, auto-decrypt, and key recovery. Active modes: rogue coordinator (opens join window, captures keys) and end-device join (proves open association). |
| 12 | PHY ISM Survey | Passive | Sweeps 2402–2480 MHz in 2 MHz steps. Aggregates into 5 MHz bands with packet count and peak RSSI. Also probes 433/868/915 MHz for LoRa. |
| 23 | Raw 802.15.4 Survey | Passive | Full 16-channel (11–26) scan. Classifies each frame as ZigBee, Thread, WirelessHART, RF4CE, or Unknown. Auto-selected with Stage 11. |

### ESB / Unifying (rfstorm0, falls back to uart0)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 10 | Unifying / MouseJack | Active | Passive scan + keylog + pairing key recovery. MouseJack keystroke injection. DuckyScript playback. Mouse move+click injection. |
| 14 | ESB Raw Scan | Passive | All-channel ESB scan. Flags low-entropy (plaintext) payloads. |
| 18 | ESB PRX/PTX Active | **Opt-in** | PRX: listens as Primary Receiver with ACK payloads. PTX: `synchronize()` then `send_data()` to inject unauthenticated frames. |
| 19 | Unifying Python API | **Opt-in** | Mouse and keyboard injection via the WHAD Unifying Python API. DuckyScript parser (STRING/ENTER/DELAY/modifiers). |
| 22 | RF4CE Recon | **Opt-in** | Scans 802.15.4 channels 15, 20, 25 (RF4CE band plan). Identifies remote control pairing frames and records node addresses. |

### LoRaWAN (external LoRa radio)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 15 | LoRaWAN Recon | Passive | Captures JoinRequest (DevEUI, AppEUI, DevNonce) and DataUp frames. Tests DevNonce replay. |

### Sub-GHz (yardstickone0 / rfcat)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 17 | Sub-GHz PHY Survey | **Opt-in** | GFSK sweep across 300–928 MHz with protocol hints (Z-Wave, 433 MHz remotes, LoRa, TPMS). OOK/ASK pass at 315, 433, 434, 868, 915 MHz. |
| 25 | Sub-GHz Spectrum Survey | Passive | RSSI sweep across ISM bands using rfcat. |
| 26 | Sub-GHz Capture + Replay | **Opt-in** | Captures OOK/ASK/FSK signals and replays them. De Bruijn brute-force for fixed-code remotes. |

### 2.4 GHz HID (nRF Research Firmware dongle)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 24 | MouseJack HID Recon | **Opt-in** | Promiscuous 2.4 GHz scan for HID devices. |

### Bluetooth Classic (hci / ubertooth0)

| # | Name | Mode | What it does |
|---|------|------|-------------|
| 21 | BR/EDR Scout | Passive/Active | `hcitool inquiry` discovers BR/EDR devices. `sdptool browse` enumerates services and flags risky profiles (SPP, OBEX Push/FTP, BNEP/PAN). Ubertooth passive piconet sniff when connected. |

### Extended hardware stages

These stages need extra hardware beyond the core WHAD dongles. Each one checks for its tool at startup and skips itself with a warning if the tool or board is absent. All are opt-in.

| # | Name | Mode | Hardware | What it does |
|---|------|------|----------|-------------|
| 27 | RTL-SDR Sub-GHz Decode | Passive | RTL-SDR + `rtl_433` | Hops 315/433/868/915 MHz and decodes protocols (not just energy). Flags fixed-code OOK remotes as replayable, rolling-code as recorded-only, and sensor/TPMS telemetry sent in the clear. |
| 28 | Sniffle BLE Sniff | Passive | TI CC1352 + Sniffle fw | Captures BLE to PCAP with connection-following across all 37 data channels. Reports connections, pairing/encryption setup, and plaintext data PDUs. Strengthens Stage 2 and the Stage 20 hijack. |
| 29 | BrakTooth PoC Runner | **Active** | ESP32 + BrakTooth fw | Runs the BrakTooth BR/EDR PoC suite against an authorized target and reports whether it crashed or misbehaved. Requires `config.BRAKTOOTH_TARGET` or `--target`. |
| 30 | Proxmark3 NFC/RFID | **Active** | Proxmark3 + `pm3` | Identifies a presented card. Flags 125 kHz fixed-ID tags (EM410x/HID Prox) as cloneable, and MIFARE Classic cards with default keys or recoverable Crypto1 keys. |

> [!NOTE]
> Stages 27–30 are built and unit-tested. Their live-RF paths have not yet been verified on real hardware.

### GATT shell

The GATT shell opens after Stage 5 enumeration or a Stage 20 hijack. It gives you direct read/write access to the target's GATT handles.

| Command | What it does |
|---------|-------------|
| `read <handle>` | ATT Read Request (hex output) |
| `write <handle> <hex>` | ATT Write Request |
| `wnr <handle> <hex>` | Write then read back for confirmation |
| `sub <handle>` | Enable notifications |
| `unsub <handle>` | Disable notifications |
| `notify <handle>` | Capture one notification value |
| `info` | Print the full GATT profile table |
| `connupdate <ms> [lat] [to_ms]` | LL Connection Parameter Update |
| `whack` | Oscillate interval 7.5 ms to 4000 ms for 5 rounds (stress test) |
| `pyshell` | Python REPL with `central`, `periph_dev`, `target` in scope |
| `quit` | Disconnect and exit |

In TUI mode, press `Ctrl+C` to disconnect and return to the dashboard, or `Ctrl+L` to clear the shell log.

---

## Auto stage selection

When `--stages` is `auto` (the default), Morpho picks stages based on what hardware is connected:

| Capability detected | Stages selected |
|--------------------|----------------|
| `can_scan` / `can_sniff` / `can_central` / `can_peripheral` | 1, 2, 3, 5, 7, 8, 13 |
| `can_unifying` | 10 |
| `can_esb` | 14 |
| `can_zigbee` | 11, 23 |
| `can_phy` | 12 |
| `can_lorawan` | 15 |
| YardStickOne detected | 17 |
| HCI adapter or Ubertooth detected | 21 |

**Opt-in stages (4, 6, 9, 16, 17, 18, 19, 20, 22, 24, 26, 27, 28, 29, 30) are never auto-selected.** Use `--opt-in` to include them all, or list them explicitly with `--stages`. Stages 27–30 also need their specific hardware and self-skip if the tool is absent.

Example with a full hardware set:
```
Auto:          1, 2, 3, 5, 7, 8, 10, 11, 12, 13, 14, 17, 21, 23
With --opt-in: all of the above + 4, 6, 9, 16, 18, 19, 20, 22
```

---

## Device classification

Stage 1 classifies every device using three sources, checked in this order:

1. **OUI lookup** (`oui.csv`) — maps the first 3 bytes of the MAC to an IEEE vendor.
2. **SIG company ID** (`company_identifiers.yaml`) — matches the manufacturer-specific advertising record.
3. **Hardcoded fallback** (`config.COMPANY_IDS`) — 30+ supplemental entries for common vendors.

**Device classes:**

| Class | Matched by (examples) |
|-------|----------------------|
| `access_control` | lock, door, access, badge, gate, Schlage, August, Yale, Nuki |
| `medical` | patient, monitor, pump, SPO2, glucose, Omron, Withings |
| `industrial` | PLC, HMI, SCADA, relay, actuator, Modbus, gateway |
| `smart_home` | Govee, Philips Hue, LIFX, Wyze, Shelly, Tuya, SwitchBot |
| `mobile_device` | iPhone, iPad, Galaxy, Pixel, AirPods, Apple Watch |
| `peripheral` | Razer, Logitech, keyboard, earbud, headset, Jabra, Bose |
| `sensor` | HVAC, temp, humid, smoke, Ruuvi, SensorPush, BTHome |

Priority order: name pattern, then manufacturer pattern, then service UUID. Devices that match nothing are tagged `unknown`.

**Risk scoring (0–10):** factors include device class, connectable flag, address type (public addresses add 1 point), RSSI proximity, and high-value name matches (add 3 points). Devices that score 8 or higher show as **CRIT** in the target selection modal.

---

## Configuration

Edit `config.py` to change defaults. CLI flags override config values at runtime.

| Variable | Default | What it does |
|----------|---------|-------------|
| `INTERFACE` | `uart0` | Primary BLE dongle |
| `ESB_INTERFACE` | auto | ESB/Unifying dongle |
| `PHY_SUBGHZ_INTERFACE` | auto | Sub-GHz PHY dongle |
| `UBERTOOTH_INTERFACE` | auto | Passive BLE sniffer |
| `PROXY_INTERFACE` | `hci0` | Second interface for the Stage 6 MITM proxy |
| `SCAN_DURATION` | `60` | Stage 1 BLE scan duration (seconds) |
| `RSSI_MIN_FILTER` | `0` | Ignore devices weaker than this dBm value (0 = off) |
| `ACTIVE_GATE` | `True` | Show confirmation prompts before active stages |
| `VERBOSE_MODE` | `False` | Print WHAD narration lines (for training or classrooms) |
| `S3_SPAWN_MODE` | `False` | Use `wble-spawn` transparent relay in Stage 3 instead of static clone |
| `UNIFYING_LOCALE` | `us` | Keyboard locale for `wuni-keyboard -l` |
| `UNIFYING_DUCKY_SCRIPT` | `None` | Path to a DuckyScript file for Stage 10/19 ducky mode |
| `UNIFYING_KBD_TEXT` | `Hello from WHAD` | Text for Stage 19 keyboard injection |
| `UNIFYING_SYNC_TIMEOUT` | `15` | Seconds to wait for `synchronize()` |
| `ESB_PRX_TIMEOUT` | `30` | Stage 18 PRX listen window (seconds) |
| `ESB_PTX_PAYLOAD` | `050000000000` | Stage 18 PTX injection payload (hex) |
| `SUBGHZ_SWEEP_SECS` | `120` | Stage 17 total sweep budget (seconds) |
| `SUBGHZ_PER_FREQ_SECS` | `2` | Stage 17 dwell time per frequency |
| `LORAWAN_REGION` | `EU868` | Stage 15 LoRaWAN regional plan (`EU868` or `US915`) |
| `ZIGBEE_COORD_SECS` | `60` | Stage 11 coordinator join window (seconds) |
| `RF4CE_SNIFF_SECS` | `30` | Stage 22 dwell per channel |
| `RTL433_FREQS` | `[315, 433.92, 868, 915]` | Stage 27 band centers in MHz |
| `RTL433_DWELL_SECS` | `30` | Stage 27 seconds per frequency |
| `SNIFFLE_DEVICE` | `/dev/ttyACM0` | Stage 28 CC1352 serial port |
| `SNIFFLE_CAPTURE_SECS` | `60` | Stage 28 capture window (seconds) |
| `BRAKTOOTH_SERIAL` | `/dev/ttyUSB1` | Stage 29 ESP32 serial port |
| `BRAKTOOTH_TARGET` | `None` | Stage 29 authorized target BD address (required) |
| `BRAKTOOTH_TIMEOUT` | `120` | Stage 29 PoC suite timeout (seconds) |
| `PROXMARK_AUTOPWN` | `True` | Stage 30: attempt MIFARE Classic key recovery |
| `PROXMARK_CMD_TIMEOUT` | `30` | Stage 30 per-command timeout (seconds) |

---

## Output

| Artifact | Location |
|----------|----------|
| SQLite findings database | `./findings.db` |
| Markdown report | `./reports/report_<eng_id>.md` |
| JSON report | `./reports/report_<eng_id>.json` |
| SARIF 2.1.0 report | `./reports/report_<eng_id>.sarif` |
| Per-stage PCAPs | `./pcaps/<eng_id>/s<N>_<addr>.pcap` |
| GATT profiles (Stage 5) | `./reports/s5_profile_<addr>_<eng_id>.json` |
| Unifying PCAP (Stage 10) | `./pcaps/s10_unifying_<eng_id>_<addr>.pcap` |

Every finding in the reports carries a **confidence** level (confirmed, likely, or potential), a **CWE** identifier, and a **CVSS v3.1** score.

- **Confirmed** means the attack succeeded or key material was captured on the air.
- **Potential** means a vulnerable-looking service was seen but not actively proven. Triage these before prioritizing.
- CVSS scores marked *(nominal)* are band midpoints from the qualitative severity. For findings with a CVE, the linked NVD entry is the authoritative score.

---

## Finding types

<details>
<summary>All finding types (click to expand)</summary>

| Finding | Severity | Stage |
|---------|----------|-------|
| `gatt_poc` | high / medium / low | 8 |
| `ble_connection_hijacked` | critical | 20 |
| `ble_hijack_attempted` | info | 20 |
| `mitm_proxy` | critical / high / medium | 6 |
| `mousejack_keystroke_injection` | critical | 10 |
| `mousejack_ducky_injection` | critical | 10 |
| `mousejack_mouse_injection` | medium | 10 |
| `unifying_device_discovered` | medium | 10 |
| `unifying_keystrokes_captured` | high | 10 |
| `unifying_pairing_key_recovered` | critical | 10 |
| `esb_device_discovered` | info | 14 |
| `esb_unencrypted_traffic` | medium | 14 |
| `esb_prx_frames_captured` | high / medium | 18 |
| `esb_ptx_injection` | critical / high | 18 |
| `esb_replay_accepted` | critical / high | 18 |
| `unifying_api_mouse_injection` | critical | 19 |
| `unifying_api_keyboard_injection` | critical | 19 |
| `unifying_api_ducky_injection` | critical | 19 |
| `zigbee_network_discovered` | medium | 11 |
| `zigbee_keys_recovered` | high | 11 |
| `zigbee_coordinator_join` | high | 11 |
| `zigbee_enddevice_joined` | critical | 11 |
| `zigbee_enddevice_rejected` | info | 11 |
| `phy_rf_activity` | info | 12 |
| `phy_subghz_rf_activity` | info | 17 |
| `phy_subghz_ook_activity` | info | 17 |
| `l2cap_coc_open_psm` | critical / high | 16 |
| `smp_pairing_vulnerable` | high / medium | 13 |
| `lorawan_fcnt_anomaly` | medium | 15 |
| `btc_device_found` | info | 21 |
| `btc_exposed_services` | medium | 21 |
| `btc_weak_security_mode` | high | 21 |
| `btc_piconet_sniffed` | high | 21 |
| `rf4ce_device_discovered` | medium | 22 |
| `rf4ce_pairing_frame` | high | 22 |
| `dot15d4_rf_activity` | info | 23 |
| `dot15d4_protocol_classified` | info | 23 |
| `subghz_device_decoded` | info | 27 |
| `subghz_rolling_code` | info | 27 |
| `subghz_fixed_code` | critical | 27 |
| `subghz_sensor_cleartext` | medium | 27 |
| `ble_connection_sniffed` | info | 28 |
| `ble_sniffle_pairing_captured` | high | 28 |
| `ble_plaintext_sniffed` | high | 28 |
| `braktooth_crash` | high | 29 |
| `braktooth_anomaly` | medium | 29 |
| `braktooth_attempted` | info | 29 |
| `nfc_card_detected` | info | 30 |
| `rfid_cloneable` | critical | 30 |
| `nfc_default_key` | high | 30 |
| `nfc_crypto1_cracked` | high | 30 |

</details>

---

## Troubleshooting

**`whadup: command not found`** — The virtual environment is not active. Run `source .venv/bin/activate`.

**`Permission denied: /dev/ttyACM0`** — Your user is not in the `dialout` group. Run `sudo usermod -aG dialout $USER && newgrp dialout`.

**`WhadDeviceTimeout` at startup** — The ButteRFly firmware does not re-send DeviceReady after boot, so `reset()` times out. Morpho patches `reset()` to a no-op and handles this automatically. This message is expected.

**TUI garbled over SSH** — Set `export TERM=xterm-256color`, or use plain mode: `python morpho.py --plain --stages 1,2,5 --no-gate`.

**No BLE dongle connected (only rfstorm0 or yardstickone0)** — BLE stages are skipped with a warning. ESB and Sub-GHz stages run normally.

**Stage 5/7: "No characteristics parsed"** — The target may not support the `wble-central profile` format. Stage 8 uses the Python WHAD API to self-profile and will still attempt its writes.

**Stage 10: no Unifying devices found** — `wuni-scan` exits when no devices are present and restarts for the full scan window. Confirm the dongle is `rfstorm0` with `whadup` and that the target device is actively transmitting.

**Stage 14: ESB Scanner TypeError on nRF52840** — This is a known WHAD v1.2.x bug. Morpho monkey-patches `Connector.sniff()` to absorb the extra kwargs. For ESB scanning without the bug, use an RfStorm dongle — it uses `whad.esb.Sniffer` which is not affected.

**Stage 18/19: `synchronize()` fails** — The target must be actively transmitting. Keep the dongle within about 10 meters and make sure the device is in use (mouse moving, keyboard typing).

**Stage 20: hijack never syncs** — The InjectaBLE technique needs the target connection to still be active and in range. Stage 2 must have captured valid connection parameters (access address, CRC init, channel map, hop interval) in the same session. The dongle must support `can_reactive_jam`.

**Stage 21: `hcitool: command not found`** — Install BlueZ: `sudo apt install bluez`. For Ubertooth sniffing, also install `sudo apt install ubertooth`.

**All devices classified as `mobile_device`** — The `company_identifiers.yaml` file may be matching too broadly on manufacturer-specific advertising records (for example, company ID `0x004C` matches all Apple iBeacons). Remove the file to fall back to OUI-based classification.

---

## Legal

Morpho is for authorized security testing and professional penetration testing only. You are responsible for how you use it.

Running Morpho against wireless devices, networks, or infrastructure you do not own or lack written authorization to test may violate:

- **United States:** Computer Fraud and Abuse Act (18 U.S.C. 1030), Electronic Communications Privacy Act (18 U.S.C. 2510–2523), FCC Part 15 / Part 97
- **European Union:** Directive on Attacks Against Information Systems (2013/40/EU) and national implementations
- **United Kingdom:** Computer Misuse Act 1990
- **Canada:** Criminal Code 342.1, 184, 193
- **Australia:** Criminal Code Act 1995, 477–478

RF transmission may also implicate spectrum licensing law independent of computer crime statutes.

The authors, contributors, and distributors of Morpho make no warranty, express or implied, regarding fitness for any purpose. They accept no liability for damages, legal consequences, or harm from use or misuse, and do not endorse any use that violates applicable law.

Before using this tool:

1. Obtain written authorization scoped to specific devices, frequency bands, and time windows.
2. Confirm that RF transmission is permitted in your jurisdiction and location.
3. Coordinate with facility owners, spectrum regulators, and legal counsel as appropriate.

This software is released under the MIT License. See `LICENSE` for terms.

If you are unsure whether your intended use is lawful, do not proceed.
