# Hardware setup

`./scripts/install.sh` installs the host tools and Python dependencies and clones the source-build tools into `tools/`. It cannot flash firmware onto a board that is not plugged in, so the per-board steps below are yours to run once the hardware is on the bench.

Every stage checks for its tool at startup. If a tool or board is missing, the stage skips itself with a warning and the rest of the run continues.

Stages 27–30 are built and unit-tested. Their live-RF paths have **not yet been verified on real hardware**. Treat a stage as proven only after you run it on the air against a known target. See [TODO.md](TODO.md) for the verification checklist.

---

## Stage 27 — RTL-SDR Sub-GHz decode (rtl_433)

**Hardware:** any RTL2832U-based RTL-SDR dongle (RTL-SDR Blog V4 recommended) and an antenna for the band you are testing (433, 868, or 915 MHz).

**Tools (installed by the script):** `rtl_433`, `librtlsdr`, `urh`.

**Setup:** plug in the dongle and confirm the radio is detected:

```bash
rtl_test -t
```

**Config (`config.py`):**

| Variable | Default | What it does |
|----------|---------|-------------|
| `RTL433_DEVICE` | `"0"` | RTL-SDR device index or serial number for the `-d` flag |
| `RTL433_FREQS` | `[315, 433.92, 868, 915]` | Band centers in MHz to hop across |
| `RTL433_DWELL_SECS` | `30` | Seconds to listen on each frequency |

**Run:** `python morpho.py --stages 27 --opt-in`

No firmware flashing is needed. The RTL-SDR is receive-only.

---

## Stage 28 — Sniffle BLE sniffing (TI CC1352)

**Hardware:** a TI CC1352 or CC26x2 board. CatSniffer, SONOFF CC2652P, and the TI LAUNCHXL-CC26X2R1 all work.

**Tools:** cloned to `tools/Sniffle` by the install script. Flash the Sniffle firmware to the board by following the instructions in `tools/Sniffle/README.md`.

**Config (`config.py`):**

| Variable | Default | What it does |
|----------|---------|-------------|
| `SNIFFLE_RECEIVER` | `None` (searches PATH) | Full path to Sniffle's `sniff_receiver.py` |
| `SNIFFLE_DEVICE` | `/dev/ttyACM0` | Serial port of the CC1352 running Sniffle firmware |
| `SNIFFLE_CAPTURE_SECS` | `60` | Capture window in seconds |

**Run:** `python morpho.py --stages 28 --opt-in`

The capture parser needs `scapy` with BTLE layers (installed by the script).

---

## Stage 29 — BrakTooth BR/EDR PoC runner (ESP32)

**Hardware:** an ESP32-WROVER as the attacker board, plus an authorized BR/EDR target device to test against.

**Tools:** cloned to `tools/braktooth` by the install script. `esptool` (also installed) flashes the ESP32. Build the host tool (`bt_exploiter`) and flash the attacker firmware by following that repo's instructions.

**Config (`config.py`):**

| Variable | Default | What it does |
|----------|---------|-------------|
| `BRAKTOOTH_BIN` | `None` (searches PATH) | Path or name of the `bt_exploiter` binary |
| `BRAKTOOTH_SERIAL` | `/dev/ttyUSB1` | Serial port of the ESP32 running BrakTooth firmware |
| `BRAKTOOTH_TARGET` | `None` | Authorized target BD address (stage refuses to run without this) |
| `BRAKTOOTH_TIMEOUT` | `120` | Seconds for the PoC suite |

**Run:** `python morpho.py --stages 29 --opt-in --target <authorized-target-addr>`

This is an active stage behind the confirmation gate. Only run it against a device you are authorized to crash-test. The output parser is best-effort and should be confirmed against the real `bt_exploiter` output on the first bench run. The outcome markers live in `stages/s29_braktooth.py` under `_OUTCOME_MARKERS`.

---

## Stage 30 — Proxmark3 NFC/RFID (pm3)

**Hardware:** Proxmark3 RDV4 or Proxmark3 Easy.

**Tools:** `proxmark3` client. On macOS, `brew install proxmark3` installs it. On Linux, build from source (the install script prints the link).

**Setup:** confirm the client can talk to the device:

```bash
pm3 --version
```

**Config (`config.py`):**

| Variable | Default | What it does |
|----------|---------|-------------|
| `PROXMARK_AUTOPWN` | `True` | Attempt MIFARE Classic key recovery when a MIFARE card is detected |
| `PROXMARK_CMD_TIMEOUT` | `30` | Seconds per identify command |
| `PROXMARK_AUTOPWN_TIMEOUT` | `300` | Seconds for `hf mf autopwn` (key recovery can be slow) |

**Run:** present a card to the antenna, then `python morpho.py --stages 30 --opt-in`.

---

## Core hardware (already supported)

| Board | Interface | Stages |
|-------|-----------|--------|
| nRF52840 MDK (ButteRFly) | `uart0` | BLE 1–9, 11–13, 16, 20, 23; 802.15.4 |
| RfStorm (nRF24) | `rfstorm0` | ESB / Unifying 10, 14, 18, 19 |
| YARD Stick One | `yardstickone0` | Sub-GHz 17, 25, 26 |
| Ubertooth One | `ubertooth0` | BLE sniff support; BR/EDR 21 |
