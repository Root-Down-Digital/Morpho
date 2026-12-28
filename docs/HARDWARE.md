# Hardware setup — Phase 2 stages

`./scripts/install.sh` installs the host tools and Python deps and clones the
source-build tools into `tools/`. It cannot flash firmware onto a board that
isn't connected, so the per-board steps below are yours to run once the hardware
is on the bench. Every Phase 2 stage self-skips with a warning if its tool or
board is missing, so a partial setup still runs the rest of the framework.

Current status: the stage logic (parsing, classification, findings) is
unit-tested, but the live-RF path of each stage below has **not yet been run
against real hardware**. Treat a stage as proven only after an on-air run
against a known target (see `docs/TODO.md`, "Verification debt").

---

## Stage 27 — RTL-SDR sub-GHz decode (`rtl_433`)

- **Hardware:** any RTL2832U RTL-SDR (RTL-SDR Blog V4 recommended) + an antenna
  for the band you care about (433/868/915 MHz).
- **Tools (installed by the script):** `rtl_433`, `librtlsdr`, `urh`.
- **Setup:** plug in, then confirm the radio is seen:
  ```bash
  rtl_test -t
  ```
- **Config (`config.py`):** `RTL433_DEVICE`, `RTL433_FREQS`, `RTL433_DWELL_SECS`.
- **Run:** `python morpho.py --stages 27 --opt-in`

No firmware flashing — the RTL-SDR is receive-only.

## Stage 28 — Sniffle BLE sniffing (TI CC1352)

- **Hardware:** TI CC1352 / CC26x2 board — CatSniffer, SONOFF CC2652P, or TI
  LAUNCHXL-CC26X2R1.
- **Tools:** cloned to `tools/Sniffle`. Flash the Sniffle firmware to the board
  following the Sniffle README (`tools/Sniffle/README.md`).
- **Config:**
  ```python
  SNIFFLE_RECEIVER = "<repo>/tools/Sniffle/python_cli/sniff_receiver.py"
  SNIFFLE_DEVICE   = "/dev/tty.usbmodemXXXX"   # the CC1352 serial port
  ```
- **Run:** `python morpho.py --stages 28 --opt-in`

Parsing the capture needs `scapy` with BTLE layers (installed by the script).

## Stage 29 — BrakTooth BR/EDR PoC runner (ESP32)

- **Hardware:** an ESP32 (ESP32-WROVER) as the attacker board, plus an
  authorised BR/EDR **target** device to test.
- **Tools:** cloned to `tools/braktooth`; `esptool` (installed by the script)
  flashes the ESP32. Build the host tool and flash the attacker firmware per that
  repo's instructions.
- **Config:** `BRAKTOOTH_BIN` (host binary), `BRAKTOOTH_TARGET` (authorised
  target BD address — the stage refuses to run without one), `BRAKTOOTH_TIMEOUT`.
- **Run:** `python morpho.py --stages 29 --opt-in --target <authorised-target-addr>`
- **Note:** this is an active stage behind the confirmation gate. Only run it
  against a device you are authorised to crash-test. The output-marker parser is
  best-effort and must be confirmed against the real BrakTooth output on first
  bench run (markers live in `stages/s29_braktooth.py` `_OUTCOME_MARKERS`).

## Stage 30 — Proxmark3 NFC/RFID (`pm3`)

- **Hardware:** Proxmark3 RDV4 or Easy.
- **Tools:** `proxmark3` client (brew installs it; on Linux build from source —
  the script prints the link).
- **Setup:** confirm the client talks to the device:
  ```bash
  pm3 --version
  ```
- **Config:** `PROXMARK_AUTOPWN` (attempt MIFARE key recovery), `PROXMARK_CMD_TIMEOUT`,
  `PROXMARK_AUTOPWN_TIMEOUT`.
- **Run:** present a card to the antenna, then
  `python morpho.py --stages 30 --opt-in`

---

## Already supported (core)

| Board | Interface | Stages |
|-------|-----------|--------|
| nRF52840 MDK (ButteRFly) | `uart0` | BLE 1–9, 11–13, 16, 20, 23; 802.15.4 |
| RfStorm (nRF24) | `rfstorm0` | ESB / Unifying 10, 14, 18, 19 |
| YARD Stick One | `yardstickone0` | Sub-GHz 17, 25, 26 |
| Ubertooth One | `ubertooth0` | BLE sniff support; BR/EDR 21 |
