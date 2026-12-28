"""
core/stage_catalog.py — the single source of truth for the stage list.

Both the CLI help banner (morpho._STAGE_GROUPS) and the TUI launch form
(tui/screens/launch.py) are built from this one list, so they can never drift
apart again (the Phase 2 stages were previously missing from the launch form
because the two lists were maintained separately).

Each stage has:
  num            stage number
  group          protocol group it belongs to (display grouping + banner)
  label          short human label
  mode           "passive" | "active" | "passive*" | "active*"  ('*' = opt-in)
  note           small tag shown in the banner (e.g. "[sdr]")
  default_checked  whether the TUI checks it by default (opt-in stages are off)

Pure data module — no WHAD, no textual, no I/O.
"""

from __future__ import annotations

from dataclasses import dataclass

# Stages the TUI leaves unchecked by default (opt-in / active-risk / extra-hw).
# Mirrors the launch form's historical default plus the Phase 2 stages.
_OFF_BY_DEFAULT: frozenset[int] = frozenset(
    {3, 4, 6, 9, 16, 17, 18, 19, 20, 22, 24, 26, 27, 28, 29, 30}
)


@dataclass(frozen=True)
class StageMeta:
    num: int
    group: str
    label: str
    mode: str
    note: str = ""

    @property
    def opt_in(self) -> bool:
        return self.mode.endswith("*")

    @property
    def default_checked(self) -> bool:
        return self.num not in _OFF_BY_DEFAULT


# Order within a group and group order are both significant (they drive display).
CATALOG: tuple[StageMeta, ...] = (
    # BLE · uart0 / nRF52840
    StageMeta(1,  "BLE  ·  uart0 / nRF52840", "environment mapping",     "passive"),
    StageMeta(2,  "BLE  ·  uart0 / nRF52840", "connection intelligence", "passive"),
    StageMeta(3,  "BLE  ·  uart0 / nRF52840", "identity cloning",        "active"),
    StageMeta(4,  "BLE  ·  uart0 / nRF52840", "reactive jamming",        "active*"),
    StageMeta(5,  "BLE  ·  uart0 / nRF52840", "gatt enum + shell",       "active"),
    StageMeta(6,  "BLE  ·  uart0 / nRF52840", "mitm proxy",              "active*"),
    StageMeta(7,  "BLE  ·  uart0 / nRF52840", "gatt write fuzzer",       "active"),
    StageMeta(8,  "BLE  ·  uart0 / nRF52840", "semantic poc",            "active"),
    StageMeta(9,  "BLE  ·  uart0 / nRF52840", "packet injection",        "active*"),
    StageMeta(13, "BLE  ·  uart0 / nRF52840", "smp pairing scan",        "active"),
    StageMeta(16, "BLE  ·  uart0 / nRF52840", "l2cap coc",               "active*"),
    StageMeta(20, "BLE  ·  uart0 / nRF52840", "ble connection hijacker", "active*"),
    # 802.15.4
    StageMeta(11, "802.15.4  ·  uart0 / nRF52840", "zigbee recon",            "passive"),
    StageMeta(12, "802.15.4  ·  uart0 / nRF52840", "phy ism survey (2.4GHz)", "passive"),
    StageMeta(23, "802.15.4  ·  uart0 / nRF52840", "raw 802.15.4 survey",     "passive", "[+s11]"),
    # ESB / Unifying
    StageMeta(10, "ESB / UNIFYING  ·  rfstorm0  →  uart0 fallback", "unifying / mousejack", "active"),
    StageMeta(14, "ESB / UNIFYING  ·  rfstorm0  →  uart0 fallback", "esb raw scan",         "passive"),
    StageMeta(18, "ESB / UNIFYING  ·  rfstorm0  →  uart0 fallback", "esb prx/ptx",          "active*"),
    StageMeta(19, "ESB / UNIFYING  ·  rfstorm0  →  uart0 fallback", "unifying python api",  "active*"),
    StageMeta(22, "ESB / UNIFYING  ·  rfstorm0  →  uart0 fallback", "rf4ce recon",          "passive*"),
    # LoRaWAN
    StageMeta(15, "LORAWAN  ·  external LoRa radio", "lorawan recon", "passive"),
    # Sub-GHz (YardStickOne / rfcat)
    StageMeta(17, "SUB-GHz  ·  yardstickone0 / rfcat", "sub-ghz phy survey",      "passive*"),
    StageMeta(25, "SUB-GHz  ·  yardstickone0 / rfcat", "sub-ghz spectrum survey", "passive", "[rfcat]"),
    StageMeta(26, "SUB-GHz  ·  yardstickone0 / rfcat", "sub-ghz capture+replay",  "active*", "[rfcat]"),
    # 2.4 GHz HID
    StageMeta(24, "2.4 GHz HID  ·  nRF Research Firmware dongle", "mousejack hid recon", "active*"),
    # Bluetooth Classic
    StageMeta(21, "BLUETOOTH CLASSIC  ·  hci / ubertooth0", "br/edr scout", "passive"),
    # Phase 2 extended-hardware stages
    StageMeta(27, "SUB-GHz DECODE  ·  RTL-SDR / rtl_433", "rtl_433 protocol decode", "passive*", "[sdr]"),
    StageMeta(28, "BLE SNIFFER  ·  CC1352 / Sniffle",     "sniffle ble sniff",       "passive*", "[cc1352]"),
    StageMeta(29, "BR/EDR PoC  ·  ESP32 / BrakTooth",     "braktooth poc runner",    "active*",  "[esp32]"),
    StageMeta(30, "NFC / RFID  ·  Proxmark3",             "proxmark nfc/rfid",       "active*",  "[pm3]"),
)


def by_group() -> list[tuple[str, list[StageMeta]]]:
    """Return [(group_title, [StageMeta, ...])] in catalogue order."""
    groups: list[tuple[str, list[StageMeta]]] = []
    index: dict[str, list[StageMeta]] = {}
    for meta in CATALOG:
        if meta.group not in index:
            lst: list[StageMeta] = []
            index[meta.group] = lst
            groups.append((meta.group, lst))
        index[meta.group].append(meta)
    return groups


def opt_in_stages() -> frozenset[int]:
    """Stage numbers that are opt-in (mode ends with '*')."""
    return frozenset(m.num for m in CATALOG if m.opt_in)


def all_numbers() -> frozenset[int]:
    return frozenset(m.num for m in CATALOG)


def banner_groups() -> list[tuple[str, list[tuple[str, str, str, str]]]]:
    """Rows for the CLI help banner: (title, [(num2, label, mode, note), ...])."""
    return [
        (title, [(f"{m.num:02d}", m.label, m.mode, m.note) for m in members])
        for title, members in by_group()
    ]
