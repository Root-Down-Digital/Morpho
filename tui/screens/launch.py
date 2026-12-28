from __future__ import annotations

from dataclasses import dataclass, field
from textual.app import ComposeResult
from textual.message import Message
from textual.screen import Screen
from rich.text import Text as RichText
from textual.widgets import Button, Checkbox, Input, Label, Static
from textual.containers import Grid, Horizontal, Vertical, ScrollableContainer

import config
from core import stage_catalog


# ── BBS art header (shown at top of launch form) ──────────────────────────────
# Block-letter art — MORPHO banner
_BBS_ART = """\
███╗   ███╗ ██████╗ ██████╗ ██████╗ ██╗  ██╗ ██████╗ 
████╗ ████║██╔═══██╗██╔══██╗██╔══██╗██║  ██║██╔═══██╗
██╔████╔██║██║   ██║██████╔╝██████╔╝███████║██║   ██║
██║╚██╔╝██║██║   ██║██╔══██╗██╔═══╝ ██╔══██║██║   ██║
██║ ╚═╝ ██║╚██████╔╝██║  ██║██║     ██║  ██║╚██████╔╝
╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝ 
"""

# The stage list comes from the single catalogue (core/stage_catalog) so the TUI
# and CLI can never drift — every stage, including the extended-hardware ones, is
# shown automatically.


def _stage_label(meta: stage_catalog.StageMeta) -> str:
    """Checkbox label: '*S27 rtl_433 protocol decode  (passive, [sdr])'."""
    marker = "*" if meta.opt_in else " "
    extra = meta.mode + (f", {meta.note}" if meta.note else "")
    return f"{marker}S{meta.num:02d} {meta.label}  ({extra})"


@dataclass
class LaunchConfig:
    """All parameters needed to start a run. Passed to run_stages()."""
    name: str = "unnamed"
    location: str = ""
    interface: str = "uart0"
    esb_interface: str = ""
    phy_interface: str = ""
    ubertooth_interface: str = ""
    proxy_interface: str = "hci0"
    scan_duration: int = 120
    stages: set[int] = field(default_factory=set)   # empty = auto-detect
    no_gate: bool = False
    debug: bool = False


class LaunchScreen(Screen):
    """BBS-style engagement configuration form. Emits Launched when operator submits."""

    class Launched(Message):
        """Posted when operator clicks LAUNCH. Carries the collected LaunchConfig."""
        def __init__(self, cfg: LaunchConfig) -> None:
            super().__init__()
            self.cfg = cfg

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    def __init__(
        self,
        initial_cfg: LaunchConfig | None = None,
        supported_stages: set[int] | None = None,
    ) -> None:
        super().__init__()
        self._initial = initial_cfg
        self._supported_stages = supported_stages

    def compose(self) -> ComposeResult:
        ini = self._initial
        # Pre-populate from CLI args if provided, else fall back to config defaults.
        _name     = (ini.name if ini and ini.name != "unnamed" else
                     getattr(config, "ENGAGEMENT_NAME", ""))
        _location = ini.location if ini else ""
        _iface    = ini.interface if ini else config.INTERFACE
        _esb      = ini.esb_interface if ini else (config.ESB_INTERFACE or "")
        _phy      = ini.phy_interface if ini else (config.PHY_SUBGHZ_INTERFACE or "")
        _ubertooth = ini.ubertooth_interface if ini else (config.UBERTOOTH_INTERFACE or "")
        _duration = str(ini.scan_duration) if ini else str(config.SCAN_DURATION)
        # Stage checkboxes: if args specified explicit stages use those; else default opt-in rules
        _forced_stages: set[int] = ini.stages if (ini and ini.stages) else set()

        with ScrollableContainer():
            with Vertical(classes="launch-box"):
                yield Static(_BBS_ART, classes="bbs-art")

                yield Label("Engagement Name:")
                yield Input(value=_name, placeholder="e.g. Lobby Floor 1", id="inp-name")
                yield Label("Location:")
                yield Input(value=_location, placeholder="e.g. Building A", id="inp-location")

                yield Label("BLE Interface:")
                yield Input(value=_iface, id="inp-iface")

                yield Label("ESB Interface (blank = auto):")
                yield Input(value=_esb, placeholder="rfstorm0", id="inp-esb")
                yield Label("PHY Interface (blank = auto):")
                yield Input(value=_phy, placeholder="yardstickone0", id="inp-phy")
                yield Label("Ubertooth Interface (blank = auto):")
                yield Input(value=_ubertooth, placeholder="ubertooth0", id="inp-ubertooth")
                yield Label("Scan Duration (seconds):")
                yield Input(value=_duration, id="inp-duration")

                yield Static(
                    "Stages  (* = opt-in · grouped by protocol · dimmed = hardware not detected)",
                    classes="launch-section-label",
                )
                with Horizontal(classes="stage-actions"):
                    yield Button("Recommended", id="btn-recommended", classes="stage-action")
                    yield Button("All", id="btn-all", classes="stage-action")
                    yield Button("None", id="btn-none", classes="stage-action")
                for group_title, members in stage_catalog.by_group():
                    yield Static(group_title, classes="stage-group-label")
                    with Grid(classes="stage-grid"):
                        for meta in members:
                            unsupported = (
                                self._supported_stages is not None
                                and meta.num not in self._supported_stages
                            )
                            if unsupported:
                                checked = False
                            elif _forced_stages:
                                checked = meta.num in _forced_stages
                            else:
                                checked = meta.default_checked
                            yield Checkbox(
                                _stage_label(meta),
                                value=checked,
                                id=f"cb-{meta.num}",
                                disabled=unsupported,
                            )

                yield Checkbox(
                    "Disable active gates (--no-gate)",
                    id="cb-nogate",
                    value=ini.no_gate if ini else False,
                )
                yield Checkbox("Debug logging", id="cb-debug", value=ini.debug if ini else False)
                _lbl = RichText("[ LAUNCH ENGAGEMENT ]", style="bold #00ffff")
                yield Button(_lbl, id="btn-launch")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-launch":
            self.post_message(self.Launched(self._collect_config()))
        elif bid in ("btn-recommended", "btn-all", "btn-none"):
            self._bulk_set(bid)

    def _bulk_set(self, which: str) -> None:
        """Check/uncheck stage boxes in bulk; never touches disabled (unsupported)."""
        for meta in stage_catalog.CATALOG:
            try:
                cb = self.query_one(f"#cb-{meta.num}", Checkbox)
            except Exception:
                continue
            if cb.disabled:
                continue
            if which == "btn-all":
                cb.value = True
            elif which == "btn-none":
                cb.value = False
            else:  # recommended = catalogue defaults (non-opt-in)
                cb.value = meta.default_checked

    def _collect_config(self) -> LaunchConfig:
        def _inp(id_: str) -> str:
            return self.query_one(f"#{id_}", Input).value.strip()

        def _cb(id_: str) -> bool:
            return self.query_one(f"#{id_}", Checkbox).value

        stages: set[int] = set()
        for meta in stage_catalog.CATALOG:
            if _cb(f"cb-{meta.num}"):
                stages.add(meta.num)

        try:
            duration = int(_inp("inp-duration"))
        except ValueError:
            duration = config.SCAN_DURATION

        return LaunchConfig(
            name=_inp("inp-name") or "unnamed",
            location=_inp("inp-location"),
            interface=_inp("inp-iface") or config.INTERFACE,
            esb_interface=_inp("inp-esb"),
            phy_interface=_inp("inp-phy"),
            ubertooth_interface=_inp("inp-ubertooth"),
            proxy_interface=config.PROXY_INTERFACE,
            scan_duration=duration,
            stages=stages,
            no_gate=_cb("cb-nogate"),
            debug=_cb("cb-debug"),
        )
