from __future__ import annotations

from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, RichLog, Static
from textual.containers import Horizontal, Vertical, VerticalScroll

from tui.bridge import PromptKind, PromptRequest
from tui.widgets.prompt_bar import PromptBar
from tui.widgets.stage_list import StageState, StageStatusWidget
from tui.widgets.target_table import TargetTableWidget

if TYPE_CHECKING:
    pass


class DashboardScreen(Screen):
    """
    Live three-panel dashboard shown during stage execution:
      Left  30 cols : StageStatusWidget (grouped stage list, scrollable)
      Center 1fr    : RichLog (scrolling colored log output)
      Right  2fr    : TargetTableWidget (live target table)
      Bottom 3 rows : PromptBar (free-text prompts)
    """

    BINDINGS = [
        ("ctrl+c", "abort_run", "Abort"),
        ("ctrl+x", "skip_stage", "Skip stage"),
        ("ctrl+l", "toggle_log", "Log"),
        ("ctrl+r", "toggle_redact", "Redact"),
        ("ctrl+s", "focus_stages", "Stages"),
        ("question_mark", "show_keys", "Keys"),
    ]

    def __init__(self, requested_stages: set[int]) -> None:
        super().__init__()
        self._requested_stages = requested_stages
        self._redact_on: bool = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="main-panels"):
            with VerticalScroll(id="stage-scroll"):
                yield StageStatusWidget(self._requested_stages)
            yield RichLog(id="log-pane", highlight=False, markup=True, wrap=True)
            yield TargetTableWidget()
        yield PromptBar()
        yield Footer()

    def action_toggle_log(self) -> None:
        """Ctrl+L: show/hide the log pane (target table always stays visible)."""
        pane = self.query_one("#log-pane", RichLog)
        pane.display = not pane.display

    def action_abort_run(self) -> None:
        """Ctrl+C: abort the run cleanly."""
        self.app.abort_run()

    def action_skip_stage(self) -> None:
        """Ctrl+X: skip the currently running stage and continue to the next."""
        self.app.skip_current_stage()
        self.on_append_log("SKIP requested — advancing to next stage", "WARNING")

    def action_toggle_redact(self) -> None:
        from core.logger import enable_redact, disable_redact, _REDACT_ENABLED
        tbl = self.query_one(TargetTableWidget)
        if _REDACT_ENABLED:
            self._redact_on = False
            disable_redact()
            tbl.restore_all_rows()
            self.on_append_log("REDACT OFF — showing real addresses and names", "WARNING")
        else:
            self._redact_on = True
            enable_redact()
            tbl.redact_all_rows()
            self.on_append_log(
                "REDACT ON — MACs replaced with XX:XX:XX:XX:XX:XX, names with [REDACTED]",
                "WARNING",
            )
        try:
            self.app.refresh_bindings()
        except Exception:
            pass

    def action_focus_stages(self) -> None:
        try:
            self.query_one(StageStatusWidget).focus()
        except Exception:
            pass

    def action_show_keys(self) -> None:
        self.app.push_screen(KeybindingsOverlay())

    # ── Methods called by MorphoApp message handlers ────────────────────────

    _NON_BLE_STAGES = frozenset({10, 11, 12, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30})

    def on_stage_started(self, stage: int, title: str, passive: bool) -> None:
        from rich.markup import escape
        self.query_one(StageStatusWidget).set_stage_state(stage, StageState.RUNNING)
        pane = self.query_one("#log-pane", RichLog)
        tag_markup = "[#40c060]PASSIVE[/#40c060]" if passive else "[bold #e04040]ACTIVE[/bold #e04040]"
        pane.write(f"[bold #2080b0]S{stage:02d}[/bold #2080b0] {tag_markup} [bold white]{escape(title)}[/bold white]")
        if stage in self._NON_BLE_STAGES:
            pane.display = True

    def on_stage_finished(self, stage: int, skipped: bool, error: bool) -> None:
        """Update stage icon to COMPLETE, SKIPPED, or ERROR."""
        widget = self.query_one(StageStatusWidget)
        if error:
            widget.set_stage_state(stage, StageState.ERROR)
        elif skipped:
            widget.set_stage_state(stage, StageState.SKIPPED)
        else:
            widget.set_stage_state(stage, StageState.COMPLETE)
        self.query_one(TargetTableWidget).clear_stage_scan_status()

    def on_target_found(self, target: object) -> None:
        """Add a row to the live target table."""
        self.query_one(TargetTableWidget).add_target(target)

    def on_scan_status(self, addr: str, stage_label: str) -> None:
        """Mark a target row as currently being scanned by a stage."""
        self.query_one(TargetTableWidget).set_scan_status(addr, stage_label)

    def on_finding(self, addr: str, n: int) -> None:
        """Increment findings count for a target row."""
        self.query_one(TargetTableWidget).add_finding(addr, n)

    def on_append_log(self, text: str, level: str) -> None:
        """Write a log line to the RichLog with level-appropriate color."""
        from rich.markup import escape
        pane = self.query_one("#log-pane", RichLog)
        color = {
            "ERROR":    "bold #e04040",
            "CRITICAL": "bold #e040a0",
            "WARNING":  "#d08020",
            "DEBUG":    "#303848",
        }.get(level, "#8090a0")
        pane.write(f"[{color}]{escape(text)}[/{color}]")

    def show_prompt_for(self, req: PromptRequest) -> None:
        """
        Show the appropriate UI for a pending PromptRequest.
        Called from MorphoApp when PromptReady message arrives.
        Auto-shows the log pane so the user sees any menu options logged above.
        """
        pane = self.query_one("#log-pane", RichLog)
        pane.scroll_end(animate=False)
        if req.kind == PromptKind.ACTIVE_GATE:
            self.app.push_screen(ActiveGateModal(req))
        elif req.kind == PromptKind.SELECT_TARGETS:
            self.app.push_screen(SelectTargetsModal(req))
        else:
            # TEXT_INPUT or MENU_CHOICE: use the bottom prompt bar
            bar = self.query_one(PromptBar)
            bar.show_prompt(req.description)

    def on_prompt_bar_submitted(self, event: PromptBar.Submitted) -> None:
        """Relay prompt bar input to the app (which resolves the bridge)."""
        event.stop()
        bar = self.query_one(PromptBar)
        bar.hide()
        self.app.on_prompt_input(event.value)


class ActiveGateModal(Screen):
    """
    Full-screen modal overlay for active stage confirmation gates.
    Operator must explicitly choose YES, SKIP, or ABORT.
    """

    def __init__(self, req: PromptRequest) -> None:
        super().__init__()
        self._req = req

    def compose(self) -> ComposeResult:
        with Vertical(classes="gate-box"):
            yield Static(
                f"ACTIVE STAGE {self._req.stage} GATE",
                classes="gate-title",
            )
            yield Static(self._req.description, classes="gate-desc")
            yield Static(
                "This stage will transmit RF packets.\n"
                "Only proceed on equipment you own or have written authorization to test.",
                classes="gate-warning",
            )
            with Horizontal():
                yield Button(
                    "YES — proceed",
                    id="btn-yes",
                    classes="btn-yes",
                    variant="success",
                )
                yield Button(
                    "SKIP stage",
                    id="btn-skip",
                    classes="btn-skip",
                    variant="warning",
                )
                yield Button(
                    "ABORT run",
                    id="btn-abort",
                    classes="btn-abort",
                    variant="error",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "btn-yes":
            result: bool | None = True
        elif event.button.id == "btn-skip":
            result = False
        else:  # abort
            result = None
        self.dismiss()
        self.app.on_active_gate_result(result)


class SelectTargetsModal(Screen):
    """Modal for target selection with live filtering."""

    BINDINGS = [("escape", "dismiss_modal", "Cancel")]

    def __init__(self, req: PromptRequest) -> None:
        super().__init__()
        self._req = req
        self._candidates: list = sorted(
            req.options or [], key=lambda t: getattr(t, "risk_score", 0), reverse=True
        )
        self._filter_text: str = ""

    def compose(self) -> ComposeResult:
        from rich.text import Text as RichText

        smart_skip = self._req.smart_skip_classes or set()
        with Vertical(classes="targets-box"):
            yield Static(
                f"  {self._req.description} — {len(self._candidates)} candidates",
                classes="targets-title",
            )
            yield Input(placeholder="Filter by name, class, or address...", id="sel-filter")
            table: DataTable = DataTable(id="sel-dt", zebra_stripes=True)
            table.add_columns("#", "RISK", "ADDRESS", "CLASS", "RSSI", "NAME", "WHY")
            for i, t in enumerate(self._candidates, 1):
                risk = self._risk_label(getattr(t, "risk_score", 0))
                addr = getattr(t, "bd_address", "??")
                cls  = getattr(t, "device_class", "unknown") or "unknown"
                rssi = f"{getattr(t, 'rssi_avg', 0):.0f}"
                name = (getattr(t, "name", None) or "—")[:20]
                why = self._why_interesting(t, smart_skip)
                row_style = "dim" if cls in smart_skip else ""
                table.add_row(
                    RichText(str(i), style=row_style),
                    RichText(risk, style=row_style),
                    RichText(addr, style=row_style),
                    RichText(cls[:14], style=row_style),
                    RichText(rssi, style=row_style),
                    RichText(name, style=row_style),
                    RichText(why, style=row_style),
                )
            yield table
            multi = self._req.max_count != 1
            skip_label = (
                f"smart (skip {', '.join(sorted(smart_skip))})"
                if smart_skip else "smart"
            )
            hint = (
                f"numbers (1,3), 'all', '{skip_label}', 'skip'"
                if multi
                else f"number, '{skip_label}', 'skip'"
            )
            if self._req.default_all and multi:
                hint += "  [Enter]=all"
            yield Label(f"Enter: {hint}")
            yield Input(placeholder="Selection", id="sel-input")
            with Horizontal(classes="target-modal-actions"):
                yield Button("Confirm", id="btn-confirm", variant="primary")
                yield Button("Smart", id="btn-smart", variant="default")
                yield Button("All", id="btn-all-targets", variant="default")
                yield Button("Skip", id="btn-skip-targets", variant="warning")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "sel-filter":
            return
        self._filter_text = event.value.strip().lower()
        self._apply_filter()

    def _apply_filter(self) -> None:
        from rich.text import Text as RichText
        table = self.query_one("#sel-dt", DataTable)
        table.clear()
        smart_skip = self._req.smart_skip_classes or set()
        for i, t in enumerate(self._candidates, 1):
            addr = getattr(t, "bd_address", "??")
            cls  = getattr(t, "device_class", "unknown") or "unknown"
            name = (getattr(t, "name", None) or "—")[:20]
            if self._filter_text:
                haystack = f"{addr} {cls} {name}".lower()
                if self._filter_text not in haystack:
                    continue
            risk = self._risk_label(getattr(t, "risk_score", 0))
            rssi = f"{getattr(t, 'rssi_avg', 0):.0f}"
            why = self._why_interesting(t, smart_skip)
            row_style = "dim" if cls in smart_skip else ""
            table.add_row(
                RichText(str(i), style=row_style),
                RichText(risk, style=row_style),
                RichText(addr, style=row_style),
                RichText(cls[:14], style=row_style),
                RichText(rssi, style=row_style),
                RichText(name, style=row_style),
                RichText(why, style=row_style),
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-confirm":
            raw = self.query_one("#sel-input", Input).value.strip().lower()
            selected = self._parse_selection(raw)
        elif bid == "btn-smart":
            selected = self._parse_selection("smart")
        elif bid == "btn-all-targets":
            selected = self._parse_selection("all")
        elif bid == "btn-skip-targets":
            selected = []
        else:
            return
        self.dismiss()
        self.app.on_select_targets_result(selected)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "sel-filter":
            return
        raw = event.value.strip().lower()
        selected = self._parse_selection(raw)
        self.dismiss()
        self.app.on_select_targets_result(selected)

    def action_dismiss_modal(self) -> None:
        self.dismiss()
        self.app.on_select_targets_result([])

    def _parse_selection(self, raw: str) -> list:
        smart_skip = self._req.smart_skip_classes or set()
        single = self._req.max_count == 1
        candidates = self._candidates

        if raw == "":
            if self._req.default_all and not single:
                return list(candidates)
            return []
        if raw == "skip":
            return []
        if raw == "all":
            return [] if single else list(candidates)
        if raw == "smart":
            filtered = [
                t for t in candidates
                if getattr(t, "device_class", "") not in smart_skip
            ]
            if not filtered:
                return []
            return [filtered[0]] if single else filtered
        try:
            nums = [int(x) for x in raw.replace(",", " ").split() if x.strip()]
            if not nums:
                return []
            if single and len(nums) > 1:
                nums = [nums[0]]
            result = []
            for n in nums:
                if 1 <= n <= len(candidates):
                    result.append(candidates[n - 1])
            return result
        except ValueError:
            return []

    @staticmethod
    def _risk_label(score: int) -> str:
        if score >= 8:
            return "CRIT"
        if score >= 6:
            return "HIGH"
        if score >= 4:
            return "MED "
        if score >= 2:
            return "LOW "
        return "INFO"

    @staticmethod
    def _why_interesting(target: object, smart_skip: set[str]) -> str:
        reasons: list[str] = []
        score = getattr(target, "risk_score", 0)
        cls = getattr(target, "device_class", "") or ""
        conn = getattr(target, "connectable", False)
        name = getattr(target, "name", None)
        if score >= 6:
            reasons.append("high risk")
        if conn and cls not in smart_skip:
            reasons.append("connectable")
        if not name or name == "—":
            reasons.append("unnamed")
        if cls and cls not in smart_skip and cls not in ("mobile_device", "unknown"):
            reasons.append(cls[:10])
        return "; ".join(reasons[:3]) if reasons else "low-interest"


class KeybindingsOverlay(Screen):
    """Quick-reference overlay showing all dashboard keybindings."""

    BINDINGS = [("escape", "dismiss", "Close"), ("question_mark", "dismiss", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="keys-box"):
            yield Static("KEYBOARD SHORTCUTS", classes="keys-title")
            yield Static(
                " Ctrl+C   Abort the run\n"
                " Ctrl+X   Skip current stage\n"
                " Ctrl+L   Toggle log pane\n"
                " Ctrl+R   Toggle address redaction\n"
                " Ctrl+S   Focus stage list (scroll with arrows)\n"
                " ?        This help\n"
                " Esc      Close overlay / cancel modal\n"
                "\n"
                " Target modal:\n"
                " Type to filter  |  numbers to select  |  'smart' / 'all' / 'skip'\n"
                "\n"
                " Active gate:\n"
                " YES to proceed  |  SKIP stage  |  ABORT run",
                classes="keys-body",
            )
            yield Button("Close", id="btn-close-keys", variant="default")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-keys":
            self.dismiss()
