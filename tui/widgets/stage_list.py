from __future__ import annotations

from enum import Enum
from rich.text import Text
from textual.widget import Widget
from textual.app import RenderResult

from core import stage_catalog


class StageState(Enum):
    PENDING  = "pending"
    RUNNING  = "running"
    COMPLETE = "complete"
    SKIPPED  = "skipped"
    ERROR    = "error"


def _build_labels() -> dict[int, str]:
    out: dict[int, str] = {}
    for m in stage_catalog.CATALOG:
        marker = "*" if m.opt_in else " "
        out[m.num] = f"S{m.num:02d}{marker}{m.label[:18]}"
    return out


_STAGE_LABELS: dict[int, str] = _build_labels()

_STATE_MARKERS: dict[StageState, tuple[str, str]] = {
    StageState.PENDING:  ("░", "#555555"),
    StageState.RUNNING:  ("►", "bold #ffff00"),
    StageState.COMPLETE: ("✓", "#00ff00"),
    StageState.SKIPPED:  ("─", "strike #333333"),
    StageState.ERROR:    ("✗", "bold #ff0000"),
}

_GROUP_ORDER: list[tuple[str, list[int]]] = [
    (title, [m.num for m in members])
    for title, members in stage_catalog.by_group()
]


class StageStatusWidget(Widget):
    """Left panel: vertical list of stage status indicators, grouped by protocol."""

    can_focus = True

    def __init__(self, requested_stages: set[int]) -> None:
        super().__init__()
        auto = not requested_stages
        self._states: dict[int, StageState] = {
            n: (StageState.PENDING if (auto or n in requested_stages) else StageState.SKIPPED)
            for n in _STAGE_LABELS
        }

    def on_mount(self) -> None:
        self.border_title = "STAGES"

    def render(self) -> RenderResult:
        text = Text()
        for group_title, nums in _GROUP_ORDER:
            short = group_title.split("·")[0].strip()[:22]
            text.append(f" {short}\n", style="bold #2080b0")
            for num in nums:
                label = _STAGE_LABELS.get(num, f"S{num:02d}")
                state = self._states.get(num, StageState.SKIPPED)
                marker, style = _STATE_MARKERS[state]
                text.append(f"  {marker} {label}\n", style=style)
        return text

    def set_stage_state(self, stage: int, state: StageState) -> None:
        if stage in self._states:
            self._states[stage] = state
            self.refresh()
