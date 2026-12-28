"""Headless Textual driver test for the dashboard: confirms the stage list
shows all 30 catalogue stages (including Phase 2), that the keybindings
overlay composes, and that stage state updates propagate.
Skipped where textual is not installed.
Sources: test_dashboard.py.sources."""

import asyncio
import pathlib

import pytest

pytest.importorskip("textual")

from textual.app import App

from core import stage_catalog
from tui.screens.dashboard import DashboardScreen, KeybindingsOverlay
from tui.widgets.stage_list import StageState, StageStatusWidget


class _Harness(App):
    CSS_PATH = str(pathlib.Path(__file__).resolve().parent.parent / "tui" / "butterfly.tcss")

    def __init__(self, screen):
        super().__init__()
        self._screen = screen

    async def on_mount(self):
        await self.push_screen(self._screen)


def _run(coro):
    return asyncio.run(coro)


def test_dashboard_stage_list_has_all_stages():
    async def scenario():
        dash = DashboardScreen(set())
        app = _Harness(dash)
        async with app.run_test() as pilot:
            await pilot.pause()
            widget = dash.query_one(StageStatusWidget)
            for meta in stage_catalog.CATALOG:
                assert meta.num in widget._states, f"S{meta.num} missing from dashboard"
    _run(scenario())


def test_dashboard_stage_state_update():
    async def scenario():
        dash = DashboardScreen({1, 27})
        app = _Harness(dash)
        async with app.run_test() as pilot:
            await pilot.pause()
            widget = dash.query_one(StageStatusWidget)
            assert widget._states[1] == StageState.PENDING
            assert widget._states[27] == StageState.PENDING
            assert widget._states[2] == StageState.SKIPPED
            widget.set_stage_state(1, StageState.RUNNING)
            assert widget._states[1] == StageState.RUNNING
            widget.set_stage_state(1, StageState.COMPLETE)
            assert widget._states[1] == StageState.COMPLETE
            widget.set_stage_state(27, StageState.ERROR)
            assert widget._states[27] == StageState.ERROR
    _run(scenario())


def test_keybindings_overlay_composes():
    async def scenario():
        overlay = KeybindingsOverlay()
        app = _Harness(overlay)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert overlay.query_one(".keys-title") is not None
            assert overlay.query_one(".keys-body") is not None
    _run(scenario())
