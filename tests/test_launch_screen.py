"""Headless Textual driver test for the launch form: confirms it composes, shows
a checkbox for every catalogue stage (including the Phase 2 ones), and that the
Recommended/All/None buttons and config collection work.
Skipped where textual is not installed (e.g. the minimal CI venv).
Sources: test_launch_screen.py.sources."""

import asyncio

import pytest

pytest.importorskip("textual")

from textual.app import App
from textual.widgets import Checkbox

from core import stage_catalog
from tui.screens.launch import LaunchScreen, LaunchConfig


class _Harness(App):
    def __init__(self, screen: LaunchScreen) -> None:
        super().__init__()
        self._screen = screen

    async def on_mount(self) -> None:
        await self.push_screen(self._screen)


def _run(coro):
    return asyncio.run(coro)


def test_launch_form_has_every_stage_checkbox():
    async def scenario():
        screen = LaunchScreen()
        app = _Harness(screen)
        async with app.run_test() as pilot:
            await pilot.pause()
            for meta in stage_catalog.CATALOG:
                cb = screen.query_one(f"#cb-{meta.num}", Checkbox)
                assert cb is not None
            # Phase 2 stages must be present (the drift bug that was fixed)
            for num in (27, 28, 29, 30):
                assert screen.query_one(f"#cb-{num}", Checkbox) is not None
    _run(scenario())


def test_recommended_all_none_buttons():
    async def scenario():
        screen = LaunchScreen()
        app = _Harness(screen)
        async with app.run_test() as pilot:
            await pilot.pause()
            screen._bulk_set("btn-all")
            assert all(
                screen.query_one(f"#cb-{m.num}", Checkbox).value
                for m in stage_catalog.CATALOG
            )
            screen._bulk_set("btn-none")
            assert not any(
                screen.query_one(f"#cb-{m.num}", Checkbox).value
                for m in stage_catalog.CATALOG
            )
            screen._bulk_set("btn-recommended")
            for m in stage_catalog.CATALOG:
                assert screen.query_one(f"#cb-{m.num}", Checkbox).value is m.default_checked
    _run(scenario())


def test_collect_config_reflects_checked_stages():
    async def scenario():
        screen = LaunchScreen()
        app = _Harness(screen)
        async with app.run_test() as pilot:
            await pilot.pause()
            screen._bulk_set("btn-none")
            screen.query_one("#cb-1", Checkbox).value = True
            screen.query_one("#cb-27", Checkbox).value = True
            cfg = screen._collect_config()
            assert isinstance(cfg, LaunchConfig)
            assert cfg.stages == {1, 27}
    _run(scenario())
