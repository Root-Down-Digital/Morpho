"""The stage catalogue is the single source of truth for the CLI banner and the
TUI launch form; this guards against the two drifting apart again.
Sources: test_stage_catalog.py.sources."""

from core import stage_catalog as sc


def test_all_thirty_stages_present():
    assert sc.all_numbers() == frozenset(range(1, 31))


def test_opt_in_set_matches_runtime():
    assert sc.opt_in_stages() == frozenset(
        {4, 6, 9, 16, 17, 18, 19, 20, 22, 24, 26, 27, 28, 29, 30}
    )


def test_by_group_lists_every_stage_once():
    seen = [m.num for _, members in sc.by_group() for m in members]
    assert sorted(seen) == list(range(1, 31))
    assert len(seen) == len(set(seen))          # no duplicates
    assert len(sc.by_group()) == 11             # 11 protocol groups


def test_banner_rows_shape():
    for _title, rows in sc.banner_groups():
        for num2, label, mode, note in rows:
            assert len(num2) == 2 and num2.isdigit()
            assert isinstance(label, str) and label
            assert mode in ("passive", "active", "passive*", "active*")


def test_default_checked_rules():
    checked = {m.num: m.default_checked for m in sc.CATALOG}
    assert checked[1] is True          # env mapping — on by default
    assert checked[3] is False         # identity cloning — off by default
    assert checked[27] is False        # rtl_433 — extended hw, off by default
