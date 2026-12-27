"""Findings, config and the gate decision."""
from datetime import date

import pytest

from scgate.config import Config, ConfigError, Waiver, load
from scgate.gate import decide
from scgate.models import Finding, Reach, Severity, number_occurrences

DAY = date(2027, 1, 1)


def f(rule="r", sev=Severity.HIGH, path="a.py", line=1, snippet="x = 1", reach=None):
    return Finding("deps" if reach else "semgrep", rule, sev, "m", path, line, snippet, reach)


def test_fingerprint_ignores_line_and_spacing():
    assert f(line=3).fingerprint == f(line=90, snippet="x  =   1").fingerprint


@pytest.mark.parametrize("change", [{"rule": "z"}, {"path": "b.py"}, {"snippet": "x = 2"}])
def test_fingerprint_changes_with_identity(change):
    assert f().fingerprint != f(**change).fingerprint


def test_second_copy_of_a_known_bug_is_new():
    head = number_occurrences([f(line=1), f(line=50)])
    base = number_occurrences([f(line=1)])
    d = decide(head, base, Config(), DAY)
    assert [x.line for x in d.blocking] == [50] and len(d.existing) == 1


def test_finding_round_trip():
    x = f(reach=Reach.POSSIBLE)
    assert Finding.from_dict(x.to_dict()) == x


@pytest.mark.parametrize("raw,want", [("ERROR", Severity.HIGH), ("moderate", Severity.MEDIUM), ("low", Severity.LOW)])
def test_severity_aliases(raw, want):
    assert Severity.parse(raw) is want


@pytest.mark.parametrize("reach,bucket", [
    (Reach.REACHABLE, "blocking"), (Reach.POSSIBLE, "advisory"),
    (Reach.UNKNOWN, "advisory"), (Reach.NOT_REACHABLE, "suppressed")])
def test_reach_decides_the_bucket(reach, bucket):
    d = decide([f(reach=reach)], None, Config(), DAY)
    assert len(getattr(d, bucket)) == 1 and d.passed == (bucket != "blocking")


def test_strict_mode_blocks_unknown():
    cfg = Config(block_reach=["reachable", "possible", "unknown"])
    assert not decide([f(reach=Reach.UNKNOWN)], None, cfg, DAY).passed


def test_below_threshold_is_shown_not_blocking():
    d = decide([f(sev=Severity.MEDIUM)], None, Config(), DAY)
    assert d.passed and len(d.advisory) == 1


def test_info_is_dropped():
    d = decide([f(sev=Severity.INFO)], None, Config(), DAY)
    assert d.passed and not d.advisory


def test_existing_debt_does_not_block():
    assert decide([f()], [f(line=7)], Config(), DAY).passed


def test_existing_advisory_blocks_once_the_pr_makes_it_reachable():
    d = decide([f(reach=Reach.REACHABLE)], [f(reach=Reach.NOT_REACHABLE)], Config(), DAY)
    assert len(d.blocking) == 1


def test_only_new_off_blocks_everything():
    assert not decide([f()], [f()], Config(only_new=False), DAY).passed


def test_scanner_error_fails_closed():
    d = decide([], [], Config(), DAY, errors=["semgrep: crashed"])
    assert not d.passed


def test_waiver_works_until_it_expires():
    cfg = Config(waivers=[Waiver("r", "a.py", "false alarm", date(2027, 1, 1))])
    assert decide([f()], None, cfg, date(2027, 1, 1)).passed
    assert not decide([f()], None, cfg, date(2027, 1, 2)).passed


def test_waiver_is_limited_to_its_path():
    cfg = Config(waivers=[Waiver("r", "other.py", "x", DAY)])
    assert not decide([f()], None, cfg, DAY).passed


@pytest.mark.parametrize("text", [
    "block_severty: low", "scanners: [semgrp]", "block_severity: scary", "block_reach: [maybe]", "- a", "a: [",
    "only_new: 'no'", "waivers: [{rule: r, path: p, expires: 2027-01-01}]",
    "waivers: [{rule: r, path: p, reason: '', expires: 2027-01-01}]",
    "waivers: [{rule: r, path: p, reason: x, expires: never}]"])
def test_bad_config_is_an_error(tmp_path, text):
    p = tmp_path / "c.yml"
    p.write_text(text)
    with pytest.raises(ConfigError):
        load(p)


def test_missing_config_gives_defaults(tmp_path):
    assert load(tmp_path / "none.yml") == Config()
