"""Device text with a very long digit run, or a digit that is not 0-9.

Device output is untrusted.  A run of digits too long for ``int()`` (the
interpreter refuses more than 4300) and a digit that ``int()`` cannot read
(a superscript two) must be read as "not a number" or as a capped number,
never raised as ValueError out of a parser.
"""

from __future__ import annotations

from newton_mcp import vendor_change as vc
from newton_mcp.adapters import junos_write as jw
from newton_mcp.adapters import routeros_write as rw
from newton_mcp.adapters import vendor_write as vw

HUGE = "9" * 4400


def test_routeros_parse_count_rejects_superscript_and_long_runs() -> None:
    assert rw.parse_count("²\n") is None
    assert rw.parse_count(HUGE + "\n") is None
    assert rw.parse_count("12\n") == 12


def test_routeros_ping_and_uptime_survive_long_runs() -> None:
    assert rw.parse_ping_received("received=" + HUGE) > 0
    assert rw._parse_uptime(HUGE + "w") is not None
    assert rw._parse_uptime("1w2d") == 604800 + 2 * 86400


def test_vendor_write_line_error_survives_long_runs() -> None:
    out = "NEWTON-LINE-ERROR " + HUGE + "\n"
    assert vw.parse_stage(out).bad_line is not None
    assert vw.parse_apply(out) == "line_error"


def test_vendor_change_line_error_survives_long_runs() -> None:
    run = vc.RunOut(status="ok", stdout="NEWTON-LINE-ERROR " + HUGE + "\n", stderr="", exit_code=0)
    assert vc._line_error([run]) is not None
    run = vc.RunOut(status="ok", stdout="NEWTON-LINE-ERROR 3\n", stderr="", exit_code=0)
    assert vc._line_error([run]) == 3


def test_junos_commit_list_and_notice_survive_long_runs() -> None:
    entries = jw.parse_commit_list(HUGE + " 2026-01-01 00:00:00 UTC by root via cli\n")
    assert len(entries) == 1
    notice = "commit confirmed will be automatically rolled back in " + HUGE + " minutes\n"
    assert jw._has_rollback_notice(notice, 5) is False
