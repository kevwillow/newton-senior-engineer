"""Refusal text never carries the caller's control bytes, and a read has a length cap.

The text of an agent's own argument reached the model and the owner's client in
refusal messages with ESC and BEL intact, and newton_read ran shlex.split on
a command of any length (quadratic in its length).
"""

from __future__ import annotations

import shlex
import time

import pytest

import newton_mcp.read_check as read_check
import newton_mcp.server as server
from newton_mcp.explanation import ExplanationError, parse_explanation

CONTROL = ("\x1b", "\x07", "\x00", "\x7f")


def _clean(text: str) -> bool:
    return not any(c in text for c in CONTROL)


def test_a_not_allowed_read_verb_is_shown_without_control_bytes():
    with pytest.raises(server.NewtonError) as exc:
        server.validate_read("\x1b[31mfw4 check")
    assert "not allowed" in str(exc.value)
    assert _clean(str(exc.value))


def test_a_refused_claim_kind_is_shown_without_control_bytes():
    raw = {
        "intent": "Make the change.",
        "steps": ["a"],
        "expect": [{"kind": "\x1b[2J\x1b]0;x\x07", "probe": ["x"]}],
        "risk": "r",
    }
    with pytest.raises(ExplanationError) as exc:
        parse_explanation(raw, change_lines=1)
    assert "expect" in str(exc.value)
    assert _clean(str(exc.value))


def test_a_very_long_read_is_refused_before_it_is_split(monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("shlex.split must not see an over-long command")

    monkeypatch.setattr(read_check.shlex, "split", never)
    started = time.monotonic()
    with pytest.raises(server.NewtonError) as exc:
        server.validate_read("uci show " + "a" * 1_000_000)
    assert "too long" in str(exc.value)
    assert time.monotonic() - started < 1.0


def test_a_read_at_the_cap_is_still_checked_as_before():
    assert server.validate_read("uci show network") == shlex.split("uci show network")


def test_the_cap_boundary():
    at_cap = "uci show " + "a" * (read_check.MAX_READ_COMMAND - len("uci show "))
    assert len(at_cap) == read_check.MAX_READ_COMMAND
    try:
        server.validate_read(at_cap)
    except server.NewtonError as exc:
        assert "too long" not in str(exc)
    with pytest.raises(server.NewtonError, match="too long"):
        server.validate_read(at_cap + "a")
