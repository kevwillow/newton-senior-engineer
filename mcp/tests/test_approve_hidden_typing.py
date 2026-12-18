"""The typed confirmation is read with echo off (2.0.0 pre-release fix 1).

A tired owner may type the approval passphrase at the "Type 'approve
xxxxxxxx' to approve:" prompt, or paste the confirmation and the
passphrase as one two-line paste.  The terminal must not show either
line: the passphrase would land in the scrollback and any session log.

These tests drive a real pseudo-terminal, so the kernel's own echo is
what is measured.
"""

from __future__ import annotations

import os
import pty
import select
import termios

import pytest

import newton_mcp.approve as approve
from newton_mcp.approve import ad_build as approve_ad_build


TYPED_BY_MISTAKE = "correct-horse-battery-staple"


class _TypedAtThePrompt:
    """A tty stdin whose owner types only once the prompt is up.

    The text reaches the master side when ``readline`` is called, which
    is after Newton set up the terminal for the prompt, so the kernel
    echoes it (or not) exactly as it would for a person typing.
    """

    def __init__(self, master: int, slave: int, typed: str) -> None:
        self._master = master
        self._slave = slave
        self._typed = typed
        self._stream = os.fdopen(os.dup(slave), "r", buffering=1, encoding="utf-8")

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._slave

    def readline(self) -> str:
        os.write(self._master, self._typed.encode())
        return self._stream.readline()

    def close(self) -> None:
        self._stream.close()


def _echoed(master: int) -> str:
    out = b""
    while select.select([master], [], [], 0.2)[0]:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    return out.decode(errors="replace")


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch):
    master, slave = pty.openpty()
    made: list[_TypedAtThePrompt] = []

    def typing(text: str) -> _TypedAtThePrompt:
        stdin = _TypedAtThePrompt(master, slave, text)
        made.append(stdin)
        monkeypatch.setattr(approve.sys, "stdin", stdin)
        return stdin

    yield master, slave, typing
    for stdin in made:
        stdin.close()
    os.close(master)
    os.close(slave)


def test_a_passphrase_typed_at_the_confirmation_is_not_shown(terminal) -> None:
    master, slave, typing = terminal
    typing(f"{TYPED_BY_MISTAKE}\n")

    refusal = approve._confirm_typed("approve 01234567")

    assert refusal is not None and "did not match" in refusal
    assert TYPED_BY_MISTAKE not in refusal
    assert TYPED_BY_MISTAKE not in _echoed(master)
    # The terminal is put back as it was: echo is on for what follows.
    assert termios.tcgetattr(slave)[3] & termios.ECHO


def test_a_two_line_paste_shows_neither_line(terminal) -> None:
    master, slave, typing = terminal
    typing(f"approve 01234567\n{TYPED_BY_MISTAKE}\n")

    assert approve._confirm_typed("approve 01234567") is None

    echoed = _echoed(master)
    assert TYPED_BY_MISTAKE not in echoed
    assert "approve 01234567" not in echoed
    # The pasted second line was dropped with the restore: it cannot
    # answer the passphrase prompt that comes next.
    assert not select.select([slave], [], [], 0.1)[0]
    assert termios.tcgetattr(slave)[3] & termios.ECHO


def test_the_owner_is_told_the_typing_is_hidden(terminal, capsys) -> None:
    _master, _slave, typing = terminal
    typing("approve 01234567\n")

    assert approve._confirm_typed("approve 01234567") is None

    assert "not shown" in capsys.readouterr().out


def test_a_stream_that_is_not_a_terminal_still_answers(monkeypatch) -> None:
    import io

    monkeypatch.setattr(approve.sys, "stdin", io.StringIO("approve 01234567\n"))

    assert approve._confirm_typed("approve 01234567") is None


def test_the_ad_build_confirmation_is_read_hidden(terminal) -> None:
    master, slave, typing = terminal
    typing(f"{TYPED_BY_MISTAKE}\n")

    line = approve_ad_build._read_build_confirmation("approve 01234567")

    assert line == TYPED_BY_MISTAKE
    assert TYPED_BY_MISTAKE not in _echoed(master)
    assert termios.tcgetattr(slave)[3] & termios.ECHO


def test_the_one_sitting_stage_two_line_is_read_hidden(terminal, monkeypatch) -> None:
    import threading

    master, slave, _typing = terminal
    # _read_the_typed_line waits with select on the real descriptor, so
    # the owner types a little after the prompt is up.
    stdin = os.fdopen(os.dup(slave), "r", buffering=1, encoding="utf-8")
    monkeypatch.setattr(approve.sys, "stdin", stdin)
    timer = threading.Timer(0.3, os.write, (master, f"{TYPED_BY_MISTAKE}\n".encode()))
    timer.start()
    try:
        line = approve._read_the_typed_line(5.0)
    finally:
        timer.join()
        stdin.close()

    assert line == TYPED_BY_MISTAKE
    assert TYPED_BY_MISTAKE not in _echoed(master)
    assert termios.tcgetattr(slave)[3] & termios.ECHO


def test_echo_comes_back_when_the_note_cannot_be_printed(terminal, monkeypatch) -> None:
    """The note is printed inside the block that restores the terminal: a
    stdout that fails (a closed pipe) never leaves the keyboard silent."""
    from newton_mcp.approve import terminal as approve_terminal

    _master, slave, typing = terminal
    stdin = typing("approve 01234567\n")

    class _Closed:
        def write(self, text: str) -> int:
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self) -> None:
            raise BrokenPipeError(32, "Broken pipe")

    monkeypatch.setattr(approve_terminal.sys, "stdout", _Closed())
    with pytest.raises(BrokenPipeError):
        with approve_terminal._typing_hidden(stdin):
            pass

    assert termios.tcgetattr(slave)[3] & termios.ECHO
