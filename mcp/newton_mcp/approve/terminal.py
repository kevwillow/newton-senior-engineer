"""The owner's terminal: reading the passphrase and typed confirmations, masking, atomic writes and core-dump limits.

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

import contextlib
import getpass
import json
import os
import select
import sys
import tempfile
import time
from pathlib import Path
from collections.abc import Iterator
from typing import Any

from .. import explanation as _explanation
from .. import redact
from .base import state_dir


def _getpass(prompt: str = "Password: ") -> str:
    """Read a hidden line; a byte that is not UTF-8 is a failed read.

    getpass decodes the line strictly, so a terminal in another charset
    raises UnicodeDecodeError, a ValueError that no caller expects.  Every
    caller already answers OSError with its "could not be read" refusal, so
    the error is turned into one here and the bytes are never shown.
    """
    try:
        return getpass.getpass(prompt)
    except UnicodeDecodeError:
        raise OSError("the typed line is not valid UTF-8 text") from None


def _launcher(name: str) -> str:
    """The command an owner types for one of Newton's tools.

    An installed Newton (its launchers set NEWTON_HOME) refuses the bare
    name: the hint is the sudo form of the installed launcher.  A source
    tree keeps the bare name.
    """
    if os.environ.get("NEWTON_HOME"):
        return f"sudo -u newton /usr/local/bin/{name}"
    return name


def _confirm_typed(expected: str) -> str | None:
    """Ask the owner to type ``expected``; None when they did, else the refusal.

    Spaces around the answer are ignored (a pasted line often carries a
    trailing one).  Ctrl-C or the end of input at the prompt is a refusal
    of its own, never a traceback, and a wrong answer names what to type.
    The caller appends what was not created.

    The terminal is flushed before the line is read: the owner may type
    or paste while Newton waits, and a line that was typed before the
    screen was shown must not answer it.
    """
    _flush_the_typed_ahead()
    print(f"Type {expected!r} to approve: ", end="", flush=True)
    try:
        with _typing_hidden():
            line = sys.stdin.readline()
    except (KeyboardInterrupt, OSError, ValueError):
        print(file=sys.stderr)
        return "confirmation could not be read"
    if not line:
        print(file=sys.stderr)
        return "confirmation could not be read"
    if line.strip() != expected:
        return f"confirmation did not match: type {expected!r} exactly"
    return None


def _sanitize_terminal_value(value: object) -> str:
    """Render non-printing characters without sending them to the terminal.

    ``str.isprintable()`` already refuses control, format and the
    non-U+0020 space characters (U+00A0 etc. are escaped via the same
    branch as ``\\uXXXX``/``\\xXX``); characters that pass it but still
    render as nothing are also escaped via
    the same branch, by consulting ``_explanation.BLANK_LOOKING``.  The
    set is shared with explanation.py so the two sites never drift.

    A literal backslash is rendered as TWO backslashes, so a typed ``\\``
    can never be mistaken for the escapes printed for real control
    characters: ``u\\ci`` + a real newline prints as ``u\\\\ci\\n`` while
    ``u\\ci`` + a typed backslash-n prints as ``u\\\\ci\\\\n``.
    """
    escaped = []
    for character in str(value):
        if character == "\\":
            escaped.append(r"\\")
            continue
        if character == " " or (
            character.isprintable()
            and character not in _explanation.BLANK_LOOKING
        ):
            escaped.append(character)
            continue
        codepoint = ord(character)
        if character == "\n":
            escaped.append(r"\n")
        elif character == "\r":
            escaped.append(r"\r")
        elif character == "\t":
            escaped.append(r"\t")
        elif codepoint <= 0xFF:
            escaped.append(f"\\x{codepoint:02x}")
        elif codepoint <= 0xFFFF:
            escaped.append(f"\\u{codepoint:04x}")
        else:
            escaped.append(f"\\U{codepoint:08x}")
    return "".join(escaped)


def _masked(value: str) -> str:
    """Redact a value and make it safe to print on the operator's terminal.

    Every agent-controlled string shown to the owner goes through this one
    function, so the terminal path and the in-client dialog mask
    exactly the same way.
    """
    return _sanitize_terminal_value(redact.redact_text(str(value)))


def _atomic_write(path: Path, value: dict[str, Any]) -> None:
    from .. import receipts as _receipts
    # refuse before the mkdir below when the state dir or the parent of *path*
    # is unsafe to write under
    refusal = _receipts.check_state_write_path(path, state_dir())
    if refusal is not None:
        raise OSError(refusal)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


#: The refusal of a session whose core dump could not be forbidden: the
#: key of the owner is in the memory of that process.
ONE_SITTING_CORE = (
    "the core dump of this process could not be forbidden, so the "
    "one-sitting approval was not started"
)


class _KeyBuffer:
    """The key of the owner, in a buffer that can be wiped.

    The one-sitting approval keeps the key for the wait, and it wipes
    the buffer before it ends.  Python may keep a copy of the bytes it
    built on the way: that is a known limit of the language.
    """

    def __init__(self, k_hex: str = "") -> None:
        self.buffer = bytearray(k_hex.encode("ascii"))

    @property
    def hex(self) -> str:
        """The key, as the hex the tokens are minted with."""
        return self.buffer.decode("ascii")

    def drop(self) -> None:
        """The key leaves the memory of this process."""
        for index in range(len(self.buffer)):
            self.buffer[index] = 0


def _set_the_core_limit() -> str:
    """The core dump of this process is forbidden.

    The key of the owner is in the memory of this process: the process
    may not write a core dump, and the answer is a fixed text when it
    could not be forbidden.
    """
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, OSError, ValueError, AttributeError):
        return ONE_SITTING_CORE
    return ""


def _set_the_dumpable() -> str:
    """This process may not be dumped by another process either.

    ``PR_SET_DUMPABLE`` is 4 and ``PR_SET_DUMPABLE_OFF`` is 0.  The
    answer is a fixed text when the call failed.
    """
    try:
        import ctypes

        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        if libc.prctl(4, 0, 0, 0, 0) != 0:
            return ONE_SITTING_CORE
    except (ImportError, OSError, ValueError, AttributeError):
        return ONE_SITTING_CORE
    return ""


def _forbid_the_core_dump() -> str:
    """The core dump of this process is forbidden, before the passphrase.

    The answer is a fixed text when the core dump could not be
    forbidden: the session does not start without it.
    """
    refusal = _set_the_core_limit()
    if refusal:
        return refusal
    return _set_the_dumpable()


def _flush_the_typed_ahead(stream: Any = None) -> None:
    """The input of the terminal is flushed, so that it cannot answer.

    The owner may type or paste while the session waits for the stage 2:
    a line that was typed before the screen was shown must not answer
    the screen of the stage 2.  The terminal is flushed before the
    prompt, and a terminal that is not one is left alone.
    """
    try:
        import termios
    except ImportError:
        return
    the_stream = sys.stdin if stream is None else stream
    try:
        if not the_stream.isatty():
            return
        termios.tcflush(the_stream, termios.TCIFLUSH)
    except (AttributeError, OSError, TypeError, ValueError):
        return


HIDDEN_TYPING_NOTE = "(what you type here is not shown)"


@contextlib.contextmanager
def _typing_hidden(stream: Any = None) -> Iterator[None]:
    """The terminal does not show what the owner types inside this block.

    A tired owner may type the approval passphrase at a confirmation
    prompt, or paste the confirmation and the passphrase as one two-line
    paste: neither line may land on the screen, the scrollback or a
    session log.  Echo is turned off before the line is read, and the
    terminal is put back with its pending input dropped, so the second
    line of a paste never answers the next prompt.  A stream that is not
    a terminal is read as it is.
    """
    try:
        import termios
    except ImportError:
        yield
        return
    the_stream = sys.stdin if stream is None else stream
    try:
        hidden = bool(the_stream.isatty())
        if hidden:
            fd = the_stream.fileno()
            old = termios.tcgetattr(fd)
            new = list(old)
            new[3] = old[3] & ~termios.ECHO
            termios.tcsetattr(fd, termios.TCSAFLUSH, new)
    except (AttributeError, OSError, TypeError, ValueError, termios.error):
        hidden = False
    if not hidden:
        yield
        return
    try:
        # inside the try: a stdout that fails here still gets echo back
        print(HIDDEN_TYPING_NOTE, end=" ", flush=True)
        yield
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, old)
        except termios.error:
            pass
        # The Enter of the owner was not shown either.
        print(flush=True)


def _read_the_typed_line(timeout_s: float) -> str | None:
    """One line from the terminal, or None when the owner did not type.

    The wait is a real one: the owner may walk away from the terminal
    after the password of the account was shown, and the key of the
    owner must not stay in the memory of a process nobody watches.  What
    the owner types is not shown (see ``_typing_hidden``).
    """
    with _typing_hidden():
        return _wait_for_the_line(timeout_s)


def _wait_for_the_line(timeout_s: float) -> str | None:
    deadline = time.monotonic() + max(0.0, timeout_s)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            ready, _w, _x = select.select([sys.stdin], [], [], min(remaining, 1.0))
        except (OSError, ValueError):
            return None
        if not ready:
            continue
        try:
            line = sys.stdin.readline()
        except (KeyboardInterrupt, OSError, ValueError):
            return None
        if not line:
            return None
        return line.rstrip("\r\n")
