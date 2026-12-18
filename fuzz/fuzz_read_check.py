#!/usr/bin/python3
"""Fuzz target: the read grammar (newton_mcp.read_check.validate_read).

The read command comes from the AI agent, so it is untrusted input.  A
command is either refused with NewtonError or returns tokens; any other
exception is a bug.  An accepted command must hold no shell syntax and
only tokens the router's request filter accepts unquoted.
"""

import sys

import atheris

with atheris.instrument_imports():
    from newton_mcp.read_check import FORBIDDEN_READ, READ_TOKEN_RE, validate_read
    from newton_mcp.inventory import NewtonError


def TestOneInput(data: bytes) -> None:
    command = atheris.FuzzedDataProvider(data).ConsumeUnicodeNoSurrogates(4096)
    try:
        tokens = validate_read(command)
    except NewtonError:
        return
    if not tokens:
        raise AssertionError("an accepted read has no tokens")
    if any(c in command for c in FORBIDDEN_READ):
        raise AssertionError(f"an accepted read holds shell syntax: {command!r}")
    for token in tokens:
        if not READ_TOKEN_RE.fullmatch(token):
            raise AssertionError(f"an accepted read holds a token the router refuses: {token!r}")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
