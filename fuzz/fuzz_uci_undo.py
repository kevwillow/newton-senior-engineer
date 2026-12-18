#!/usr/bin/python3
"""Fuzz target: the uci undo engine (newton_mcp.openwrt.undo).

Two config texts are read with parse_uci_config; when both parse, the
inverse batch from the first to the second must be refused with UndoError
or, applied by the reference simulator, give the second back.  Any other
exception is a bug.
"""

import sys

import atheris

with atheris.instrument_imports():
    from newton_mcp.openwrt.undo import (
        UndoError,
        _same_state,
        apply_batch,
        inverse_batch,
        parse_uci_config,
    )


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    package = fdp.PickValueInList(["network", "firewall", "dhcp", "wireless", "x-y", "1"])
    first = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 2048))
    second = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    try:
        current = parse_uci_config(first)
        target = parse_uci_config(second)
    except UndoError:
        return
    try:
        lines = inverse_batch(package, current, target)
    except UndoError:
        return
    result = apply_batch(package, current, lines)
    if not _same_state(result, target):
        raise AssertionError("the inverse batch does not give the target back")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
