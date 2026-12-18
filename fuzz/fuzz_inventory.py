#!/usr/bin/python3
"""Fuzz target: the inventory loader (newton_mcp.inventory.load_inventory).

The inventory file is TOML the owner writes by hand.  A file is either
refused with NewtonError or loads; any other exception is a bug.
"""

import os
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from newton_mcp.inventory import NewtonError, load_inventory

_DIR = Path(tempfile.mkdtemp(prefix="newton-fuzz-"))
os.chmod(_DIR, 0o700)
_PATH = _DIR / "devices.toml"


def TestOneInput(data: bytes) -> None:
    fd = os.open(_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        load_inventory(_PATH)
    except NewtonError:
        return


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
