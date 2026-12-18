"""Owner-supplied input of the AD setup and discover tools is bounded.

A public key file is one short line.  A device, a FIFO or a huge file is
refused with a SetupError, not read into memory.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from newton_mcp.ad import discover, setupgen, setupgen_write


@pytest.mark.parametrize(
    "reader",
    [setupgen._read_public_key, setupgen_write._read_public_key, discover._read_public_key],
)
def test_public_key_reader_refuses_a_device(reader) -> None:
    with pytest.raises(setupgen.SetupError, match="too large"):
        reader(Path("/dev/zero"))


def test_public_key_reader_refuses_a_big_file(tmp_path: Path) -> None:
    big = tmp_path / "big.pub"
    big.write_bytes(b"a" * 100_000)
    with pytest.raises(setupgen.SetupError, match="too large"):
        setupgen._read_public_key(big)


def test_public_key_reader_does_not_hang_on_a_fifo(tmp_path: Path) -> None:
    fifo = tmp_path / "k.pub"
    os.mkfifo(fifo)
    with pytest.raises(setupgen.SetupError):
        setupgen._read_public_key(fifo)


# ---- host names with a line break --------------------------------------


@pytest.mark.parametrize(
    "name",
    ["dc1.evil\n.lab.test", "dc1\n.lab.test", "dc1.lab.test\n"],
)
def test_clean_host_refuses_a_line_break_in_any_label(name: str) -> None:
    host, reason = discover._clean_host(name, "lab.test")
    assert host is None
    assert "letters, digits and hyphens" in reason
