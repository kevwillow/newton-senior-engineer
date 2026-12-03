"""The inbound replication values the krbtgt answer reads."""

from __future__ import annotations

import base64
import struct
from types import SimpleNamespace

import pytest

from newton_mcp.ad import replication


# First ``repsFrom`` value measured on Samba 4.22.11 on 2026-11-30.
REPS_FROM = base64.b64decode(
    "AQAAAAAAAAAQAQAAXRIAAGo7ByEDAAAAsH0dIQMAAADQBAAA0AAAAEAAAABkAAAAERERERERERER"
    "ERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERER"
    "ERERERERERERERERERERERERAAAAAE4QAAAAAAAAAAAAAAAAAABOEAAAAAAAAMDR9pjSssZJihYS"
    "DpF+Zuxd8P8hGK+KQpjhNenAI0DzAAAAAAAAAAAAAAAAAAAAADwAAAA5OGY2ZDFjMC1iMmQyLTQ5"
    "YzYtOGExNi0xMjBlOTE3ZTY2ZWMuX21zZGNzLmxhYi5uZXd0b24udGVzdAA="
)


def test_the_measured_samba_value_uses_seconds_since_1601() -> None:
    """The documented offsets and seconds produce the lab values."""
    parsed = replication.parse_reps_from(REPS_FROM)

    assert parsed == {
        "failures": 4701,
        "last_success": "2026-11-13T06:12:58Z",
        "last_attempt": "2026-11-30T03:25:36Z",
        "result": 1232,
        "source_dsa_guid": "98f6d1c0-b2d2-49c6-8a16-120e917e66ec",
    }


@pytest.mark.parametrize(
    ("edit", "message"),
    (
        (lambda value: value.__setitem__(0, 2), "invalid repsFrom value"),
        (lambda value: value.__setitem__(8, 0), "invalid repsFrom value"),
    ),
)
def test_a_value_with_an_invalid_header_is_refused(edit: object, message: str) -> None:
    """The parser refuses a version or declared size that it cannot parse."""
    raw = bytearray(REPS_FROM)
    edit(raw)  # type: ignore[operator]

    with pytest.raises(ValueError, match=message):
        replication.parse_reps_from(bytes(raw))


def test_a_short_value_is_refused() -> None:
    """The GUID offsets require at least the measured fixed-size header."""
    with pytest.raises(ValueError, match="invalid repsFrom value"):
        replication.parse_reps_from(REPS_FROM[:191])


def test_a_value_written_in_100_nanoseconds_is_refused() -> None:
    """The measured times are seconds, so the 100 ns form is not that time.

    Samba prints the same times as 100-nanosecond NTTIME values
    elsewhere, and a parser that reads the attribute as 100 ns would
    read a time of 1601 instead of 2026.  The measured value planted in
    100-nanosecond units is not a time this parser can read.
    """
    raw = bytearray(REPS_FROM)
    struct.pack_into("<Q", raw, 16, 13439023978 * 10_000_000)

    with pytest.raises(ValueError, match="invalid repsFrom value"):
        replication.parse_reps_from(bytes(raw))


def test_a_value_with_the_time_at_the_wrong_offset_is_not_the_measured_time() -> None:
    """The last success is at offset 16 and the last attempt at offset 24."""
    raw = bytearray(REPS_FROM)
    success = struct.unpack_from("<Q", raw, 16)[0]
    attempt = struct.unpack_from("<Q", raw, 24)[0]
    struct.pack_into("<Q", raw, 16, attempt)
    struct.pack_into("<Q", raw, 24, success)

    parsed = replication.parse_reps_from(bytes(raw))

    assert parsed["last_success"] == "2026-11-30T03:25:36Z"
    assert parsed["last_attempt"] == "2026-11-13T06:12:58Z"


def test_inbound_distinguishes_an_attribute_not_read_from_two_values() -> None:
    """An old collector yields None; values from the domain head all parse.

    A domain with one domain controller holds no ``repsFrom`` at all, and
    both collectors drop an attribute that holds no value, so an
    attribute with no value reads as not read too.  A head that did not
    come back whole reads as not read as well.
    """
    absent = SimpleNamespace(
        queries={
            "domain_head": SimpleNamespace(
                status="ok", rows=(SimpleNamespace(a={}),)
            )
        }
    )
    empty = SimpleNamespace(
        queries={
            "domain_head": SimpleNamespace(
                status="ok", rows=(SimpleNamespace(a={"repsFrom": ()}),)
            )
        }
    )
    truncated = SimpleNamespace(
        queries={
            "domain_head": SimpleNamespace(
                status="truncated",
                rows=(
                    SimpleNamespace(
                        a={
                            "repsFrom": (
                                base64.b64encode(REPS_FROM).decode("ascii"),
                            )
                        }
                    ),
                ),
            )
        }
    )
    two = SimpleNamespace(
        queries={
            "domain_head": SimpleNamespace(
                status="ok",
                rows=(
                    SimpleNamespace(
                        a={
                            "repsFrom": (
                                base64.b64encode(REPS_FROM).decode("ascii"),
                                base64.b64encode(REPS_FROM).decode("ascii"),
                            )
                        }
                    ),
                ),
            )
        }
    )

    assert replication.inbound(absent) is None
    assert replication.inbound(empty) is None
    assert replication.inbound(truncated) is None
    assert replication.inbound(two) == [
        replication.parse_reps_from(REPS_FROM),
        replication.parse_reps_from(REPS_FROM),
    ]
