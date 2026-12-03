"""Read the binary inbound replication values of a domain controller.

The ``repsFrom`` attribute of the head of the domain holds one binary
value per inbound replication partner.  The layout is the one measured
on Samba 4.22.11 on 2026-11-30: the fields are
little-endian, and the two timestamps are SECONDS since 1601-01-01 UTC,
not the 100-nanosecond units Samba prints of the same times elsewhere.
"""

from __future__ import annotations

import base64
import struct
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any


#: The text of every refusal of a value this module cannot read.
_INVALID = "invalid repsFrom value"

#: The smallest value the parser reads: the two GUIDs end there.
_MINIMUM_SIZE = 192

#: The epoch of the two timestamps: 1601-01-01 UTC.
_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

# The offsets of the fields of one value, measured on Samba 4.22.11.
_VERSION = 0
_SIZE = 8
_FAILURES = 12
_LAST_SUCCESS = 16
_LAST_ATTEMPT = 24
_RESULT = 32
_SOURCE_GUID = 160
_INVOCATION_ID = 176


#: The form of the times a parsed value holds.
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _time(value: int) -> str | None:
    """Format seconds since the AD epoch, or the never-recorded value."""
    if value == 0:
        return None
    try:
        moment = _EPOCH + timedelta(seconds=value)
    except OverflowError:
        raise ValueError(_INVALID) from None
    return moment.strftime(_TIME_FORMAT)


def parse_reps_from(raw: bytes) -> dict[str, int | str | None]:
    """Parse one measured NDR ``repsFrom`` value.

    The value is the one the collectors read as base64.  Samba stores
    its two replication timestamps as seconds since 1601, despite
    presenting them elsewhere as 100-nanosecond NTTIME values, so the
    parser reads them as seconds.

    A value that is not the measured layout is refused: another version,
    another size, a value too short for the two GUIDs, or a timestamp
    that is not a time.  The refusal never carries any byte of the
    value, because the value is untrusted and its text reaches a log.
    """
    if not isinstance(raw, bytes) or len(raw) < _MINIMUM_SIZE:
        raise ValueError(_INVALID)
    try:
        version = struct.unpack_from("<I", raw, _VERSION)[0]
        size = struct.unpack_from("<I", raw, _SIZE)[0]
        if version != 1 or size != len(raw):
            raise ValueError(_INVALID)
        failures = struct.unpack_from("<I", raw, _FAILURES)[0]
        last_success = struct.unpack_from("<Q", raw, _LAST_SUCCESS)[0]
        last_attempt = struct.unpack_from("<Q", raw, _LAST_ATTEMPT)[0]
        result = struct.unpack_from("<I", raw, _RESULT)[0]
        source_dsa_guid = str(uuid.UUID(bytes_le=raw[_SOURCE_GUID:_SOURCE_GUID + 16]))
        # The invocation id is read and not returned: it says which run
        # of the source domain controller the value is about.
        uuid.UUID(bytes_le=raw[_INVOCATION_ID:_INVOCATION_ID + 16])
    except (struct.error, ValueError):
        raise ValueError(_INVALID) from None
    return {
        "failures": failures,
        "last_success": _time(last_success),
        "last_attempt": _time(last_attempt),
        "result": result,
        "source_dsa_guid": source_dsa_guid,
    }


def inbound(document: Any) -> list[dict[str, int | str | None]] | None:
    """Return inbound values of the domain head, or None when not read.

    None means the values were not read: the query of the domain head
    did not complete, or the attribute holds no value at all.  Both
    collectors drop an attribute that holds no value, so a domain with
    one domain controller holds no ``repsFrom`` and reads as not read.
    Not read is not the same as no failures, so the caller has to say
    that it does not know.

    A domain head read that holds more than one row raises ValueError,
    as a value that does not parse does: it is not one domain head.

    The list that comes back holds at least one entry: a document that
    holds the attribute with no value is read as not read, because no
    collector writes one.

    Windows readability of ``repsFrom`` by ``newton-audit`` is not
    measured: the available Windows domain has one domain controller
    only, so a real neighbour value is still unknown there.
    """
    result = document.queries.get("domain_head")
    if result is None or result.status != "ok" or not result.rows:
        return None
    if len(result.rows) > 1:
        # The domain has one head: two rows do not say which one is it.
        raise ValueError("more than one domain head row")
    values = result.rows[0].a.get("repsFrom")
    if not values:
        return None
    parsed: list[dict[str, int | str | None]] = []
    for value in values:
        try:
            raw = base64.b64decode(value, validate=True)
        except (TypeError, ValueError):
            raise ValueError(_INVALID) from None
        parsed.append(parse_reps_from(raw))
    return parsed
