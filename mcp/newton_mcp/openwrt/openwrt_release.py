"""The OpenWrt release gate: the releases Newton has lab proof for.

Newton's changes are proven on OpenWrt 25.12: the lab device lab-r1 runs
25.12.5, and every recipe, profile and probe in the tree was measured
there.  A router on any other release is refused when a change is
planned: the plan would rest on no measurement at all, so nothing is
planned.  The reads keep working, so the owner can still look at the
router.

The gate reads the router's own release with ``ubus call system board``
-- the read both access modes already allow -- and takes
``release.distribution`` and ``release.version`` from its JSON.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

from .. import envelope as _envelope
from ..server import NewtonError, oneline


#: The OpenWrt releases Newton has lab proof for.  A release is matched
#: as ``<major>.<minor>.<patch>``: the patch level changed no measured
#: behaviour, so every patch of a listed release is supported.
SUPPORTED_OPENWRT_RELEASES: tuple[str, ...] = ("25.12",)

#: The distribution of the supported releases.
SUPPORTED_DISTRIBUTION: str = "OpenWrt"

#: The read that answers the router's own release.
RELEASE_COMMAND: str = "ubus call system board"

#: How long the router's own text may be in a refusal message.
MAX_TEXT = 64

#: The characters a release name may hold.  Every other character (a
#: newline, a quote, a colon) becomes a space, so the router's text may
#: not start a new line in a message and may not imitate a Newton field.
_SAFE_TEXT_RE = re.compile(r"[^A-Za-z0-9._+-]")

#: The supported versions: the patch level of a listed release.
_VERSION_RE = re.compile(
    r"^(?:%s)\.\d+$"
    % "|".join(re.escape(one) for one in SUPPORTED_OPENWRT_RELEASES)
)


def supported(distribution: str, version: str) -> bool:
    """True when the router's release is one Newton has lab proof for."""
    if distribution != SUPPORTED_DISTRIBUTION:
        return False
    return _VERSION_RE.match(version) is not None


def _safe_text(value: str) -> str:
    """The router's own text, safe to put in a refusal message.

    It gets the same handling the other refusals give a router string
    (one line, capped) and one rule more: only the characters a release
    name can hold survive, so the text can never imitate a Newton field.
    """
    cleaned = _SAFE_TEXT_RE.sub(" ", oneline(value, limit=MAX_TEXT))
    return " ".join(cleaned.split())[:MAX_TEXT]


def refusal(device_name: str, distribution: str, version: str) -> str:
    """The message for a release Newton has no lab proof for."""
    return (
        f"{oneline(device_name)}: {_safe_text(distribution)} "
        f"{_safe_text(version)} has no lab proof in Newton yet (changes are "
        f"proven on OpenWrt {', '.join(SUPPORTED_OPENWRT_RELEASES)}); "
        "reads still work; nothing planned"
    )


def unreadable(device_name: str) -> str:
    """The message for a release Newton could not read."""
    return (
        f"{oneline(device_name)}: Newton could not read the OpenWrt release; "
        "nothing planned"
    )


def _text_of(value: Any) -> str:
    """The text of one read's output.

    A read returns its output in an untrusted-device-data envelope; a
    stand-in (in a test) may return the plain text.  Both are read the
    same way, and nothing else of the read is ever used.
    """
    if isinstance(value, dict):
        text = value.get("text")
        return text if isinstance(text, str) else ""
    if isinstance(value, str):
        return value
    return ""


#: The envelope's mark of a non-ASCII character (envelope._mark_non_ascii).
_MARK_RE = re.compile(r"\\u\{([0-9a-f]{1,6})\}")


def _unmark(text: str) -> str:
    """The read's text with the envelope's non-ASCII marks undone.

    The installed read marks every character above 0x7e as
    ``\\u{<hex>}`` (and a literal backslash before ``u{`` as
    ``\\u{5c}``), which is not JSON: a router named ``Büro`` would make
    the whole answer unparseable.  Undoing every mark is the exact
    inverse, so the JSON parses as the router printed it.
    """

    def char(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        return chr(code) if code <= 0x10FFFF else match.group(0)

    return _MARK_RE.sub(char, text)


def _unflag(text: str) -> str:
    """The read's text with the envelope's field-imitation flag removed.

    The output pipeline prepends the flag to every line that imitates a
    Newton field; the JSON path strips it before it parses, so the
    answer parses the same way it is read.
    """
    prefix = _envelope.FLAG_PREFIX
    if not prefix:
        return text
    return "\n".join(
        line[len(prefix):] if line.startswith(prefix) else line
        for line in text.split("\n")
    )


def release_of(result: Any) -> tuple[str, str] | None:
    """The (distribution, version) the router answered, or None.

    None means the release could not be read: the read failed, the
    answer is not JSON, or a field is missing or is not text.  A plan is
    never built on an unknown release.
    """
    if not isinstance(result, Mapping):
        return None
    if result.get("exit_code") != 0:
        return None
    if result.get("truncated") is True:
        return None
    text = _text_of(result.get("stdout"))
    if not text:
        return None
    try:
        answer = json.loads(_unmark(_unflag(text)))
    except (ValueError, RecursionError):
        # RecursionError: a deeply nested answer is not a release either
        return None
    if not isinstance(answer, dict):
        return None
    release = answer.get("release")
    if not isinstance(release, Mapping):
        return None
    distribution = release.get("distribution")
    version = release.get("version")
    if not isinstance(distribution, str) or not isinstance(version, str):
        return None
    return distribution, version


def require_supported(device_name: str, result: Any) -> None:
    """Refuse a router whose release Newton has no lab proof for."""
    release = release_of(result)
    if release is None:
        raise NewtonError(unreadable(device_name))
    distribution, version = release
    if not supported(distribution, version):
        raise NewtonError(refusal(device_name, distribution, version))
