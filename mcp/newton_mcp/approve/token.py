"""The approval key, token, salt and fingerprint: derive_k, approval_token, the salt records and the fingerprint checks.

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import tempfile
from pathlib import Path

from .base import DEVICE_NAME_RE, HEX64_RE, state_dir

# A passphrase being SET (first setup, rotation) is at least this many
# characters; one typed to approve is never length-checked, so an owner
# with an older short one keeps working until they rotate it.
APPROVAL_PASSPHRASE_MIN = 12


#: The bytes of a v2 approval salt (key format v2, ruling 2026-12-09).
APPROVAL_SALT_BYTES = 16


def derive_k(passphrase: bytes, device: str, salt: bytes | None = None) -> str:
    """Derive the router approval key K (design 5.4).

    v1 (``salt`` None): K = PBKDF2-HMAC-SHA256(passphrase,
    b"newton-approve-v1:" + device UTF-8, 600000 iterations, 32 bytes).
    v2 (``salt`` 16 bytes): the salt is b"newton-approve-v2:" + salt, so
    two installs with the same device name no longer share it.  64
    lowercase hex either way.  The same contract as ``derive_k`` in
    scripts/newton-router-setup and the DC scripts setupgen emits; this is
    the one shared host-side implementation.
    """
    if not isinstance(passphrase, (bytes, bytearray)) or len(passphrase) == 0:
        raise ValueError("passphrase must be non-empty bytes")
    if not isinstance(device, str) or not DEVICE_NAME_RE.fullmatch(device):
        raise ValueError("device must be 1-32 characters of [a-z][a-z0-9-]")
    if salt is None:
        full_salt = b"newton-approve-v1:" + device.encode("utf-8")
    elif isinstance(salt, bytes) and len(salt) == APPROVAL_SALT_BYTES:
        full_salt = b"newton-approve-v2:" + salt
    else:
        raise ValueError(f"approval salt must be {APPROVAL_SALT_BYTES} bytes")
    return hashlib.pbkdf2_hmac(
        "sha256", bytes(passphrase), full_salt, 600000, 32
    ).hex()


def new_approval_salt() -> bytes:
    """A fresh v2 salt: written when a passphrase is SET, never on approve."""
    return secrets.token_bytes(APPROVAL_SALT_BYTES)


# SW2 (design Item 2): the approval window travels inside the token as
# decimal UNIX seconds, 10 digits (the same shape the router's grammar
# class ``epoch`` accepts).  A window outside these bounds cannot be a
# real instant a router will ever check against.
APPROVAL_WINDOW_MIN_EPOCH = 1000000000
APPROVAL_WINDOW_MAX_EPOCH = 9999999999


def approval_token(k_hex: str, digest: str, not_before: int, not_after: int) -> str:
    """Compute the approval token (design 5.4, SW2 Item 2).

    HMAC-SHA256(K bytes, b"newton-approval-v2\\n" + digest + b"\\n" +
    NBF + b"\\n" + EXP + b"\\n"), 64 lowercase hex.  ``digest`` is the
    router's PLANDIGEST, read from the plan output; the host never
    recomputes it.  ``not_before``/``not_after`` are the UNIX seconds
    (floors) of the approval's ``created_at``/``expires_at``.

    Binding the window is the fix for an editable expiry: the expiry the router checks
    now comes out of the HMAC, so editing ``expires_at`` in the
    agent-writable approval file no longer extends the approval.
    """
    if not isinstance(k_hex, str) or not HEX64_RE.fullmatch(k_hex):
        raise ValueError("approval key must be 64 lowercase hexadecimal characters")
    if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        raise ValueError("plan digest must be 64 lowercase hexadecimal characters")
    for name, value in (("not_before", not_before), ("not_after", not_after)):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not APPROVAL_WINDOW_MIN_EPOCH <= value <= APPROVAL_WINDOW_MAX_EPOCH
        ):
            raise ValueError(
                f"approval {name} must be an integer UNIX time in "
                f"[{APPROVAL_WINDOW_MIN_EPOCH}, {APPROVAL_WINDOW_MAX_EPOCH}]"
            )
    if not_after <= not_before:
        raise ValueError("approval not_after must be after not_before")
    return hmac.new(
        bytes.fromhex(k_hex),
        b"newton-approval-v2\n"
        + digest.encode("ascii")
        + b"\n"
        + str(not_before).encode("ascii")
        + b"\n"
        + str(not_after).encode("ascii")
        + b"\n",
        hashlib.sha256,
    ).hexdigest()


def read_passphrase_file(path) -> bytes:
    """Read a passphrase file the way setup does.

    The whole file is read and EXACTLY ONE trailing LF is stripped (a
    CRLF keeps its CR; two trailing LFs keep one), matching
    ``pp=${pp%$'\\n'}`` in scripts/newton-router-setup.
    """
    data = Path(path).read_bytes()
    if data.endswith(b"\n"):
        data = data[:-1]
    return data


def approval_fingerprint(k_hex: str) -> str:
    """The host-side fingerprint of K, used to catch a wrong approval
    passphrase at approve time (R1). HMAC-SHA256 of the literal message
    ``newton-approval-fingerprint-v1`` keyed with the 32 bytes of K, hex.

    Why storing this fingerprint is safe: the value is HMAC-SHA256(K
    bytes, constant), not K itself. Someone who reads it can test passphrase
    guesses offline, each guess costing a PBKDF2 run (600000 iterations of
    HMAC-SHA256), but the approval files already under
    state_dir()/'approvals'/<plan-id>.json allow the same test (they hold
    HMACs of K over a known digest), so the exposure does not grow.
    """
    if not isinstance(k_hex, str) or not HEX64_RE.fullmatch(k_hex):
        raise ValueError("approval key must be 64 lowercase hexadecimal characters")
    return hmac.new(
        bytes.fromhex(k_hex),
        b"newton-approval-fingerprint-v1",
        hashlib.sha256,
    ).hexdigest()


# Return values of check_approval_fingerprint (R1).
APPROVAL_FP_MISSING = "missing"
APPROVAL_FP_MATCH = "match"
APPROVAL_FP_MISMATCH = "mismatch"
APPROVAL_FP_DAMAGED = "damaged"
FINGERPRINT_LINE_RE = re.compile(r"^v1 [0-9a-f]{64}$")
FINGERPRINT_LINE_V2_RE = re.compile(r"^v2 ([0-9a-f]{32}) ([0-9a-f]{64})$")


def fingerprint_line(k_hex: str, salt: bytes | None) -> str:
    """The fingerprint file's line: ``v1 <fp>``, or ``v2 <salt> <fp>``."""
    fp = approval_fingerprint(k_hex)
    if salt is None:
        return f"v1 {fp}"
    if not isinstance(salt, bytes) or len(salt) != APPROVAL_SALT_BYTES:
        raise ValueError(f"approval salt must be {APPROVAL_SALT_BYTES} bytes")
    return f"v2 {salt.hex()} {fp}"


def _fingerprint_file_line(path: Path) -> str | None:
    """The stripped line of the file; None when absent; raises ValueError
    when it cannot be read (a damaged file)."""
    try:
        text = path.read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        # ValueError covers UnicodeDecodeError (a non-ASCII byte).
        raise ValueError("damaged") from exc
    return text.strip()


def approval_salt(path: Path) -> tuple[str, bytes | None]:
    """The key format of the fingerprint file, and its salt.

    ``(APPROVAL_FP_MISSING, None)`` when there is no file (derive v1, as
    before v2 existed), ``("v1", None)``, ``("v2", salt)``, or
    ``(APPROVAL_FP_DAMAGED, None)`` for anything else: a damaged file
    never approves, and a v2 file never falls back to v1.
    """
    try:
        line = _fingerprint_file_line(path)
    except ValueError:
        return APPROVAL_FP_DAMAGED, None
    if line is None:
        return APPROVAL_FP_MISSING, None
    if FINGERPRINT_LINE_RE.fullmatch(line):
        return "v1", None
    v2 = FINGERPRINT_LINE_V2_RE.fullmatch(line)
    if v2:
        return "v2", bytes.fromhex(v2.group(1))
    return APPROVAL_FP_DAMAGED, None


def device_salt(device: str) -> bytes | None:
    """The salt K of the device is derived with.

    The v2 salt of the device's fingerprint file; None for a v1 file and
    for a damaged one (the fingerprint check that follows says DAMAGED
    and never approves).  With no fingerprint file, the salt record of an
    AD build server (``salt_record``) when there is one, else None (v1, as
    before v2); a damaged record gives None too, so nothing approves.
    """
    kind, salt = approval_salt(state_dir() / "approval-fp" / device)
    if kind != APPROVAL_FP_MISSING:
        return salt
    try:
        return read_salt_record(device)
    except ValueError:
        return None


SALT_RECORD_RE = re.compile(r"[0-9a-f]{32}")


def _salt_record_path(device: str) -> Path:
    if not DEVICE_NAME_RE.fullmatch(device):
        raise ValueError("device must be 1-32 characters of [a-z][a-z0-9-]")
    return state_dir() / "approval-salt" / device


def _read_salt_record(path: Path) -> bytes | None:
    """The salt of a record; None when there is none; ValueError when the
    file is there but is not 32 lowercase hex and a newline."""
    try:
        text = path.read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ValueError("the salt record cannot be read") from exc
    if not text.endswith("\n") or SALT_RECORD_RE.fullmatch(text[:-1]) is None:
        raise ValueError("the salt record is damaged")
    return bytes.fromhex(text[:-1])


def read_salt_record(device: str) -> bytes | None:
    """The salt record of an AD build server; None when there is none;
    ValueError when it is damaged."""
    return _read_salt_record(_salt_record_path(device))


def salt_record(device: str) -> bytes:
    """The salt an AD build server derives K with, made once.

    The build's bootstrap derives K on the server before the owner
    records any fingerprint, so the host keeps the server's salt in
    ``approval-salt/<device>`` (dir 0700, file 0600): read when it is
    there, made with ``new_approval_salt`` when it is not, and never
    replaced (ValueError on a damaged one), since a server may already
    hold the K of that salt.  The salt is not a secret.
    """
    path = _salt_record_path(device)
    found = _read_salt_record(path)
    if found is not None:
        return found
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    salt = new_approval_salt()
    # Written whole to a temporary file, then linked into place: link
    # fails when the record is there, so a record is never half written
    # and never replaced.
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".salt-")
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(salt.hex() + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            # another render made it first: that one is the record
            found = _read_salt_record(path)
            if found is None:
                raise ValueError("the salt record cannot be read") from None
            return found
    finally:
        os.unlink(temporary)
    return salt


def build_salt(device: str, *, create: bool) -> bytes | None:
    """The salt an AD build server's bootstrap derives K with.

    The device's fingerprint file wins, as it does for newton-approve
    (``device_salt``): its v2 salt, or None for v1.  A damaged file
    raises ValueError: nothing is rendered that the host may not match.
    With no file, the salt record: made when ``create`` is true (a first
    plan), else None (a resume of a build that began before v2 had a
    record, whose servers hold a v1 K).  A damaged record raises
    ValueError.
    """
    kind, salt = approval_salt(state_dir() / "approval-fp" / device)
    if kind == APPROVAL_FP_DAMAGED:
        raise ValueError("the approval fingerprint file is damaged")
    if kind != APPROVAL_FP_MISSING:
        return salt
    if create:
        return salt_record(device)
    return read_salt_record(device)


def check_approval_fingerprint(path: Path, expected_hex: str) -> str:
    """Compare expected_hex to the fingerprint stored at `path` (v1 or v2).

    Returns ``APPROVAL_FP_MATCH`` (file present and matches), ``APPROVAL_FP_MISSING``
    (file absent -- the operator may not have run setup approval-key yet,
    or the state dir is different from the one setup used),
    ``APPROVAL_FP_MISMATCH`` (a v1 or v2 fingerprint that differs: a wrong
    passphrase), or ``APPROVAL_FP_DAMAGED`` (the file is there but cannot
    be read or is not a v1 or v2 line).  A damaged file never approves, so a
    one-line edit cannot disable the check, and it is not a wrong answer:
    the callers name it and count no failure.
    """
    try:
        line = _fingerprint_file_line(path)
    except ValueError:
        # A damaged file refuses, so a one-byte corruption can't disable
        # the check by raising a traceback AFTER the passphrase prompt.
        return APPROVAL_FP_DAMAGED
    if line is None:
        return APPROVAL_FP_MISSING
    v2 = FINGERPRINT_LINE_V2_RE.fullmatch(line)
    if v2:
        stored_hex = v2.group(2)
    elif FINGERPRINT_LINE_RE.fullmatch(line):
        stored_hex = line.split(" ", 1)[1]
    else:
        return APPROVAL_FP_DAMAGED
    return (APPROVAL_FP_MATCH
            if hmac.compare_digest(stored_hex, expected_hex)
            else APPROVAL_FP_MISMATCH)
