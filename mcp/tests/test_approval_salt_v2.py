"""Key format v2: a random per-device salt for the approval key K.

The ruling of 2026-12-09: "v2: random salt on rotate".  v1 derives K with
the salt ``newton-approve-v1:`` + device, so every install with a router of
the same name shares a salt.  v2 derives it with ``newton-approve-v2:`` +
16 random bytes, kept in the fingerprint file as ``v2 <salt> <fp>``.  A v1
file keeps working until the owner rotates.

The v2 vector below was computed OUTSIDE the implementation, with
``openssl kdf ... PBKDF2`` (hexsalt = hex("newton-approve-v2:") + salt,
600000 iterations, SHA256, 32 bytes) and cross-checked with hashlib in a
fresh python; both printed the same value.

The rules these tests hold:

* ``derive_k`` with a salt matches the pinned vector; without one it is
  v1 exactly as before; a salt that is not 16 bytes is refused;
* ``new_approval_salt`` gives 16 bytes, a new value each call;
* ``fingerprint_line`` writes ``v1 <fp>`` or ``v2 <salt> <fp>``;
* ``approval_salt`` reads a file: missing, v1, v2 with its salt, or
  damaged (any other line, a v2 line with a bad salt or no fingerprint);
* ``check_approval_fingerprint`` matches and mismatches a v2 line as it
  does a v1 line, and a damaged v2 line never matches.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import newton_mcp.approve as approve


TYPED_WORDS = bytes("correct-horse-battery", "utf-8")
DEVICE = "router1"
SALT = bytes.fromhex("00112233445566778899aabbccddeeff")
#: openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:correct-horse-battery
#: -kdfopt hexsalt:<hex of "newton-approve-v2:">00112233445566778899aabbccddeeff
#: -kdfopt iter:600000 PBKDF2
K_V2 = "529bc60961f08299e96e4ea1eb3ea52d1ee09069830b0ff0d7ca73563c470df7"


def test_derive_k_with_a_salt_matches_the_pinned_vector() -> None:
    assert approve.derive_k(TYPED_WORDS, DEVICE, SALT) == K_V2


def test_derive_k_without_a_salt_is_v1_as_before() -> None:
    import hashlib

    v1 = hashlib.pbkdf2_hmac(
        "sha256", TYPED_WORDS, b"newton-approve-v1:router1", 600000, 32
    ).hex()

    assert approve.derive_k(TYPED_WORDS, DEVICE) == v1
    assert approve.derive_k(TYPED_WORDS, DEVICE, None) == v1
    assert v1 != K_V2


def test_the_v2_key_does_not_depend_on_the_device_name() -> None:
    """The salt alone separates installs; the name is still validated."""
    assert approve.derive_k(TYPED_WORDS, "other-router", SALT) == K_V2


@pytest.mark.parametrize("salt", [b"", b"\x00" * 15, b"\x00" * 17, "00" * 16])
def test_a_salt_that_is_not_sixteen_bytes_is_refused(salt: object) -> None:
    with pytest.raises(ValueError):
        approve.derive_k(TYPED_WORDS, DEVICE, salt)  # type: ignore[arg-type]


def test_new_approval_salt_is_sixteen_fresh_bytes() -> None:
    first = approve.new_approval_salt()
    second = approve.new_approval_salt()

    assert isinstance(first, bytes) and len(first) == 16
    assert first != second


def test_fingerprint_line_v1_and_v2() -> None:
    fp = approve.approval_fingerprint(K_V2)

    assert approve.fingerprint_line(K_V2, None) == f"v1 {fp}"
    assert approve.fingerprint_line(K_V2, SALT) == f"v2 {SALT.hex()} {fp}"


# ---- reading the file --------------------------------------------------------


def _file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "approval-fp" / DEVICE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="ascii")
    return path


def test_approval_salt_of_a_missing_file(tmp_path: Path) -> None:
    assert approve.approval_salt(tmp_path / "nope") == (
        approve.APPROVAL_FP_MISSING,
        None,
    )


def test_approval_salt_of_a_v1_file(tmp_path: Path) -> None:
    path = _file(tmp_path, f"v1 {'a' * 64}\n")

    assert approve.approval_salt(path) == ("v1", None)


def test_approval_salt_of_a_v2_file(tmp_path: Path) -> None:
    path = _file(tmp_path, f"v2 {SALT.hex()} {'a' * 64}\n")

    assert approve.approval_salt(path) == ("v2", SALT)


@pytest.mark.parametrize(
    "text",
    [
        f"v2 {'0' * 30} {'a' * 64}\n",  # short salt
        f"v2 {'g' * 32} {'a' * 64}\n",  # not hex
        f"v2 {'0' * 32}\n",  # no fingerprint
        f"v2 {'A' * 32} {'a' * 64}\n",  # upper case
        f"v3 {'0' * 32} {'a' * 64}\n",
        f"v1 {'0' * 32} {'a' * 64}\n",  # a v1 line with a salt
        "",
    ],
)
def test_a_damaged_file_is_damaged(tmp_path: Path, text: str) -> None:
    path = _file(tmp_path, text)

    assert approve.approval_salt(path) == (approve.APPROVAL_FP_DAMAGED, None)
    assert (
        approve.check_approval_fingerprint(path, "a" * 64)
        == approve.APPROVAL_FP_DAMAGED
    )


def test_check_matches_and_mismatches_a_v2_line(tmp_path: Path) -> None:
    fp = approve.approval_fingerprint(K_V2)
    path = _file(tmp_path, approve.fingerprint_line(K_V2, SALT) + "\n")

    assert approve.check_approval_fingerprint(path, fp) == approve.APPROVAL_FP_MATCH
    assert (
        approve.check_approval_fingerprint(path, "b" * 64)
        == approve.APPROVAL_FP_MISMATCH
    )


def test_a_v1_line_still_matches(tmp_path: Path) -> None:
    fp = approve.approval_fingerprint(K_V2)
    path = _file(tmp_path, f"v1 {fp}\n")

    assert approve.check_approval_fingerprint(path, fp) == approve.APPROVAL_FP_MATCH


# ---- the salt record of an AD build server (no fingerprint file yet) -------
#
# The build's bootstrap derives K on the server before the owner records
# any fingerprint, so the host keeps the server's salt on its own in
# approval-salt/<device>; device_salt uses it while no fingerprint file
# exists, and a fingerprint file always wins.


def test_salt_record_is_made_once_and_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    first = approve.salt_record(DEVICE)
    assert len(first) == 16
    path = tmp_path / "approval-salt" / DEVICE
    assert path.read_text(encoding="ascii") == first.hex() + "\n"
    assert path.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "approval-salt").stat().st_mode & 0o777 == 0o700
    assert approve.salt_record(DEVICE) == first


def test_device_salt_uses_the_record_only_without_a_fingerprint_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    assert approve.device_salt(DEVICE) is None
    recorded = approve.salt_record(DEVICE)
    assert approve.device_salt(DEVICE) == recorded
    fp = tmp_path / "approval-fp" / DEVICE
    fp.parent.mkdir()
    k = approve.derive_k(TYPED_WORDS, DEVICE, SALT)
    fp.write_text(approve.fingerprint_line(k, SALT) + "\n", encoding="ascii")
    assert approve.device_salt(DEVICE) == SALT
    fp.write_text("v1 " + "0" * 64 + "\n", encoding="ascii")
    assert approve.device_salt(DEVICE) is None


@pytest.mark.parametrize("text", ["", "zz" * 16 + "\n", "00" * 15 + "\n", "garbage"])
def test_a_damaged_salt_record_is_refused_never_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    """A record that is not 32 hex is never silently replaced: a server
    may already hold the K of the salt it had."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    path = tmp_path / "approval-salt" / DEVICE
    path.parent.mkdir(mode=0o700)
    path.write_text(text, encoding="ascii")
    with pytest.raises(ValueError):
        approve.salt_record(DEVICE)
    assert path.read_text(encoding="ascii") == text
    assert approve.device_salt(DEVICE) is None


def test_a_failed_salt_record_write_leaves_no_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record appears whole or not at all: a 0-byte record would be
    damaged for good (a cross-model review, 2026-12-10)."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))

    def boom(fd: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(approve.os, "fsync", boom)
    with pytest.raises(OSError):
        approve.salt_record(DEVICE)
    monkeypatch.undo()
    folder = tmp_path / "approval-salt"
    assert list(folder.iterdir()) == []


def test_build_salt_takes_the_fingerprint_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    assert approve.build_salt(DEVICE, create=False) is None
    assert not (tmp_path / "approval-salt").exists()
    made = approve.build_salt(DEVICE, create=True)
    assert made == approve.salt_record(DEVICE)
    fp = tmp_path / "approval-fp" / DEVICE
    fp.parent.mkdir()
    k = approve.derive_k(TYPED_WORDS, DEVICE, SALT)
    fp.write_text(approve.fingerprint_line(k, SALT) + "\n", encoding="ascii")
    assert approve.build_salt(DEVICE, create=True) == SALT
    fp.write_text("v1 " + "0" * 64 + "\n", encoding="ascii")
    assert approve.build_salt(DEVICE, create=True) is None
    fp.write_text("garbage\n", encoding="ascii")
    with pytest.raises(ValueError, match="fingerprint"):
        approve.build_salt(DEVICE, create=True)
