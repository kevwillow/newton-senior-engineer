"""The owner's proof: the passphrase or TOTP prompt, the wrong-guess lock and the first-approval warning.

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

from .terminal import _getpass, _launcher, _sanitize_terminal_value


#: The level names of the approval proof.
LEVEL_PASSPHRASE = "passphrase"


LEVEL_TOTP = "totp"


def _lock_remaining(device: str) -> int:
    """The seconds the device is locked out for, or 0.

    Fails closed, as approval_proof does: a lockout that cannot be read
    is a lock, never a free attempt.
    """
    from .. import approval_proof

    try:
        return approval_proof.lock_remaining(device)
    except Exception:
        return approval_proof.LOCK_BASE_S


def _lock_refusal(device: str) -> tuple[int, str]:
    """The lockout of the device: its seconds left and the refusal text.

    ``(0, "")`` when the device is not locked.  Fails closed as
    ``_lock_remaining`` does, but the text says why: a record that could
    not be read was replaced by a short lock (no wrong answer was given),
    and a record that cannot be read or written names the file and the
    fix, since waiting would never clear it.  The caller appends what was
    not created.
    """
    from .. import approval_proof

    try:
        remaining, replaced = approval_proof.lock_state(device)
    except Exception as exc:
        return approval_proof.LOCK_BASE_S, (
            f"the wrong-answer record {_record_path(device)} cannot be read or "
            f"written ({_sanitize_terminal_value(exc)}); the newton user must be "
            "able to read and write it (mode 600): fix it or remove it, then try again"
        )
    if remaining <= 0:
        return 0, ""
    if replaced:
        return remaining, (
            f"the wrong-answer record {_record_path(device)} could not be read, so "
            "it was replaced by a short lock (no wrong answer was counted); "
            f"try again in {_minutes(remaining)} min"
        )
    return remaining, f"too many wrong answers; try again in {_minutes(remaining)} min"


def _record_path(device: str) -> str:
    """The lockout record of the device, as the owner's terminal shows it."""
    from .. import approval_proof

    try:
        return _sanitize_terminal_value(approval_proof.lockout_path(device))
    except Exception:
        return "under the state directory, in lockout/"


def _record_success(device: str) -> None:
    """Clear the wrong-answer count of the device after a correct proof.

    Best effort: a count that cannot be cleared never refuses an approval
    the owner proved (the next wrong answer still counts).
    """
    from .. import approval_proof

    try:
        approval_proof.record_success(device)
    except Exception:
        return


def _record_failure(device: str) -> int:
    """Record one wrong answer; return the seconds of the lockout.

    Fails closed: a wrong answer that cannot be counted is answered as a lock.
    """
    from .. import approval_proof

    try:
        return approval_proof.record_failure(device)
    except Exception:
        return approval_proof.LOCK_BASE_S


def _minutes(remaining: int) -> int:
    """Whole minutes of a lockout, rounded up, at least 1."""
    import math

    return max(1, math.ceil(remaining / 60))




def _wrong_text(remaining: int) -> str:
    """The refusal of a wrong answer."""
    if remaining > 0:
        return f"wrong approval answer; try again in {_minutes(remaining)} min; approval not created"
    return "wrong approval answer; approval not created"


def _ask_proof(
    device: str,
    level: str,
    proof_prompt: str | None,
) -> tuple[str | None, str | None]:
    """Ask the owner for the proof, and return the key it proves.

    The passphrase never reaches the environment, the argv, a log or a
    file: it is read here, in this function, and dropped as soon as the
    key is derived from it.

    Returns ``(key, None)`` on success and ``(None, the refusal)`` on
    failure.
    """
    from .. import approval_proof

    safe_device = _sanitize_terminal_value(device)
    if level == LEVEL_TOTP:
        prompt = proof_prompt or f"6-digit code for {safe_device}: "
        try:
            code = _getpass(prompt)
        except (EOFError, KeyboardInterrupt, OSError):
            return None, "the approval code could not be read; approval not created"
        code = code.strip() if isinstance(code, str) else ""
        if approval_proof.CODE_RE.fullmatch(code) is None:
            return None, _wrong_text(_record_failure(device))
        key = approval_proof.verify_totp(device, code)
        if key is None:
            return None, _wrong_text(_record_failure(device))
        _record_success(device)
        return key, None

    prompt = proof_prompt or f"approval passphrase for {safe_device}: "
    try:
        passphrase = _getpass(prompt)
    except (EOFError, KeyboardInterrupt, OSError):
        return None, "approval passphrase could not be read; approval not created"
    if not passphrase:
        return None, "approval passphrase must not be empty; approval not created"
    status, key = approval_proof.verify_passphrase(device, passphrase)
    # The passphrase and the intermediate UTF-8 bytes are dropped here;
    # Python cannot guarantee the underlying memory is zeroed, so this
    # is best effort -- none of them is ever printed, logged or written.
    del passphrase
    if status == approval_proof.PASS_OK and key is not None:
        # clears the count on every path, as the TOTP branch does
        _record_success(device)
        return key, None
    if status == approval_proof.PASS_NO_FINGERPRINT:
        return None, (
            f"no approval fingerprint on record for {safe_device}; run "
            f"{_launcher('newton-router-setup')} {safe_device} approval-key first; "
            "approval not created"
        )
    if status == approval_proof.PASS_DAMAGED:
        return None, (
            f"the approval fingerprint file for {safe_device} is damaged; run "
            f"sudo -u newton /usr/local/bin/newton-router-setup {safe_device} approval-key again; "
            "approval not created"
        )
    if status == approval_proof.PASS_BAD_INPUT:
        return None, "the approval passphrase cannot be used; approval not created"
    return None, _wrong_text(_record_failure(device))


#: The warning the first approval of a device shows, in the dialog and
#: in the terminal alike (ADR-019 item 4).
FIRST_APPROVAL_WARNING = (
    "FIRST APPROVAL ON THIS DEVICE\n"
    "Newton will change this live router.\n"
    "Every change auto-undoes unless confirmed.\n"
    "Only you can approve.\n"
    "The agent can be wrong."
)


def _first_approval(device: str) -> bool:
    """True when *device* has no acknowledgement of the warning yet."""
    from .. import approval_proof

    try:
        return not approval_proof.has_ack(device)
    except Exception:
        # a device whose acknowledgement cannot be checked is warned
        return True
