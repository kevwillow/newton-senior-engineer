"""The AD change approval: the plan screen, the password line, the AD passphrase prompt and approve_ad_change.

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from .base import DEVICE_NAME_RE, PLAN_ID_RE, RECOVERY_PREFIX, state_dir
from .proof import _lock_refusal, _record_failure, _record_success, _wrong_text
from .terminal import _atomic_write, _confirm_typed, _getpass, _masked, _sanitize_terminal_value
from .token import (
    APPROVAL_FP_DAMAGED,
    APPROVAL_FP_MATCH,
    APPROVAL_FP_MISMATCH,
    APPROVAL_FP_MISSING,
    approval_fingerprint,
    check_approval_fingerprint,
    derive_k,
    device_salt,
)


def _ad_high_reasons(facts: Any) -> list[str]:
    """The reasons a change of a domain is HIGH, in the words of the flow."""
    reasons: list[str] = []
    if not isinstance(facts, dict):
        return reasons
    for one in facts.values():
        if not isinstance(one, dict):
            continue
        if one.get("privileged") is True:
            reasons.append("the target is a privileged object")
        if one.get("admin_count") == 1:
            reasons.append("the target has an adminCount of 1")
        if one.get("dc_account") is True:
            reasons.append("the target is a domain controller account")
    return reasons


def _print_ad_plan(plan: dict[str, Any]) -> None:
    """Show every field of an AD plan to the owner.

    Every name the directory gave is masked and sanitised: it is data,
    never text the terminal may act on.  The password of a new account
    is not shown here: ``_print_ad_password`` prints it once the approval
    exists.
    """
    device = str(plan.get("device", ""))
    print(f"Plan: {_sanitize_terminal_value(plan.get('plan_id', ''))}")
    print(f"Domain: {_sanitize_terminal_value(device)}")
    print(f"Verb: {_sanitize_terminal_value(plan.get('verb', ''))}")
    fix = plan.get("fix")
    if isinstance(fix, dict):
        check_id = fix.get("check_id")
        title = fix.get("title")
        if isinstance(check_id, str) and isinstance(title, str):
            print(
                f"Fix of {_sanitize_terminal_value(check_id)}: "
                f"{_sanitize_terminal_value(title)}"
            )
    target = plan.get("target")
    if isinstance(target, dict):
        print("Target:")
        for key in sorted(target):
            value = target[key]
            shown = _masked(value) if isinstance(value, str) else _sanitize_terminal_value(value)
            print(f"  - {_sanitize_terminal_value(key)}: {shown}")
    for label in ("before", "after"):
        values = plan.get(label)
        if isinstance(values, dict):
            shown = ", ".join(
                f"{_sanitize_terminal_value(key)}={_masked(value) if isinstance(value, str) else _sanitize_terminal_value(value)}"
                for key, value in sorted(values.items())
            )
            print(f"{label.capitalize()}: {shown}")
    print(f"Risk: {_sanitize_terminal_value(plan.get('risk', ''))}")
    verb = plan.get("verb")
    if verb == "unlock":
        # An unlock arms no undo; its window field is fixed and unused,
        # so no Window line suggests it could be put back.
        print("Undo: none, this stays written")
        print(RECOVERY_PREFIX + "nothing is put back; an unlock stays written")
        return
    window = _sanitize_terminal_value(plan.get("window", ""))
    reverse = (
        " (none for this verb)" if verb in ("uac-clear", "user-create") else ""
    )
    print(
        f"Undo: the PDC puts it back {window}s after the apply unless Newton "
        f"confirms; after a confirm only a reverse plan{reverse}"
    )
    print(RECOVERY_PREFIX + f"the PDC puts it back {window}s after the apply")
    print(
        "The undo runs on the PDC only. A change made meanwhile on another DC, "
        "or a PDC role move while armed, is not covered. The undo time is "
        "wall-clock on the DC."
    )
    print(f"Window: {window}s")


def _print_ad_password(plan: dict[str, Any], first: bool) -> None:
    """The password of a new account, printed at the first approval only.

    It is printed with the sanitiser alone, never with the redactor: a
    redactor that rewrote part of it would show the owner a password
    that is not the one the account gets.  A later approval of the same
    plan never prints it again, and the apply drops it from the plan
    record once it has been sent to the DC.
    """
    secret = plan.get("secret")
    if not isinstance(secret, str) or not secret:
        return
    if not first:
        print(
            "The password of the new account was shown at the first approval "
            "of this plan and is not shown again."
        )
        return
    print(
        "Password of the new account (shown once, at the first approval; "
        "Newton drops it from the plan record once the apply has sent it):"
    )
    print(f"  {_sanitize_terminal_value(secret)}")


def _ask_ad_passphrase(device: str) -> tuple[str | None, str | None]:
    """Ask the owner for the approval passphrase of one AD device.

    The lockout, the fingerprint check and every refusal of the Active
    Directory flow live here, so the approval of a change and the
    approval of a recipe refuse exactly the same words.

    Returns ``(k_hex, None)`` when the passphrase was right and
    ``(None, the refusal)`` when it was not.  The passphrase is dropped
    as soon as the key is derived from it, and the key is the caller's
    to drop.
    """
    remaining, locked = _lock_refusal(device)
    if remaining > 0:
        return None, f"{locked}; approval not created"
    try:
        passphrase = _getpass(
            f"approval passphrase for {_sanitize_terminal_value(device)}: "
        )
    except (EOFError, KeyboardInterrupt, OSError):
        return None, "approval passphrase could not be read; approval not created"
    if not passphrase:
        return None, "approval passphrase must not be empty; approval not created"
    try:
        passphrase_bytes = passphrase.encode("utf-8")
    except UnicodeEncodeError:
        # the error names the byte and where it stood: never shown
        del passphrase
        return None, "approval passphrase cannot be used; approval not created"
    try:
        k_hex = derive_k(passphrase_bytes, device, device_salt(device))
        fingerprint = approval_fingerprint(k_hex)
    except ValueError as exc:
        del passphrase
        return None, f"{exc}; approval not created"
    del passphrase, passphrase_bytes
    status = check_approval_fingerprint(
        state_dir() / "approval-fp" / device, fingerprint
    )
    del fingerprint
    if status == APPROVAL_FP_MISMATCH:
        del k_hex
        return None, _wrong_text(_record_failure(device))
    if status == APPROVAL_FP_DAMAGED:
        # never approves, and is not a wrong answer: no failure is counted
        del k_hex
        safe = _sanitize_terminal_value(device)
        if os.environ.get("NEWTON_HOME"):
            setup = f"sudo -u newton /usr/local/bin/newton-ad-setup approval-key {safe} again on the Newton host"
        else:
            setup = f"scripts/newton-ad-setup approval-key {safe} again from this source tree"
        return None, (
            f"the approval fingerprint file for {safe} is damaged; run "
            f"{setup}; approval not created"
        )
    if status == APPROVAL_FP_MISSING:
        del k_hex
        safe = _sanitize_terminal_value(device)
        if os.environ.get("NEWTON_HOME"):
            # the installed launcher: the source-tree form would store the
            # fingerprint in the caller's own state directory, never read here
            return None, (
                f"no approval fingerprint on record for {safe}; "
                "run sudo -u newton /usr/local/bin/newton-ad-setup approval-key "
                f"{safe} on the Newton host first; approval not created"
            )
        return None, (
            f"no approval fingerprint on record for {safe}; run "
            f"scripts/newton-ad-setup approval-key {safe} from this source tree first "
            "(an installed Newton: sudo -u newton /usr/local/bin/newton-ad-setup "
            f"approval-key {safe}, then sudo -u newton /usr/local/bin/newton-approve); "
            "approval not created"
        )
    if status != APPROVAL_FP_MATCH:
        # fail closed on any other answer
        del k_hex
        return None, "the approval fingerprint could not be checked; approval not created"
    # the proof matched: a correct answer clears the wrong-answer count
    _record_success(device)
    return k_hex, None


def approve_ad_change(
    plan_id: str,
    *,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """The interactive approval of one Active Directory change.

    The plan is shown in full and the canonical bytes are built here,
    through ``request.canonical_bytes`` of the write package: the digest
    in the plan file is never read, because the agent can write that
    file.  The token is minted over the digest this function computed.

    The terminal checks, the lockout and the sanitising are the ones of
    the router flow.
    """
    from ..ad.write import request as _ad_request

    if not isinstance(plan_id, str) or PLAN_ID_RE.fullmatch(plan_id) is None:
        return False, "plan id must be 32 lowercase hexadecimal characters"
    path = state_dir() / "ad-plans" / f"{plan_id}.json"
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError, RecursionError):
        return False, "plan record not found or invalid"
    if not isinstance(plan, dict) or plan.get("plan_id") != plan_id:
        return False, "plan record not found or invalid"
    if "recipe_id" in plan:
        # A step of a recipe is approved with the recipe, on one screen,
        # with one token per step: never one plan at a time.
        return False, "this plan is a step of a recipe; use the recipe tools"
    device = plan.get("device")
    if not isinstance(device, str) or DEVICE_NAME_RE.fullmatch(device) is None:
        return False, "plan record not found or invalid"
    try:
        canonical = _ad_request.canonical_bytes(plan)
    except (_ad_request.RequestRefused, KeyError, TypeError, ValueError):
        return False, "plan record does not hold the fields of a request"
    digest = hashlib.sha256(canonical).hexdigest()

    _print_ad_plan(plan)
    if str(plan.get("risk", "")) == "HIGH":
        print(f"NEWTON  HIGH RISK  APPROVAL  {_sanitize_terminal_value(device)}  plan {plan_id[:8]}")
        print("WHY THIS IS HIGH RISK")
        for reason in _ad_high_reasons(plan.get("facts")):
            print(f"  - {_sanitize_terminal_value(reason)}")

    expected = f"approve {plan_id[:8]}"
    refusal = _confirm_typed(expected)
    if refusal is not None:
        return False, f"{refusal}; approval not created"

    k_hex, refusal = _ask_ad_passphrase(device)
    if refusal is not None:
        return False, refusal

    created = datetime.now(timezone.utc) if now is None else now
    not_before = int(created.timestamp())
    not_after = not_before + 1800
    try:
        minted = _ad_request.token(k_hex, digest, not_before, not_after)
    except ValueError as exc:
        del k_hex
        return False, f"{exc}; approval not created"
    del k_hex
    approval = {
        "plan_id": plan_id,
        "device": device,
        "digest": digest,
        "nbf": not_before,
        "exp": not_after,
        "token": minted,
        "created_at": created.isoformat(),
        "approved_by": os.environ.get("SUDO_USER", ""),
    }
    approval_file = state_dir() / "ad-plans" / f"{plan_id}.approval.json"
    first = not approval_file.exists()
    try:
        _atomic_write(approval_file, approval)
    except OSError as exc:
        return False, f"could not write approval: {exc}"
    print(f"Approved plan {plan_id} for 30 minutes.")
    _print_ad_password(plan, first)
    return True, ""
