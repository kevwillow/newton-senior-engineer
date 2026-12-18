"""The OpenWrt plan approval and the scan approval: approve_plan, _approve_scan, mint_approval and write_approval.

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

from .. import scans as _scans
from .base import PLAN_ID_RE, ApprovalRefused, state_dir
from .proof import (
    _ask_proof,
    _first_approval,
    _lock_refusal,
    _minutes,
    _record_failure,
    _record_success,
    FIRST_APPROVAL_WARNING,
    LEVEL_PASSPHRASE,
)
from .screen import _print_plan_head, _print_plan_tail, stage_expiry, validate_plan_for_approval
from .terminal import _atomic_write, _confirm_typed, _getpass, _launcher, _masked, _sanitize_terminal_value
from .token import (
    APPROVAL_FP_DAMAGED,
    APPROVAL_FP_MATCH,
    APPROVAL_FP_MISMATCH,
    APPROVAL_FP_MISSING,
    approval_fingerprint,
    approval_token,
    check_approval_fingerprint,
    derive_k,
    device_salt,
)


def mint_approval(
    plan_id: str,
    plan: dict[str, Any],
    router_digest: str,
    k_hex: str,
    approved_by: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Mint the approval record for a plan; nothing is written here.

    The window is 30 minutes, clamped to the stage expiry when the router
    would reject the stage first (R2).  A clamp that leaves no window at
    all is a refusal, not a stale record (R8 b-1).  The token is minted
    over the window the record carries (SW2), so an edited record cannot
    be talked into being accepted.
    """
    created = datetime.now(timezone.utc) if now is None else now
    thirty_min = created + timedelta(minutes=30)
    # never let the host-side approval outlive the device-side
    # stage window.  If the router would already reject the stage
    # before 30 min, the approval cannot do better -- the apply would
    # fail with stale-stage.  Unknown stage age leaves the 30-min
    # default in place (the operator still gets the same window they
    # had before R2).
    stage_expires = stage_expiry(plan, now=created)
    if stage_expires is not None and stage_expires < thirty_min:
        expires_at = stage_expires
    else:
        expires_at = thirty_min
    # the stage can expire while the operator is typing the
    # passphrase.  The earlier ``expiry <= now`` check only catches a
    # stage that was already expired when the plan was displayed; this
    # one catches the window in between, where the clamp produced an
    # expires_at that is NOT strictly after `created` -- writing such a
    # record would land a stale approval on disk.  Refuse instead.
    if expires_at <= created:
        raise ApprovalRefused(
            "the staged change expired while you typed; "
            "plan it again; approval not created"
        )
    # SW2 (design Item 2): the window is fixed BEFORE the token is
    # minted, because the token binds it.  not_before/not_after are the
    # UNIX-second floors of created/expires_at; the server refuses an
    # approval whose stored floors do not match those two fields, and the
    # router refuses a token minted over any other window.
    not_before = int(created.timestamp())
    not_after = int(expires_at.timestamp())
    try:
        token = approval_token(k_hex, router_digest, not_before, not_after)
    except ValueError as exc:
        del k_hex
        raise ApprovalRefused(f"{exc}; approval not created") from None
    del k_hex
    return {
        "plan_id": plan_id,
        "plan_hash": plan["plan_hash"],
        "device": plan["device"],
        "base_hash": plan["base_hash"],
        "approved_by": approved_by,
        "created_at": created.isoformat(),
        "expires_at": expires_at.isoformat(),
        "not_before": not_before,
        "not_after": not_after,
        "token": token,
    }


def write_approval(plan_id: str, approval: dict[str, Any]) -> None:
    """Write the approval record under the state dir (atomic, mode 0600).

    An OSError propagates: the caller prints its own message and the
    operator needs to know the write failed.
    """
    if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
        raise ValueError("plan id must be 32 lowercase hexadecimal characters")
    _atomic_write(state_dir() / "approvals" / f"{plan_id}.json", approval)


def _approve_scan(request_id: str) -> int:
    """Approve one stored scan request with the existing passphrase habit."""
    try:
        request = _scans.load_request(state_dir(), request_id)
    except _scans.ScanError as exc:
        print(f"newton-approve: {_sanitize_terminal_value(exc)}", file=sys.stderr)
        return 1
    if _scans.consent_path(state_dir(), request_id).with_suffix(".used").exists():
        print(
            "newton-approve: scan request was already used; plan a new scan request",
            file=sys.stderr,
        )
        return 1
    device = str(request["device"])
    print(f"Scan request: {_sanitize_terminal_value(request_id)}")
    print(f"Device: {_sanitize_terminal_value(device)}")
    print(f"Kind: {_sanitize_terminal_value(request['kind'])}")
    print(f"Profile: {_sanitize_terminal_value(request['profile'])}")
    print(f"Interface: {_sanitize_terminal_value(request['interface'])}")
    print(f"Target: {_sanitize_terminal_value(request['target'])}")
    if request["kind"] == _scans.WIFI_KIND:
        # The Wi-Fi survey.  The owner has to know that the radio
        # leaves the serving channel, that the scan transmits probe
        # requests, and that the router program may be too old for the
        # verb.  The same-name-other-AP check needs the router's own
        # BSSID, which a radio with no enabled access point, or one whose
        # address cannot be read, does not report.
        print(
            f"scan the air around {_sanitize_terminal_value(request['interface'])}: "
            "sends probe requests on all channels, may disturb connected "
            "clients briefly; keeps channel counts and look-alike names only."
        )
        print(f"Disruption: {_sanitize_terminal_value(_scans.WIFI_DISRUPTION_NOTE)}")
        print(
            "same-name-other-AP check runs only when the router reports its "
            "own BSSID; if it cannot, the result says the check did not run."
        )
    else:
        # the scan target came from the router's own interface report,
        # so a compromised router could change it.  Tell the approver the
        # source of the string they are about to approve so they cannot read
        # the row as if it were a host-controlled value.
        print(
            "Target source: the router's own interface report "
            "(a compromised router could change it)."
        )
    print(f"Vantage: {_sanitize_terminal_value(request['vantage'])}")
    print(f"Duration cap: {_sanitize_terminal_value(request['duration_cap_s'])}s")
    print(f"Kept: {_sanitize_terminal_value(request['kept'])}")
    print(f"Request hash: {_sanitize_terminal_value(str(request['request_hash'])[:12])}")
    expected = f"approve {request_id[:8]}"
    refusal = _confirm_typed(expected)
    if refusal is not None:
        print(f"newton-approve: {refusal}; consent not created", file=sys.stderr)
        return 1
    remaining, locked = _lock_refusal(device)
    if remaining > 0:
        print(f"newton-approve: {locked}; consent not created", file=sys.stderr)
        return 1
    try:
        passphrase = _getpass(
            f"approval passphrase for {_sanitize_terminal_value(device)}: "
        )
    except (EOFError, KeyboardInterrupt, OSError):
        print(
            "newton-approve: approval passphrase could not be read; consent not created",
            file=sys.stderr,
        )
        return 1
    if not passphrase:
        print(
            "newton-approve: approval passphrase must not be empty; consent not created",
            file=sys.stderr,
        )
        return 1
    try:
        passphrase_bytes = passphrase.encode("utf-8")
    except UnicodeEncodeError:
        # the error names the byte and where it stood: never shown
        print(
            "newton-approve: approval passphrase cannot be used; consent not created",
            file=sys.stderr,
        )
        return 1
    try:
        k_hex = derive_k(passphrase_bytes, device, device_salt(device))
        fingerprint = approval_fingerprint(k_hex)
    except ValueError as exc:
        print(f"newton-approve: {exc}; consent not created", file=sys.stderr)
        return 1
    fingerprint_status = check_approval_fingerprint(
        state_dir() / "approval-fp" / device, fingerprint
    )
    del passphrase, passphrase_bytes, k_hex, fingerprint
    if fingerprint_status == APPROVAL_FP_MISMATCH:
        remaining = _record_failure(device)
        wait = f"; try again in {_minutes(remaining)} min" if remaining > 0 else ""
        print(
            "newton-approve: wrong approval passphrase for "
            f"{_sanitize_terminal_value(device)}{wait}; consent not created",
            file=sys.stderr,
        )
        return 1
    if fingerprint_status == APPROVAL_FP_DAMAGED:
        print(
            "newton-approve: the approval fingerprint file for "
            f"{_sanitize_terminal_value(device)} is damaged; run "
            "sudo -u newton /usr/local/bin/newton-router-setup "
            f"{_sanitize_terminal_value(device)} approval-key again; consent not created",
            file=sys.stderr,
        )
        return 1
    if fingerprint_status == APPROVAL_FP_MISSING:
        print(
            "newton-approve: no approval fingerprint on record for "
            f"{_sanitize_terminal_value(device)}; run {_launcher('newton-router-setup')} "
            f"{_sanitize_terminal_value(device)} approval-key first; consent not created",
            file=sys.stderr,
        )
        return 1
    if fingerprint_status != APPROVAL_FP_MATCH:
        # fail closed on any other answer
        print("newton-approve: the approval fingerprint could not be checked; consent not created", file=sys.stderr)
        return 1
    _record_success(device)
    created = datetime.now(timezone.utc)
    # the request itself dies SCAN_REQUEST_MAX_AGE after it was planned, and
    # the run refuses it then: the consent never claims more than that
    expires_at = min(
        created + timedelta(minutes=30),
        datetime.fromisoformat(str(request["created_at"])) + _scans.SCAN_REQUEST_MAX_AGE,
    )
    if expires_at <= created:
        print(
            "newton-approve: the scan request expired while you typed; "
            "plan a new scan request; consent not created",
            file=sys.stderr,
        )
        return 1
    window_minutes = max(1, int((expires_at - created).total_seconds() // 60))
    consent = {
        "request_id": request_id,
        "request_hash": request["request_hash"],
        "device": device,
        "approved_by": os.environ.get("SUDO_USER", ""),
        "created_at": created.isoformat(),
        "expires_at": expires_at.isoformat(),
    }
    try:
        _scans.save_consent(state_dir(), consent)
    except (OSError, _scans.ScanError) as exc:
        print(
            f"newton-approve: could not write consent: "
            f"{_sanitize_terminal_value(exc)}; consent not created",
            file=sys.stderr,
        )
        return 1
    print(f"Approved scan request {request_id} for {window_minutes} minutes.")
    return 0


def approve_plan(
    plan_id: str,
    plan: dict[str, Any],
    *,
    program: str = "newton-approve",
    now: datetime | None = None,
    level: str | None = None,
    proof_prompt: str | None = None,
) -> tuple[bool, str]:
    """The interactive approval of one plan.

    This is the ONE implementation of the interactive approval: the
    ``newton-approve`` command and the owner-script run both call it,
    so the rules -- the plan that is shown, the confirmation line, the
    proof, the lockout and the fingerprint -- exist once.

    The plan and the questions are printed here.  The return value is
    ``(True, "")`` when the approval was written and ``(False, the
    refusal)`` when it was not; the caller prints the refusal with its
    own name, so the same refusal reads the same in both places.
    """
    if level is None:
        level = LEVEL_PASSPHRASE
    device = str(plan.get("device", ""))
    if now is None:
        now = datetime.now(timezone.utc)
    try:
        explanation, router_digest = validate_plan_for_approval(plan)
        expiry = _print_plan_head(plan_id, plan, now)
        if expiry is not None and expiry <= now:
            expired_local = expiry.astimezone()
            raise ApprovalRefused(
                "the staged change has expired "
                f"(expired {expired_local.strftime('%H:%M:%S')}); "
                "plan it again; approval not created"
            )
        _print_plan_tail(plan, explanation, router_digest, _masked)
    except ApprovalRefused as exc:
        return False, str(exc)

    first_time = _first_approval(device)
    if first_time:
        print()
        print(FIRST_APPROVAL_WARNING)
        print()

    expected = f"approve {plan_id[:8]}"
    refusal = _confirm_typed(expected)
    if refusal is not None:
        return False, f"{refusal}; approval not created"

    # every path counts wrong answers and honours the lock, the terminal
    # included (blind review B19)
    remaining, locked = _lock_refusal(device)
    if remaining > 0:
        return False, f"{locked}; approval not created"

    k_hex, refusal = _ask_proof(device, level, proof_prompt)
    if refusal is not None:
        return False, refusal

    try:
        approval = mint_approval(
            plan_id,
            plan,
            router_digest,
            k_hex,
            os.environ.get("SUDO_USER", ""),
        )
    except ApprovalRefused as exc:
        del k_hex
        # every refusal of mint_approval already ends "approval not created"
        return False, str(exc)
    del k_hex
    try:
        write_approval(plan_id, approval)
    except OSError as exc:
        return False, f"could not write approval: {exc}"
    # the final 'Approved plan ... for N minutes' line is
    # truthful.  When the clamp shortened the window to something
    # shorter than 30 minutes, print the real number of minutes
    # (rounded down, at least 1); keep the exact old "30 minutes"
    # text when the default 30-minute window applied.
    window_seconds = (
        datetime.fromisoformat(approval["expires_at"])
        - datetime.fromisoformat(approval["created_at"])
    ).total_seconds()
    del approval
    window_minutes = max(1, int(window_seconds // 60))
    print(f"Approved plan {plan_id} for {window_minutes} minutes.")
    if first_time:
        # The acknowledgement is stored only after a successful
        # approval, as the dialog does: a failed answer must not
        # silence the warning (ADR-019 item 4).
        from .. import approval_proof

        try:
            approval_proof.write_ack(device)
        except Exception:
            print(
                "The first-approval acknowledgement could not be saved; "
                "the warning is shown again next time."
            )
    return True, ""
