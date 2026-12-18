"""Held changes a grant approved, and whether a live grant waives the owner's chat yes.

Moved from server.py unchanged; server.py re-exports these names.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Mapping

from . import change_classes as _change_classes
from . import grants as _grants
from .audit_log import write_audit


def _end_grant_after_a_failed_change(device_name: str) -> bool:
    """End the device's live grant because a change failed; True if one ended.

    A held change that is rolled back, aborted or not confirmed failed
    after the apply left the grant open.  A record that is expired or
    malformed was never a live grant, so nothing is claimed for it.
    """
    _forget_held_under_grant(device_name)
    try:
        if _grants.load_live_grant(device_name) is not None:
            return _grants.revoke_grant(device_name)
    except (OSError, ValueError):
        pass
    return False


# A held change a grant approved, kept until it is confirmed or the grant
# ends: when its window passes unconfirmed and nobody asked, the router
# rolled it back on its own, and the grant must end then too.
_HELD_UNDER_GRANT_DIR = "grant-holds"


def _held_under_grant_path(device_name: str) -> Path:
    from . import approval_proof, approve

    approval_proof._check_device(device_name)
    return approve.state_dir() / _HELD_UNDER_GRANT_DIR / f"{device_name}.json"


def _remember_held_under_grant(device_name: str, session_id: str, confirm_by: Any) -> bool:
    """Record a held change the live grant approved, until its confirm_by.

    A record that cannot be written leaves nothing to settle later, so
    the grant ends now: a held change whose end nobody would see must not
    leave a grant open past it.  The answer is True when this call ended
    the grant, so the result can say so.
    """
    from . import approval_proof, approve

    try:
        live = _grants.load_live_grant(device_name)
        if live is None:
            return False
        if isinstance(confirm_by, bool) or not isinstance(confirm_by, int):
            raise ValueError("no confirm_by")
        directory = approval_proof._state_subdir(_HELD_UNDER_GRANT_DIR)
        approve._atomic_write(
            directory / f"{device_name}.json",
            {
                "session_id": session_id,
                "confirm_by": confirm_by,
                "granted_at": live["granted_at"],
            },
        )
    except (OSError, ValueError, TypeError):
        try:
            return bool(_grants.revoke_grant(device_name))
        except (OSError, ValueError):
            return False
    return False


def _forget_held_under_grant(device_name: str, session_id: str | None = None) -> None:
    """Drop the held-change record (of *session_id* only, when given)."""
    try:
        path = _held_under_grant_path(device_name)
        if session_id is not None:
            try:
                held = json.loads(path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                return
            except (OSError, ValueError, RecursionError):
                held = None
            if isinstance(held, dict) and held.get("session_id") != session_id:
                return
        path.unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def _live_grant_summary(device_name: str) -> dict[str, Any] | None:
    """The grant summary, after a held change past its window ended the grant."""
    _settle_held_under_grant(device_name)
    return _grants.grant_summary(device_name)


def _settle_held_under_grant(device_name: str) -> None:
    """End the grant when a held change it approved passed its window unconfirmed.

    A confirm clears the record, so a record whose confirm_by has passed
    is a change the router rolled back on its own: it failed, and the
    grant ends even though no status, confirm or abort saw it.  A record
    of a grant that has since ended or been replaced is dropped.  A
    record that cannot be read ends the grant: unknown is not "confirmed".
    """
    try:
        path = _held_under_grant_path(device_name)
    except ValueError:
        return
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return
    except OSError:
        raw = ""
    try:
        held = json.loads(raw)
    except (ValueError, RecursionError):
        held = None
    try:
        live = _grants.load_live_grant(device_name)
    except (OSError, ValueError):
        live = None
    if live is None:
        _forget_held_under_grant(device_name)
        return
    well_formed = (
        isinstance(held, dict)
        and isinstance(held.get("confirm_by"), int)
        and not isinstance(held.get("confirm_by"), bool)
        and isinstance(held.get("granted_at"), (int, float))
    )
    if well_formed and held["granted_at"] != live["granted_at"]:
        # the grant that approved the held change is not this one
        _forget_held_under_grant(device_name)
        return
    if well_formed and time.time() < held["confirm_by"]:
        return
    _forget_held_under_grant(device_name)
    try:
        if _grants.revoke_grant(device_name):
            write_audit(
                "newton_grant", device_name,
                "easy grant ended: a held change it approved passed its window unconfirmed",
            )
    except (OSError, ValueError):
        pass


def _grant_waives_chat(
    device_name: str,
    uci_batch: str,
    owner_confirmed: Any,
    types: Mapping[tuple[str, str], str] | None = None,
) -> bool:
    """Does a live grant cover this change, so the owner's chat yes is not needed?

    A grant is the owner saying in advance: changes of this kind, on this
    device, are fine until <time>.  A change the grant covers needs no
    second yes in the chat, so the agent is not sent back to the owner
    for every change of an allowed kind.

    The answer is decided HERE, before any device contact, from the
    staged batch and the grant on disk: Newton decides what the change
    IS (:mod:`newton_mcp.change_classes`) and the grant says which
    classes it covers (:mod:`newton_mcp.grants`).  Nothing the agent
    says about the change can move the answer.

    A change that is HIGH, is not fully explained by the granted classes,
    or has no live grant is not waived.  Neither is a plan the owner
    already confirmed in chat: that plan is consented by the chat yes.
    """
    if owner_confirmed is True:
        return False
    if os.environ.get("NEWTON_GRANT_SKIPS_CHAT") == "0":
        # The kill switch: a grant never waives the chat yes.
        return False
    try:
        _settle_held_under_grant(device_name)
        classification = _change_classes.classify(uci_batch, types=types)
        return _grants.covers(device_name, classification) is not None
    except (OSError, RuntimeError, ValueError):
        # A grant that cannot be read covers nothing.
        return False


def _grant_on_disk(device_name: str) -> bool:
    """Is there a live grant for this device?

    A grant may cover a change whose class needs the types the router
    holds, so the router is read before such a grant is answered.  A
    device without a grant never gets that read.
    """
    try:
        _settle_held_under_grant(device_name)
        return _grants.load_live_grant(device_name) is not None
    except (OSError, RuntimeError, ValueError):
        return False


def _grant_can_waive_chat(device_name: str) -> bool:
    """May a live grant waive the owner's chat yes at all?

    The kill switch says no: with it, a grant never waives the chat
    yes, so the router may not be read before the owner's yes.  A
    device without a live grant may not be read before the owner's
    yes either.
    """
    if os.environ.get("NEWTON_GRANT_SKIPS_CHAT") == "0":
        return False
    return _grant_on_disk(device_name)
