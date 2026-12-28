"""The run of an approved Active Directory recipe (1.6.2).

A recipe is applied whole: every step of it goes out in the order of
the record, every step stays armed until every step verified on every
DC of the domain, and the steps are confirmed in the order they were
applied.  A step that fails stops the run and puts the steps that were
armed back, in reverse.  A confirm that is lost may leave the recipe
half applied: the result says so and names the steps that stay written
with the reverse change the owner can plan for them.

The run is guarded by a lock of its own and by the lock of every step
it applies, and it leaves a marker while it goes on, so a recipe runs
once on this host and no step of it runs twice.  The tokens of the
approval are deleted when the run ends, whatever the outcome, and they
are deleted as soon as the marker of the run may be on the disk: a run
that may have started never leaves its tokens behind.

A recipe with more steps than the window of the run leaves room for is
refused before the run begins: not one of its steps could be sent, so
nothing is sent, no marker of the run is written and the approval is
kept.

The record of a recipe is a file the agent may write, so nothing of it
is trusted: the approval must be the approval of that record, every
step of it must be a step of this recipe, the digest of every step must
be the one the approval was minted over, the domain controller of the
domain must be the one the record pinned, and the domain must be one a
recipe runs on.

The digest of a step is the digest of the step, so the record of a
recipe proves nothing about itself: the agent may write a step and its
digest with it.  The approval of the owner is the one thing the agent
cannot write, so the abort, the recovery and the status check the record
against it the way the run checks it, as long as the approval is still
on the disk: a record that is not the record the owner approved is
refused with the words the run refuses it with, and nothing goes out.  An
approval that is not there is no approval to check against, and the check
of the record against itself stays the only one.

The run tells the truth about every step: the state of a step is the
state the domain controller holds for it, and the outcome of the run
follows from the states of the steps.  The state of a step is written
before its call goes out: the step reads apply_unknown while its apply
may be on its way, and confirm_unknown while its confirm may be on its
way, so a failure between the call and the line that records its answer
never leaves a step saying what it does not know.  A step that reads
confirm_unknown or abort_failed may still be written, and the result
names it with the reverse change the owner can plan for it.

The cleanup of the run puts back only what this run may have written: a
step the domain controller replayed belongs to an earlier apply, so it is
never put back and its receipt is never written by this run, and a step
whose own undo already ran is not put back again.  An undo is clean only
when the domain controller said it restored the target and listed no
conflict: without that nothing says the change is gone, so the step stays
in the reverse list.

A run is confirmed only when every step of it was confirmed by this run: a
step the domain controller holds confirmed from an earlier apply, or from a
confirm this run did not make, is named by the answer of the run instead.
A run whose step already has a receipt on this host is refused before
anything is sent: it would put back what an earlier run wrote.

An error of this host stops the run with a fixed text and never with the
error itself: an error that comes before the first step of a run goes out
means that nothing was sent, and the marker of the run stays, so the recipe
cannot run again until it is removed.  An error that comes before the
marker of the run was written means the same, and the approval of the
recipe is kept: the recipe may run again.

The status of a recipe says where it stands: planned, approved, running,
finished or interrupted, and what every step of it reads.  The state of
a step is the state the domain controller holds for it: the receipt of a
step is a file the agent may write, so it never decides a state, and the
status shows it as the receipt state of the step.  A step whose
controller could not be read reads unknown, and the status says so.  The
status writes nothing at all.

An answer that does not put every step back names the backstop of the
domain controller: whatever is still armed there is undone when its undo
window ends, at most half an hour after the step was sent.  The answer of
a recipe that the controller holds confirmed names no deadline: nothing is
armed there.

The abort of a recipe puts the steps that the domain controller holds
armed back, in reverse, and it confirms nothing.  A recipe that the
controller holds confirmed for every one of its steps is refused: the
owner plans the reverse changes of it.  A recipe that never ran is
cancelled, so it can never be applied later.  The approval of the recipe
is deleted on every path, so no token of it stays on the disk.

The abort of a recipe drops the password of the new account from its
record, whatever the state of its step is: a step that was never sent
holds a password that nobody but the owner may use, and it does not stay
on the disk.  The start-up recovery shares the abort, and it drops the
password the same way.

A run is never resumed: at the start of the server every recipe that
holds the marker of a run is aborted, its armed steps are put back and
the approval of the recipe is deleted, so no token of it stays on the
disk.  The record of the recipe is checked the way the run checks it,
and the recipe is recovered on the device of its own record.

Known limit: the not_sent of the recovery is a reading at one instant.
A request the server sent just before it stopped may still reach the
domain controller after the recovery has read not_found, and nothing on
this host can rule that out; the deadline undo of the controller puts
such a step back.  The recovery does one read at the controller per step
of every interrupted recipe before the server starts, so a very large
planted record slows the start (a bound on the steps of a record and a
deadline on the whole pass are 1.6.5 backlog).

The locks of this host are files of a directory the agent may write
(known limit of the trust model).  The lock of a recipe and the locks of
its steps (``apply.py``) are flocks on files there: an agent running as
the same user can unlink a lock file and create a new one under a live
run, and a second run, abort or recovery then takes a lock of its own
next to it.  ``O_NOFOLLOW`` and the regular-file check only stop a
symlink, a FIFO or a directory planted at the name; nothing here stops
that replacement.  The defence is the record of the domain controller,
which the run, the abort and the recovery all read, and the deadline
undo of the controller, which puts back whatever stays armed.
"""

from __future__ import annotations

import fcntl
import hashlib
import math
import os
import stat
import time
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from . import apply, inventory, plan as _plan, recipe, request, store, transport
from .errors import WriteError


#: The window of the run: the window every step of a recipe is signed
#: with.
RECIPE_WINDOW_S = recipe.RECIPE_WINDOW_S

#: The reserve of one step of the run: the per-call budget of an apply.
STEP_RESERVE_S = apply.APPLY_RESERVE_S

#: The reserve of the whole run: what the approval must have left when
#: the run starts.
RUN_RESERVE_S = 120

#: The margin the confirms keep before the end of the window.
CONFIRM_RESERVE_S = 30

#: The states the record of the domain controller may hold for a step: the
#: five the helpers write.  ``refused`` is the record of a write the server
#: refused: nothing was written.  Any other word is not a state of the
#: domain controller, so it says nothing about the change it holds.
DC_RECORD_STATES = ("undone", "undo_failed", "confirmed", "armed", "refused")

#: The word the status of a step carries when the domain controller could
#: not be asked about it: nothing says what it holds for the step.
DC_UNREAD = "unread"

#: The word the status of a step carries when the domain controller holds
#: no record of it: the change is not written there.
DC_NOT_FOUND = "not_found"

#: The messages the apply writes in the receipt of a step: a receipt the run
#: finishes does not carry one of them any more, because the run knows what
#: the step did.
APPLY_MESSAGES = frozenset(
    value
    for name, value in vars(apply).items()
    if name.endswith("_MESSAGE") and isinstance(value, str)
)


#: The refusal of an id that names no record.
RECORD_INVALID = "the recipe record is not found or is invalid"

#: The refusal of a recipe that was not approved.
NOT_APPROVED = "the recipe is not approved"

#: The refusal of an approval that is not the approval of the record.
APPROVAL_MISMATCH = "the recipe approval does not match the record"

#: The refusal of a recipe of another domain.
OTHER_DOMAIN = "the recipe belongs to another domain"

#: The refusal of a run that is already going on.
BUSY = "another run of this recipe is going on this host"

#: The refusal of a recipe that already ran.
ALREADY_RUN = (
    "this recipe has already run; read it with newton_ad_recipe_status"
)

#: The refusal of a run whose step already has a receipt on this host.
STEP_RECEIPT_EXISTS = (
    "a step of this recipe already has a receipt on this host, so this run "
    "would put back what that earlier run wrote: nothing was sent. Read the "
    "step receipts of the recipe."
)

#: The refusal of a run that cannot be recorded on this host.
NOT_RECORDED = (
    "the recipe run could not be recorded on this host, so nothing was sent"
)

#: The refusal of a domain controller that changed since the recipe was
#: planned.
PDC_CHANGED = (
    "the domain controller of the domain changed since the recipe was "
    "planned; plan it again"
)

#: The refusal of an approval with too little time left.
TOO_LITTLE_TIME = (
    "the approval of this recipe has too little time left; approve it again"
)

#: The refusal of an approval that is not in its window yet.
NOT_VALID_YET = "the approval of this recipe is not valid yet"

#: The refusal of a recipe with more steps than the window of the run leaves
#: room for: not one of its steps could be sent.
TOO_MANY_STEPS = (
    "this recipe has more steps than its window lets the run send; nothing "
    "was sent and the approval is kept"
)

#: The answer to a run that stopped on an error on this host.
STOPPED = (
    "the recipe run stopped on an error on this host; the armed steps were "
    "put back"
)

#: The answer to a run that stopped on an error on this host before its first
#: step was sent: nothing was sent, and the marker of the run stays, so the
#: recipe cannot run again until it is removed.
STOPPED_BEFORE_FIRST_STEP = (
    "the recipe run stopped on an error on this host before its first step "
    "was sent; nothing was sent, and the recipe cannot run again until its "
    "pending marker is removed"
)

#: The answer to a run that stopped on an error on this host before the
#: marker of the run was written: nothing was sent, no marker was written,
#: and the approval of the recipe is kept, so the recipe may run again.
STOPPED_BEFORE_THE_MARKER = (
    "the recipe run stopped on an error on this host before it began: "
    "nothing was sent, no pending marker of the run was written, and the "
    "approval of the recipe is kept"
)

#: The refusal of a run that cannot read the state of this host: the
#: receipts of the steps and the marker of the run are files of this host,
#: and a file that cannot be read is not a file Newton may reason about.
STATE_UNREADABLE = (
    "the state of this recipe could not be read on this host, so nothing "
    "was sent and the approval of the recipe is kept"
)

#: The answer to a run that stopped on an error on this host and did not
#: finish cleanly: some steps stay written or may stay written.
STOPPED_PARTIAL = (
    "the recipe run stopped on an error on this host and did not finish "
    "cleanly: some steps stay written or may stay written; read the step "
    "receipts"
)

#: The answer to a run that stopped because a step did not go through.
STOPPED_MESSAGE = (
    "The recipe stopped at step {n} of {total}: the step did not go through "
    "({state}), so the steps that were armed were put back. The receipt of "
    "the step says what the domain controller answered."
)

#: The answer to a run that stopped because the window of the run was
#: over.
PAST_CUTOFF_MESSAGE = (
    "The recipe stopped at step {n} of {total}: the window of the run was "
    "over, so that step was not sent and nothing changed with it. The steps "
    "that were armed were put back."
)

#: The answer to a run that stopped because a confirm had no time left.
CONFIRM_PAST_CUTOFF_MESSAGE = (
    "The recipe stopped at step {n} of {total}: the time of the run ran out "
    "before that step was confirmed, so it and the steps armed with it were "
    "put back."
)

#: The answer to a run that stopped because a step was written and
#: verified after the window of the run was over.
VERIFIED_PAST_CUTOFF_MESSAGE = (
    "The recipe stopped at step {n} of {total}: the step was written and "
    "verified after the window of the run, so it and the steps armed before "
    "it were put back."
)

#: The answer to a run that stopped because the domain controller of the
#: domain is not the one the recipe was planned against.
PDC_MOVED_MESSAGE = (
    "The recipe stopped at step {n} of {total}: the domain controller of "
    "the domain does not hold the PDC emulator role any more, so a PDC move "
    "interrupted the recipe. The steps that were armed were put back."
)

#: The answer to a run that did not finish cleanly: some steps stay
#: written or may stay written.
PARTIAL_MESSAGE = (
    "The recipe did not finish cleanly: the steps listed under reverse stay "
    "written or may stay written. A step that reads confirm_unknown or "
    "abort_failed or armed is put back by the domain controller at its "
    "undo_at unless its confirm was recorded; a step that reads undo_failed "
    "or was left changed stays as it is. Read the recipe with "
    "newton_ad_recipe_status. Plan the reverse changes listed here."
)

#: The refusal of the abort of a recipe that is confirmed: the domain
#: controller puts nothing back, so the owner plans the reverse changes.
CONFIRMED_ABORT_MESSAGE = (
    "this recipe is confirmed; plan the reverse changes to undo it"
)

#: The refusal of a run whose step holds the hash of the password and
#: not the password itself: the request of that step would carry no
#: password at all, and the domain controller would create an account
#: with none.
PASSWORD_GONE = (
    "the password of the new account is no longer in the record of this "
    "recipe, so nothing was sent"
)

#: What the domain controller does with a step that is still armed when
#: its undo window ends: it runs the undo of the step.  The undo window
#: of an apply is at most 1800 seconds, so the backstop of a step Newton
#: lost track of is half an hour after the step was sent.  The undo can
#: fail there too, and the controller then records the step undo_failed:
#: the sentence says it starts the undo, never that the undo worked.
DC_DEADLINE_NOTE = (
    "The domain controller starts the undo of every step still armed "
    "when its undo window ends, at most 30 minutes after it was sent; "
    "an undo that fails there is recorded as undo_failed."
)

#: The answer of the recovery of the server start that failed on this host.
RECOVERY_ERROR_MESSAGE = (
    "the recovery of an interrupted recipe failed on this host"
)

#: The phases a recipe may be in.
PHASES = ("planned", "approved", "running", "finished", "interrupted")

#: The states of a step that leave its change written, or that may leave
#: it written.  A step the domain controller put back changed nothing,
#: whatever its receipt says.
STAYS_WRITTEN = (
    "confirmed",
    "undo_failed",
    "abort_failed",
    "confirm_unknown",
    "apply_unknown",
    "held",
    "not_tested",
    "unknown",
    "armed",
)

#: The answer to a run whose receipt could not be written on this host.
RECEIPT_ERROR_MESSAGE = (
    "Newton could not write the receipt of this recipe run on this host (a "
    "full disk, say), so the result above is not kept here: the pending "
    "marker of the recipe is kept, and the recipe cannot run again until it "
    "is removed. Fix the state directory of the Newton host."
)

#: The answer to a run whose record could not be rewritten without the
#: password of the new account.  The password went to the domain
#: controller and may still be on this host.
SECRET_ERROR_MESSAGE = (
    "Newton sent the new user's initial password to the domain controller "
    "but could not remove it from the recipe record on this host (a full or "
    "read-only state directory, say): the password is still stored there. "
    "Fix the state directory of the Newton host and delete that recipe "
    "record, or change the user's password with the admin tools."
)

#: The answer of an abort whose record could not be rewritten without the
#: password of the new account.  The password never left this host, and it
#: is still on the disk.
SECRET_ERROR_ABORT_MESSAGE = (
    "Newton could not remove the password of the new account from the "
    "recipe record on this host (a full or read-only state directory, say): "
    "the password is still stored there. Fix the state directory of the "
    "Newton host and delete that recipe record."
)

#: The answer of a stage 1 that is confirmed and whose stage 2 could not
#: be planned.  The account stays disabled.
STAGE_TWO_FAILED = (
    "Stage 1 is confirmed, but stage 2 could not be planned: {error}. The "
    "account stays disabled. Plan stage 2 again with "
    'newton_ad_plan_recipe("{device}", "ad-onboard-user", after="{parent}").'
)

#: The command that plans the stage 2 of a recipe again.
STAGE_TWO_AGAIN = (
    'newton_ad_plan_recipe("{device}", "ad-onboard-user", after="{parent}")'
)

#: The answer to a run that was interrupted on this host.
INTERRUPTED_MESSAGE = (
    "The recipe run was interrupted on this host: the states of the steps say "
    "what the domain controller holds for them, and the recipe cannot run "
    "again until its pending marker is removed."
)

#: The answer for a step the domain controller holds confirmed while this run
#: did not confirm it.
CONFIRMED_ELSEWHERE_MESSAGE = (
    "the domain controller holds this step confirmed from an earlier apply or "
    "from a confirm this run did not make"
)

#: The answer to a run whose approval could not be deleted on this host.
TOKEN_ERROR_MESSAGE = (
    "Newton could not delete the approval of this recipe on this host, so "
    "its tokens may still be there. Delete the file by hand; the tokens are "
    "only good until the approval runs out."
)

#: What the answer of a run that stopped on an error says when the approval
#: of the recipe could not be deleted.
APPROVAL_NOT_DELETED_SUFFIX = "; the approval could not be deleted: delete its file"

#: The opposite change of every verb that has one.
REVERSE_VERBS: dict[str, str] = {
    "disable": "enable",
    "enable": "disable",
    "member-remove": "member-add",
    "member-add": "member-remove",
}


def _reverse_of(plan: Mapping[str, Any]) -> str:
    """The reverse change the owner can plan for one step.

    A move goes back to the parent of the before-image, a verb with an
    opposite says which one, and a verb without one says that the old
    value is the change to plan.
    """
    verb = plan.get("verb")
    if verb == "move":
        return "a move back to the parent of the before-image"
    if verb == "user-create":
        # The delete of an account is the script tier: Newton never
        # deletes, so the owner runs it with the admin tools.
        return (
            "the delete of the new account, which the owner runs with the "
            "admin tools"
        )
    if verb in REVERSE_VERBS:
        return REVERSE_VERBS[verb]
    if verb == "uac-clear":
        return "a change that sets the bits the step cleared"
    if verb in ("enc-types", "maq"):
        return "a change that sets the old value"
    return "the opposite change"


def _take_lock(recipe_id: str) -> int:
    """The lock of the recipe: one run of a recipe at a time on this host.

    The lock file sits beside the records of the recipes and holds mode
    0600.  A lock that is held is another run of this recipe.  The
    descriptor of the lock is closed whatever the taking of the lock does,
    so a failure never leaves the file of it held open.

    Known limit (see the module docstring): the agent may unlink the lock
    file and create a new one under a live run; nothing here stops that,
    and the record of the domain controller stays the defence.
    """
    directory = store.recipes_state_dir()
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        # The name of the lock is never followed: a symlink an agent
        # planted there would make this host create or lock a file
        # somewhere else.  A symlink or a directory at the name is refused.
        # The open never blocks: a FIFO at the name is opened at once and
        # refused below.
        lock = os.open(
            directory / f".{recipe_id}.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            0o600,
        )
    except OSError:
        raise WriteError(NOT_RECORDED) from None
    try:
        regular = stat.S_ISREG(os.fstat(lock).st_mode)
    except OSError:
        regular = False
    if not regular:
        # A FIFO, a device or anything else that is not a regular file is
        # no lock of this recipe.
        os.close(lock)
        raise WriteError(NOT_RECORDED)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock)
        raise WriteError(BUSY) from None
    except BaseException:
        # The lock could not be taken: the descriptor of it is closed, so
        # the file it names is not held open.
        os.close(lock)
        raise
    return lock


def _take_step_locks(record: Mapping[str, Any]) -> list[int]:
    """The lock of every step of the recipe.

    A step of a recipe is applied by the run of the recipe and by nothing
    else, so the run holds the lock of every step from the check to the end
    of the run: no other apply of the same step can go out while the run is
    on.  A lock that is held is another run of the same step: the run is
    refused before anything is sent, and the locks that were taken are
    given back.  Every lock that was taken is given back when the taking
    of one of them fails, whatever the failure is.
    """
    locks: list[int] = []
    try:
        for step in record["steps"]:
            locks.append(apply._take_plan_lock(str(step["plan_id"])))
    except apply.PlanLockError as exc:
        for held in locks:
            os.close(held)
        if exc.code == apply.PlanLockError.BUSY:
            raise WriteError(BUSY) from None
        raise WriteError(NOT_RECORDED) from None
    except BaseException:
        # The lock of a step could not be taken: the locks that were taken
        # are given back, so another run of those steps may go out.
        for held in locks:
            os.close(held)
        raise
    return locks


def _read_record(recipe_id: str) -> dict[str, Any]:
    """The record of the recipe."""
    try:
        record = store.read_json(store.recipe_path(recipe_id))
    except (OSError, ValueError):
        raise WriteError(RECORD_INVALID) from None
    if not isinstance(record, dict) or record.get("recipe_id") != recipe_id:
        raise WriteError(RECORD_INVALID)
    steps = record.get("steps")
    if not isinstance(steps, list) or not steps:
        raise WriteError(RECORD_INVALID)
    return record


def _read_approval(recipe_id: str) -> dict[str, Any]:
    """The approval of the recipe."""
    try:
        approval = store.read_json(store.recipe_approval_path(recipe_id))
    except (OSError, ValueError):
        raise WriteError(NOT_APPROVED) from None
    if not isinstance(approval, dict):
        raise WriteError(NOT_APPROVED)
    return approval


def _check_the_steps(record: Mapping[str, Any], device: str) -> None:
    """Every step of the record must be a step of this recipe.

    The record is a file the agent may write, so every field of a step
    that binds the run is checked here: the step is a dict, its plan id
    names a plan and names no other step of the record, its txid is a name
    of its own and names no other step of the record, the step belongs
    to this recipe, it is aimed at the device of the run, it carries no
    secret and it is signed with the window of a recipe.  The record
    itself is signed with the same window.
    """
    recipe_id = record["recipe_id"]
    seen: set[str] = set()
    txids: set[str] = set()
    for step in record["steps"]:
        if not isinstance(step, dict):
            raise WriteError(RECORD_INVALID)
        plan_id = step.get("plan_id")
        if not isinstance(plan_id, str) or store.PLAN_ID_RE.fullmatch(plan_id) is None:
            raise WriteError(RECORD_INVALID)
        if plan_id in seen:
            raise WriteError(RECORD_INVALID)
        seen.add(plan_id)
        txid = step.get("txid")
        if not isinstance(txid, str) or txid in txids:
            raise WriteError(RECORD_INVALID)
        txids.add(txid)
        if step.get("recipe_id") != recipe_id:
            raise WriteError(RECORD_INVALID)
        if step.get("device") != device:
            raise WriteError(RECORD_INVALID)
        if "secret" in step:
            # Only a user-create carries the password of the new account.
            # It is bound by the digest of the step, and it leaves the
            # record the moment the apply has sent it.
            if step.get("verb") != "user-create":
                raise WriteError(RECORD_INVALID)
            step_secret = step.get("secret")
            if not isinstance(step_secret, str) or not step_secret:
                raise WriteError(RECORD_INVALID)
        if "secret_sha256" in step:
            # The hash of the password of a new account stays in the
            # record when the password itself has gone: the digest of
            # the step holds the same hash, so the step is still the one
            # the owner approved.
            if step.get("verb") != "user-create":
                raise WriteError(RECORD_INVALID)
            hashed = step.get("secret_sha256")
            if (
                not isinstance(hashed, str)
                or request.SECRET_SHA256_RE.fullmatch(hashed) is None
            ):
                raise WriteError(RECORD_INVALID)
        window = step.get("window")
        if type(window) is not int or window != recipe.RECIPE_WINDOW_S:
            raise WriteError(RECORD_INVALID)
    window = record.get("window")
    if type(window) is not int or window != recipe.RECIPE_WINDOW_S:
        raise WriteError(RECORD_INVALID)


def _check_the_passwords(record: Mapping[str, Any]) -> None:
    """Every user-create of the record must still hold its password.

    The password of a new account leaves the record the moment its
    apply goes out: the step keeps the hash of it, and the hash is what
    the digest of the step holds.  A step that holds only the hash
    cannot be sent: the request of it would carry no password, and the
    domain controller would create an account with none.

    The run is refused before anything is sent and before the marker of
    the run is written, and the approval of the recipe is left as it is.
    """
    for step in record["steps"]:
        if not isinstance(step, dict) or step.get("verb") != "user-create":
            continue
        if "secret_sha256" not in step:
            continue
        held = step.get("secret")
        if isinstance(held, str) and held:
            continue
        raise WriteError(PASSWORD_GONE)


def _check_the_record(
    record: Mapping[str, Any], approval: Mapping[str, Any], device: str
) -> None:
    """The approval must be the approval of this record, and every step of
    the record must be a step of this recipe.

    The record and the approval are files the agent may write, so every
    field of them that binds the run is checked here: the id of the
    recipe, the device, the window, the number of steps, the plan id of
    every step and the token and the digest of every step.
    """
    if not isinstance(device, str) or record.get("device") != device:
        raise WriteError(OTHER_DOMAIN)
    _check_the_steps(record, device)
    if approval.get("recipe_id") != record.get("recipe_id"):
        raise WriteError(APPROVAL_MISMATCH)
    if approval.get("device") != record.get("device"):
        raise WriteError(APPROVAL_MISMATCH)
    for field in ("nbf", "exp"):
        # False is an int in Python, so the type is checked, not only the
        # value.
        if type(approval.get(field)) is not int:
            raise WriteError(APPROVAL_MISMATCH)
    # JSON holds ints no clock has.  The contract of the signed request
    # refuses such a window too, but only once the run has started, so the
    # same check is made here, before the marker and before any send.
    try:
        request._check_approval_window(approval)
    except request.RequestRefused:
        raise WriteError(NOT_APPROVED) from None
    signed = approval.get("steps")
    steps = record["steps"]
    if not isinstance(signed, list) or len(signed) != len(steps):
        raise WriteError(APPROVAL_MISMATCH)
    for step, entry in zip(steps, signed):
        if not isinstance(entry, dict):
            raise WriteError(APPROVAL_MISMATCH)
        if entry.get("plan_id") != step.get("plan_id"):
            raise WriteError(APPROVAL_MISMATCH)
        if not isinstance(entry.get("token"), str):
            raise WriteError(APPROVAL_MISMATCH)
        if not isinstance(entry.get("digest"), str):
            raise WriteError(APPROVAL_MISMATCH)


def _check_the_digests(
    record: Mapping[str, Any], approval: Mapping[str, Any]
) -> None:
    """The digest of every step must be the one the approval was minted
    over.

    The approval was minted over the digest of the step as it was when
    the owner approved it, so a record edited after the approval names
    another change and is refused.
    """
    for step, entry in zip(record["steps"], approval["steps"]):
        try:
            digest = request.digest(step)
        except (request.RequestRefused, KeyError, TypeError, ValueError):
            raise WriteError(APPROVAL_MISMATCH) from None
        if digest != entry.get("digest"):
            raise WriteError(APPROVAL_MISMATCH)


def _check_the_step_digests(record: Mapping[str, Any]) -> None:
    """The digest of every step of the record must be the digest of the
    step itself.

    The record is a file the agent may write, so a step of it may be the
    step of another plan: the digest of the step says what the step is,
    and a step whose digest is not its own is not a step of this recipe.

    The run checks the same digest against the approval of the recipe.
    The abort, the recovery and the status have no approval to check it
    against, so they check it against the step itself.
    """
    for step in record["steps"]:
        held = step.get("digest")
        if not isinstance(held, str):
            raise WriteError(RECORD_INVALID)
        try:
            digest = request.digest(step)
        except (request.RequestRefused, KeyError, TypeError, ValueError):
            raise WriteError(RECORD_INVALID) from None
        if digest != held:
            raise WriteError(RECORD_INVALID)


def _check_the_approval(
    record: Mapping[str, Any], device: str, recipe_id: str
) -> None:
    """The record must be the record the owner approved, when the approval
    of the recipe is still on the disk.

    The digest of a step is the digest of the step, so the record of a
    recipe proves nothing about itself: the agent may write a step and
    its digest with it.  The approval of the owner is the one thing the
    agent cannot write, so the record is checked against it the way the
    run checks it: the approval must be the approval of this record, and
    the digest of every step must be the one the approval was minted
    over.

    An approval that is not there is no approval to check against: the
    check of the record against itself stays the only check.  An approval
    that is there and cannot be read, or that is not an object, is a
    mismatch and never an absent approval: a file that cannot be read
    says nothing about the record it was minted over.
    """
    try:
        there = store.recipe_approval_path(recipe_id).exists()
    except OSError:
        # The presence of the file cannot be read: it is there as far as
        # Newton may reason about it, and it is a mismatch.
        there = True
    if not there:
        return
    try:
        approval = _read_approval(recipe_id)
    except WriteError:
        raise WriteError(APPROVAL_MISMATCH) from None
    _check_the_record(record, approval, device)
    _check_the_digests(record, approval)


def _check_the_window(
    approval: Mapping[str, Any], seconds: int, steps: int
) -> None:
    """The approval must have the time of the whole run left.

    Every step of the run has its own budget and the run has its own
    margin, so an approval that runs out in the middle of the run is
    refused before anything is sent.  The seconds are the ones of the
    instant of the run, counted the same way the run counts them when it
    bounds its sends.

    A recipe with more steps than the window of the run leaves room for is
    refused too: the bound of the sends of the run is over before its
    first step goes out, so the run would write the marker of a run that
    sends nothing and burn the approval of the recipe.
    """
    if RECIPE_WINDOW_S - steps * STEP_RESERVE_S < transport.TIMEOUT_S:
        raise WriteError(TOO_MANY_STEPS)
    if approval["exp"] - seconds < steps * STEP_RESERVE_S + RUN_RESERVE_S:
        raise WriteError(TOO_LITTLE_TIME)
    if seconds < approval["nbf"]:
        raise WriteError(NOT_VALID_YET)


def _write_pending(
    recipe_id: str, record: Mapping[str, Any], moment: datetime
) -> None:
    """The marker of a run that is under way.

    A run that cannot be recorded on this host sends nothing.
    """
    marker = {
        "v": 1,
        "recipe_id": recipe_id,
        "started_at": moment.isoformat(),
        "steps": [
            {
                "step": index,
                "plan_id": str(step.get("plan_id")),
                "txid": str(step.get("txid")),
            }
            for index, step in enumerate(record["steps"])
        ],
    }
    try:
        store.write_json(store.recipe_pending_path(recipe_id), marker)
    except OSError:
        raise WriteError(NOT_RECORDED) from None


def _delete_approval(recipe_id: str) -> str | None:
    """Delete the approval of the recipe.

    The answer is the text of a failure: the tokens of the approval never
    stay on the disk, whatever the outcome of the run.
    """
    try:
        store.recipe_approval_path(recipe_id).unlink()
    except FileNotFoundError:
        return None
    except OSError:
        return TOKEN_ERROR_MESSAGE
    return None


def _remove_pending(recipe_id: str) -> None:
    """Remove the marker of the run: the receipt of the run says what it
    did."""
    try:
        store.recipe_pending_path(recipe_id).unlink()
    except OSError:
        pass


def _exists(path: Any) -> bool:
    """Whether a file of the state of Newton is there.

    A file whose presence cannot be read is a file Newton may not reason
    about, so the answer is a fixed text and never the error of this
    host.
    """
    try:
        return bool(path.exists())
    except OSError:
        raise WriteError(STATE_UNREADABLE) from None


def _lock_held(recipe_id: str) -> bool:
    """Whether a run of the recipe holds the lock of it on this host.

    The lock file is opened without creating it: the status of a recipe
    writes nothing at all.  A lock file that cannot be opened is no lock
    a run holds.  The open never blocks: a FIFO at the name of the lock,
    or anything else that is not a regular file, reads as a held lock, the
    answer that lets no receipt decide the phase.
    """
    path = store.recipes_state_dir() / f".{recipe_id}.lock"
    try:
        # A symlink at the name of the lock is not followed: it is no lock
        # of this recipe.
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        )
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            # Not a regular file: no lock this host can read.
            return True
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        # The lock is held: another run of this recipe is under way.
        return True
    else:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        return False
    finally:
        os.close(descriptor)


def _pdc_for(
    record: Mapping[str, Any], devices: Mapping[str, Any], device: str
) -> Any:
    """The domain controller the record pinned, checked.

    The run talks to the domain controller the record pinned: that is the
    DC that held the PDC role when the recipe was planned, and it is not
    always the entry that stands for the domain.  A record that pins no
    controller, one that pins a controller of another domain, or one whose
    steps do not all pin the same controller is refused: the run would go
    somewhere else than the plan did.
    """
    try:
        pdc = apply._pdc_of(record, devices)
    except WriteError:
        raise WriteError(PDC_CHANGED) from None
    if getattr(pdc, "platform", None) != "ad-samba-write":
        # A recipe runs on the Samba write entry until a Windows live
        # run passes: a controller of another platform is not one.
        raise WriteError(recipe.WINDOWS_ONLY)
    dcs = {
        str(getattr(one, "name", ""))
        for one in inventory.domain_dcs(devices, device)
    }
    if pdc.name not in dcs or any(
        step.get("pdc") != pdc.name for step in record["steps"]
    ):
        raise WriteError(PDC_CHANGED)
    return pdc


def _pdc_or_none(
    record: Mapping[str, Any], devices: Mapping[str, Any], device: str
) -> Any:
    """The domain controller the record pinned, or None when there is
    none.

    A controller that cannot be resolved says nothing about the steps of
    the recipe: every one of them reads unknown, and it may stay written.
    """
    try:
        return _pdc_for(record, devices, device)
    except WriteError:
        return None


def _receipt_states(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The state of every step of the record, as its receipt says.

    The receipt of a step is a file the agent may write, so it never
    says what the domain controller holds for the step: the status shows
    it as the receipt state of the step, and it decides nothing.  A step
    with no receipt has no receipt state at all, and a receipt that
    cannot be read reads unknown.
    """
    states: list[dict[str, Any]] = []
    for index, step in enumerate(record["steps"]):
        try:
            receipt = store.read_json(store.receipt_path(str(step.get("plan_id"))))
        except FileNotFoundError:
            # The step has no receipt on this host: it says nothing.
            receipt = None
        except (OSError, ValueError):
            receipt = {"state": "unknown"}
        held = receipt.get("state") if isinstance(receipt, dict) else None
        states.append(
            {
                "step": index,
                "verb": str(step.get("verb")),
                "receipt_state": held if isinstance(held, str) else None,
            }
        )
    return states


def _dc_step_state(answer: dict[str, Any] | None) -> tuple[str, str]:
    """The state of one step, as the domain controller holds it, and the
    word of the controller about it.

    The controller is the only truth about a step: ``armed`` while the
    change is still armed there, ``undone`` when its undo put the target
    back, ``undo_failed`` when it did not, and ``confirmed`` when the
    confirm was recorded.

    A controller that holds no record of the step says so with its own
    word, ``not_found``: the change is not written there, so the step
    reads not_sent.  An answer that is not there, an error, or a word
    that is not a state of the controller says nothing about the change:
    the step reads unknown, and it may stay written.
    """
    if answer is None:
        return "unknown", DC_UNREAD
    held = answer.get("state")
    if isinstance(held, str) and held in DC_RECORD_STATES:
        return held, held
    if answer.get("code") == "not_found":
        return "not_sent", DC_NOT_FOUND
    return "unknown", DC_UNREAD


def _dc_states(
    sender: Any, pdc: Any, record: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """The state of every step of the record, as the domain controller
    holds it.

    Every step of the record is asked about: the receipt of a step is a
    file the agent may write, so it never says what the controller holds
    for it.  A controller that cannot be resolved leaves every step
    unknown: nothing says what it holds.
    """
    states: list[dict[str, Any]] = []
    for index, step in enumerate(record["steps"]):
        answer = None
        if pdc is not None:
            answer = _dc_answer_of(sender, pdc, step)
        state, word = _dc_step_state(answer)
        code = answer.get("code") if isinstance(answer, dict) else None
        states.append(
            {
                "step": index,
                "verb": str(step.get("verb")),
                "state": state,
                "dc_state": word,
                "code": code if isinstance(code, str) else None,
            }
        )
    return states


def _dc_record_of(
    sender: Any, pdc: Any, step: Mapping[str, Any]
) -> dict[str, Any] | None:
    """The record of the domain controller about one step.

    A record that cannot be read is no record: the answer says nothing
    about the change the controller holds.
    """
    try:
        record = apply._status_of(sender, pdc, step)
    except Exception:
        return None
    return record if isinstance(record, dict) else None


def _dc_answer_of(
    sender: Any, pdc: Any, step: Mapping[str, Any]
) -> dict[str, Any] | None:
    """The answer of the domain controller to the record of one step.

    The answer says more than the record does: a controller that holds no
    record of the step says so with its own word, not_found, and the
    abort of a recipe needs that word: a step the controller holds no
    record of is not written there.
    """
    try:
        answer = apply._try_send(
            sender,
            pdc,
            {
                "v": 1,
                "mode": "status",
                "device": step["device"],
                "txid": step["txid"],
            },
        )
    except Exception:
        return None
    return answer if isinstance(answer, dict) else None


def _may_stay_written(state: str, dc_state: str | None) -> bool:
    """Whether the change of the step stays written, or may stay written.

    A step the domain controller put back changed nothing, whatever its
    receipt says.  A step that is still armed there may stay written
    until the undo of the controller runs, and a step whose undo failed
    stays written.
    """
    if dc_state in ("undone", "refused"):
        # The controller put the step back, or it refused the write and
        # wrote nothing.
        return False
    if dc_state == "undo_failed":
        return True
    return state in STAYS_WRITTEN


def _names_the_deadline(steps: list[dict[str, Any]]) -> bool:
    """Whether the answer names the deadline of the domain controller.

    A step the controller put back changed nothing.  A step that reads
    not_sent or unknown, and a step that may stay written, say nothing
    about what the controller holds: the answer says then that whatever
    is still armed there is undone at its deadline.
    """
    for one in steps:
        state = str(one.get("state"))
        if state in ("not_sent", "unknown"):
            return True
        if _may_stay_written(state, one.get("dc_state")):
            return True
    return False


def _abort_of_step(
    sender: Any, pdc: Any, step: Mapping[str, Any]
) -> tuple[str, str | None, str, dict[str, Any]]:
    """Put one step back and say what the domain controller holds for it
    now.

    The answer of the controller says what its undo did: ``undone`` when
    the undo ran and restored the target, ``undo_failed`` when it did
    not.  An answer that does not say the undo ran cleanly is read from
    the record of the controller: a record that reads undone without
    saying what the undo restored is an undo that failed.

    The answer is the state of the step, the code of the answer, the word
    of the controller about the step and the fields of its receipt.
    """
    answer: dict[str, Any] | None = None
    try:
        answer = apply._try_send(
            sender,
            pdc,
            {
                "v": 1,
                "mode": "abort",
                "device": step["device"],
                "txid": step["txid"],
            },
        )
    except Exception:
        # The sender of this host broke: nothing says what the controller
        # holds.
        answer = None
    code = answer.get("code") if isinstance(answer, dict) else None
    if not isinstance(code, str):
        # A code that is not a word is no code at all.
        code = None
    if answer is not None and code == "ok" and isinstance(
        answer.get("conflicts"), list
    ):
        # The undo ran: the controller says what it restored and what it
        # left changed.  It records the step undone exactly when it
        # restored the target, so an undo that restored nothing is an
        # undo that failed.
        restored = answer.get("restored")
        conflicts = answer["conflicts"]
        state = "undone" if restored is True else "undo_failed"
        return (
            state,
            code,
            state,
            {
                "state": state,
                "code": code,
                "restored": restored,
                "conflicts": conflicts,
            },
        )
    if answer is None:
        # The connection failed: Newton does not know whether the undo
        # ran, so the change may stay written.
        return (
            "abort_failed",
            None,
            DC_UNREAD,
            {"state": "abort_failed", "code": "unavailable"},
        )
    record = _dc_record_of(sender, pdc, step)
    held = record.get("state") if isinstance(record, dict) else None
    restored = record.get("restored") if isinstance(record, dict) else None
    if isinstance(held, str) and held in DC_RECORD_STATES:
        state = held
        if state == "undone" and restored is not True:
            # The record says the step is undone but does not say that the
            # undo restored the target: the undo did not put it back.
            state = "undo_failed"
        listed = record.get("conflicts")
        conflicts = listed if isinstance(listed, list) else None
        return (
            state,
            code,
            state,
            {
                "state": state,
                "code": code,
                "restored": restored,
                "conflicts": conflicts,
            },
        )
    return (
        "abort_failed",
        code,
        DC_UNREAD,
        {"state": "abort_failed", "code": code},
    )


def _write_step_receipt(
    step: Mapping[str, Any], fields: Mapping[str, Any]
) -> str | None:
    """Write the receipt of one step of the recipe with the state it
    settled on.

    A receipt that cannot be read is written from scratch: the state of
    the step is what the domain controller holds for it, and the receipt
    of a step is a file the agent may write anyway.

    The answer is the text of a failure: a receipt that cannot be
    written never stops the abort.
    """
    plan_id = str(step.get("plan_id"))
    path = store.receipt_path(plan_id)
    try:
        receipt = store.read_json(path)
    except (OSError, ValueError):
        receipt = None
    if not isinstance(receipt, dict):
        receipt = {
            "v": 1,
            "plan_id": plan_id,
            "txid": str(step.get("txid")),
            "device": str(step.get("device")),
            "verb": str(step.get("verb")),
            "risk": step.get("risk"),
            "window": step.get("window"),
            "target": step.get("target"),
            "before": step.get("before"),
            "after": step.get("after"),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    receipt.update(fields)
    receipt.pop("pending", None)
    message = receipt.get("message")
    if isinstance(message, str) and message in APPLY_MESSAGES:
        # The message is the apply's: the abort knows what the step did
        # now, so the receipt does not carry that message any more.
        receipt.pop("message", None)
    try:
        store.write_json(path, receipt)
    except OSError:
        return RECEIPT_ERROR_MESSAGE
    return None


def _reverse_entries(
    record: Mapping[str, Any], steps: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The reverse change the owner can plan for every step that stays
    written or may stay written."""
    entries: list[dict[str, Any]] = []
    for index, step in enumerate(steps):
        if not _may_stay_written(str(step["state"]), step.get("dc_state")):
            continue
        entry: dict[str, Any] = {
            "step": index,
            "verb": str(step["verb"]),
            "state": str(step["state"]),
            "reverse": _reverse_of(record["steps"][index]),
        }
        if "dc_state" in step:
            entry["dc_state"] = step["dc_state"]
        entries.append(entry)
    return entries


def _read_recipe_receipt(recipe_id: str) -> dict[str, Any] | None:
    """The receipt of the run of the recipe, when there is one."""
    try:
        receipt = store.read_json(store.recipe_receipt_path(recipe_id))
    except (OSError, ValueError):
        return None
    return receipt if isinstance(receipt, dict) else None


def _write_interrupted_receipt(recipe_id: str, error: str) -> None:
    """The receipt of a run that was interrupted before it came to exist.

    The run never sent anything, so the receipt says nothing about the
    steps: it names the failure of the delete of the approval, because the
    tokens of the approval may still be on the disk and the owner has to
    delete the file by hand.  The receipt stays pending and the marker of
    the run stays: the recipe cannot run again.
    """
    receipt = {
        "v": 1,
        "recipe_id": recipe_id,
        "outcome": "interrupted",
        "token_error": error,
        "pending": True,
    }
    try:
        store.write_json(store.recipe_receipt_path(recipe_id), receipt)
    except OSError:
        pass


def _phase_of(recipe_id: str) -> str:
    """Where the recipe stands.

    A run that is under way holds the lock of the recipe and leaves the
    marker of the run on the disk.  A marker with no lock held is a run
    that a crash or a restart cut off.  A receipt of the recipe says the
    run is over, and an approval with no marker says the recipe was
    approved and never ran.

    A final receipt decides first when no run holds the lock: the receipt
    is written before the marker is removed, and a removal of the marker
    that failed leaves the marker of a run that is over.  The receipt is a
    file the agent may write, so it decides only when it names this recipe
    and no run of the recipe holds the lock; otherwise the marker decides.
    A pending receipt (the receipt of an interruption) leaves the decision
    to the marker.  With no marker the same rule holds: a receipt that is
    not final, names another recipe or is read while the lock is held
    decides nothing, and the approval decides.
    """
    receipt = _read_recipe_receipt(recipe_id)
    if (
        isinstance(receipt, dict)
        and receipt.get("pending") is not True
        and receipt.get("recipe_id") == recipe_id
        and not _lock_held(recipe_id)
    ):
        return "finished"
    if _exists(store.recipe_pending_path(recipe_id)):
        return "running" if _lock_held(recipe_id) else "interrupted"
    if _exists(store.recipe_approval_path(recipe_id)):
        return "approved"
    return "planned"


def _child_of(recipe_id: str) -> dict[str, Any] | None:
    """The stage 2 of a recipe, when it is planned.

    The child is the record that names the recipe as its parent: the
    stage 2 of a recipe of two stages is a record of its own.  A file
    under the recipes that names no record of a recipe is skipped: the
    bind file of a stage 1 and a file the agent wrote are not children.
    """
    try:
        paths = sorted(store.recipes_state_dir().glob("*.json"))
    except OSError:
        return None
    for path in paths:
        child_id = recipe.record_id_of(path)
        if child_id is None:
            continue
        try:
            record = store.read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("recipe_id") != child_id:
            continue
        if record.get("parent") == recipe_id:
            return record
    return None


def _check_no_step_receipt(record: Mapping[str, Any]) -> None:
    """No step of the recipe may have a receipt on this host.

    A step of a recipe is applied by the run of the recipe and by nothing
    else, so a receipt of a step on this host means that an earlier run of
    the recipe wrote it: this run would put back what that run wrote, and
    the outcome of that run is not known here.  The run is refused before
    anything is sent, before the marker of the run is written, and the
    approval of the recipe is left as it is.
    """
    for step in record["steps"]:
        if _exists(store.receipt_path(str(step.get("plan_id")))):
            raise WriteError(STEP_RECEIPT_EXISTS)


def _update_receipt(plan_id: str, fields: Mapping[str, Any]) -> str | None:
    """Update the receipt of one step of the recipe.

    The answer is the text of a failure: a receipt that cannot be read or
    written never stops the run.

    A receipt the run finishes is a final one: it does not read pending
    any more, and it does not carry a message the apply wrote, so nothing
    says the outcome of the step is unknown when the run knows it.
    """
    path = store.receipt_path(plan_id)
    try:
        receipt = store.read_json(path)
    except (OSError, ValueError):
        return RECEIPT_ERROR_MESSAGE
    if not isinstance(receipt, dict):
        return RECEIPT_ERROR_MESSAGE
    receipt.update(fields)
    receipt.pop("pending", None)
    if "message" not in fields and "state" in fields:
        message = receipt.get("message")
        if isinstance(message, str) and message in APPLY_MESSAGES:
            # The message is the apply's: the run knows what the step did
            # now, so the receipt does not carry that message any more.
            receipt.pop("message", None)
    try:
        store.write_json(path, receipt)
    except OSError:
        return RECEIPT_ERROR_MESSAGE
    return None


def _drop_the_password(
    record: Mapping[str, Any], recipe_id: str, error: str
) -> str | None:
    """The password of the new account leaves the record of the recipe.

    The step keeps every other field, and the password is replaced by
    the hash of it: the canonical bytes of a step take their secret line
    from that hash, so the digest of the step does not move and the step
    is still the one the owner approved.

    The password leaves the record whatever the state of its step is: a
    step that was never sent holds a password that nobody but the owner
    may use, and it does not stay on the disk.

    The answer is the text of a failure: a record that cannot be
    rewritten keeps the password, and the owner is told.
    """
    changed = False
    for step in record.get("steps", []):
        if not isinstance(step, dict) or "secret" not in step:
            continue
        step_secret = step.get("secret")
        if not isinstance(step_secret, str) or not step_secret:
            return error
        try:
            hashed = hashlib.sha256(step_secret.encode("ascii")).hexdigest()
        except (UnicodeEncodeError, ValueError):
            return error
        kept = {key: value for key, value in step.items() if key != "secret"}
        kept["secret_sha256"] = hashed
        # The digest of the step is not computed again: the canonical
        # bytes of the step hold the hash of the password, so the digest
        # is the one the owner approved.
        step.clear()
        step.update(kept)
        changed = True
    if not changed:
        return None
    try:
        store.write_json(store.recipe_path(recipe_id), dict(record))
    except OSError:
        return error
    return None


class _Run:
    """One run of a recipe: its steps, what is armed and what is done.

    The steps go out through ``apply._apply_loaded``, which keeps them
    armed; the confirms and the aborts are the run's own requests and go
    to the domain controller of the domain.

    The run writes the state of a step before its call goes out: the
    flag of the apply of a step is set before the apply, and the flag of
    its confirm is set before the confirm.  A failure between the call
    and the line that records its answer therefore never leaves a step
    saying what it does not know, and the answer of the run follows from
    the states of the steps alone.
    """

    def __init__(
        self,
        device: str,
        recipe_id: str,
        record: Mapping[str, Any],
        approval: Mapping[str, Any],
        *,
        send: apply.Send | None,
        devices: Mapping[str, Any],
        sleep: Callable[[float], None],
        clock: Callable[[], float],
        poll_s: float,
        timeout_s: float,
        now: datetime,
        pdc: Any,
    ) -> None:
        self.device = device
        self.recipe_id = recipe_id
        self.record = record
        self.approval = approval
        self.send = send
        self.devices = devices
        self.sleep = sleep
        self.clock = clock
        self.poll_s = poll_s
        self.timeout_s = timeout_s
        self.now = now
        self.pdc = pdc
        #: The sender of the run's own requests.  The steps go out through
        #: the apply, which uses the sender it was given.
        self.sender = send if send is not None else transport.send
        #: The state of every step of the record.
        self.states: list[dict[str, Any]] = [
            {
                "step": index,
                "verb": str(step.get("verb")),
                "state": "not_applied",
                "code": None,
            }
            for index, step in enumerate(record["steps"])
        ]
        #: The conflicts of the undo of every step: a step whose undo left
        #: it changed stays as it is.
        self.conflicts: list[Any] = [None] * len(self.states)
        #: The state the domain controller holds for the undo of every step:
        #: ``undone`` when its own undo ran, ``undo_failed`` when it did
        #: not, and nothing when the run does not know.
        self.dc_state: list[Any] = [None] * len(self.states)
        #: Whether the undo of a step put the target back: the domain
        #: controller says so with ``restored``, and an undo that restored
        #: nothing is an undo that failed.
        self.restored: list[Any] = [None] * len(self.states)
        #: Whether this run confirmed a step: only the confirm of the step
        #: of this run, answered with ok, sets it.
        self.confirmed_by_run: list[bool] = [False] * len(self.states)
        #: Whether the apply of a step may have gone out: the flag is set
        #: before the apply of the step and is never cleared.
        self.sent: list[bool] = [False] * len(self.states)
        #: Whether the confirm of a step may have gone out: the flag is set
        #: before the confirm of the step is sent and is never cleared.
        self.confirm_tried: list[bool] = [False] * len(self.states)
        #: The message of the step that stopped the run.
        self.stop_message: str | None = None
        self.receipt_error: str | None = None
        self.token_error: str | None = None
        #: The text of a failure to take the password of the new account
        #: out of the record of the recipe.
        self.password_error: str | None = None

    # -- the steps -----------------------------------------------------

    def _send_step(self, target: Any, body: Mapping[str, Any]) -> dict[str, Any]:
        """One request of a step of the run.

        The password of a user-create leaves the record of the recipe the
        moment its apply goes out: the transaction is spent then, and
        nothing needs the password again.  A request that never left
        this host keeps it: nothing was sent.

        A request never carries the hash of the password.  It carries
        the password itself, or nothing at all.  A body that carries
        the hash is refused here, where the body is built.
        """
        if isinstance(body, Mapping) and "secret_sha256" in body:
            raise WriteError(PASSWORD_GONE)
        carries = isinstance(body, Mapping) and isinstance(body.get("secret"), str)
        try:
            answer = self.sender(target, body)
        except BaseException as exc:
            if carries and not apply._refused_before_send(exc):
                self._forget_the_password()
            raise
        if carries:
            self._forget_the_password()
        return answer

    def _forget_the_password(self) -> None:
        """The password of the new account leaves the record of the recipe.

        The step keeps every other field, and its digest is computed
        again: the digest of a step binds the hash of the password, and
        the record of the recipe is checked against itself.
        """
        if self.password_error is not None:
            return
        error = _drop_the_password(self.record, self.recipe_id, SECRET_ERROR_MESSAGE)
        if error is not None:
            self.password_error = error

    def _approval_of(self, index: int) -> dict[str, Any]:
        """The approval of one step: the window and the token."""
        entry = self.approval["steps"][index]
        return {
            "nbf": self.approval["nbf"],
            "exp": self.approval["exp"],
            "token": entry["token"],
        }

    def _state(self, index: int, state: str, code: Any = None) -> None:
        """The state of one step of the recipe."""
        self.states[index]["state"] = state
        self.states[index]["code"] = code

    def _receipt(self, index: int, fields: Mapping[str, Any]) -> None:
        """Update the receipt of one step of the recipe."""
        plan = self.record["steps"][index]
        error = _update_receipt(str(plan.get("plan_id")), fields)
        if error is not None and self.receipt_error is None:
            self.receipt_error = error

    def apply_steps(self, cutoff: float) -> str | None:
        """Apply every step of the recipe, in the order of the record.

        The answer is the message of the run when a step stopped it, and
        None when every step of the recipe is armed.

        The state of a step is written before its apply goes out: the
        step may be written on the domain controller, so it reads
        apply_unknown until the answer of the domain controller says what
        it holds.  An apply that raises leaves the step at apply_unknown:
        the cleanup puts it back, and the answer of the run names it.
        """
        for index, plan in enumerate(self.record["steps"]):
            self.sent[index] = True
            self._state(index, apply.STATE_APPLY_UNKNOWN)
            answer = apply._apply_loaded(
                str(plan.get("plan_id")),
                plan,
                self._approval_of(index),
                hold=True,
                deadline=cutoff,
                send=self._send_step,
                devices=self.devices,
                poll_s=self.poll_s,
                timeout_s=self.timeout_s,
                sleep=self.sleep,
                clock=self.clock,
                now=self.now,
            )
            state = str(answer.get("state"))
            code = answer.get("code")
            error = answer.get("receipt_error")
            if isinstance(error, str) and self.receipt_error is None:
                self.receipt_error = error
            # The answer of a step that undid itself says what its undo did:
            # the conflicts it left and the state the domain controller
            # holds for it.
            self.conflicts[index] = answer.get("conflicts")
            self.dc_state[index] = answer.get("dc_state")
            self.restored[index] = answer.get("restored")
            if state == apply.STATE_HELD:
                self._state(index, apply.STATE_HELD, "ok")
                if self.clock() > cutoff:
                    # The verify of this step ended past the cutoff: the
                    # run is over and the step is put back with the
                    # others.
                    self.stop_message = VERIFIED_PAST_CUTOFF_MESSAGE.format(
                        n=index + 1, total=len(self.states)
                    )
                    return self.stop_message
                continue
            self._state(index, state, code)
            self.stop_message = self._stopped_message(index, state, code)
            return self.stop_message
        return None

    def _stopped_message(self, index: int, state: str, code: Any) -> str:
        """The message of a run that a step stopped."""
        if code == "not_pdc":
            return PDC_MOVED_MESSAGE.format(
                n=index + 1, total=len(self.states)
            )
        if code == "past_cutoff":
            return PAST_CUTOFF_MESSAGE.format(
                n=index + 1, total=len(self.states)
            )
        return STOPPED_MESSAGE.format(
            n=index + 1, total=len(self.states), state=state
        )

    # -- the confirms --------------------------------------------------

    def confirm(self, last: float) -> str | None:
        """Confirm every armed step, in the order the steps were applied.

        The answer is the message of the run when a confirm stopped it,
        and None when every step of the recipe is confirmed.  A confirm
        that was not sent for time reads the record of the domain
        controller first: a record that reads confirmed says the confirm
        was recorded, and the step counts as confirmed.
        """
        for index in range(len(self.states)):
            plan = self.record["steps"][index]
            if self.clock() + float(transport.TIMEOUT_S) > last:
                # There is no time left for this confirm: the step is not
                # confirmed.
                record = self._record_of(plan)
                if isinstance(record, dict) and record.get("state") == "confirmed":
                    # The domain controller recorded the confirm: the
                    # change stays written.
                    self._confirmed(index)
                    continue
                self._state(index, "confirm_unknown", "past_cutoff")
                self.stop_message = CONFIRM_PAST_CUTOFF_MESSAGE.format(
                    n=index + 1, total=len(self.states)
                )
                return self.stop_message
            if self._confirm(index):
                continue
            self.stop_message = STOPPED_MESSAGE.format(
                n=index + 1,
                total=len(self.states),
                state=self.states[index]["state"],
            )
            return self.stop_message
        return None

    def _confirm(self, index: int) -> bool:
        """The confirm of one step: whether the step is confirmed.

        The state of the step is written before its confirm goes out, so
        a confirm that raises leaves the step at confirm_unknown: the
        record of the domain controller is read, and the run stops on the
        error of this host.
        """
        plan = self.record["steps"][index]
        self.confirm_tried[index] = True
        self._state(index, "confirm_unknown", None)
        try:
            answer = self._send(
                {
                    "v": 1,
                    "mode": "confirm",
                    "device": self.device,
                    "txid": plan["txid"],
                }
            )
        except Exception:
            # The sender of this host broke: the record of the domain
            # controller is the truth about the confirm, and the run
            # stops on the error.
            self._resolve_confirm(index, plan)
            raise
        if answer is not None and answer.get("code") == "ok":
            # The confirm of this run was answered with ok: this run
            # confirmed the step.
            self.confirmed_by_run[index] = True
            self._confirmed(index)
            return True
        code = answer.get("code") if isinstance(answer, dict) else None
        if self._resolve_confirm(index, plan):
            return True
        self._state(index, "confirm_unknown", code)
        return False

    def _resolve_confirm(self, index: int, plan: Mapping[str, Any]) -> bool:
        """What the domain controller holds about a confirm that was not answered with ok.

        A record that reads confirmed says the confirm was recorded: the
        change stays written and the step counts as confirmed.  Every
        other record, and a record that cannot be read, leave the step at
        confirm_unknown: the confirm may have been recorded, and the
        change may stay written.
        """
        record = self._record_of(plan)
        if isinstance(record, dict) and record.get("state") == "confirmed":
            # The domain controller recorded the confirm: the change stays
            # written.
            self._confirmed(index)
            return True
        return False

    def _record_of(self, plan: Mapping[str, Any]) -> dict[str, Any] | None:
        """The record of the domain controller about a step.

        A record that cannot be read is no record: a session that fails
        here is not an error of this host, it is a step Newton does not
        know about.
        """
        try:
            return apply._status_of(self.sender, self.pdc, plan)
        except Exception:
            return None

    def _confirmed(self, index: int) -> None:
        """One step is confirmed: it stays written."""
        self._state(index, "confirmed", "ok")
        self._receipt(index, {"state": "confirmed", "code": "ok"})

    # -- the aborts ----------------------------------------------------

    def _abort(self, index: int) -> None:
        """Put one step back.

        The call never raises: a step that cannot be put back keeps the
        state it has, and the answer of the run names it.

        The state of the step comes from the answer of the domain
        controller, or from its record: ``undone`` when the abort ran,
        ``undo_failed`` when its undo did not put the target back,
        ``confirmed`` when the confirm was recorded, and ``armed`` when
        the change is still armed there.  Any other word a record holds is
        not a state of the domain controller, so it is no evidence at all:
        the step keeps confirm_unknown when its confirm was tried, and
        reads abort_failed otherwise, so the change may stay written.

        An undo is clean only when the domain controller says it restored the
        target and listed no conflict: an answer that carries no list of
        conflicts says nothing, so the record of the domain controller is
        read then, and a record without a list of conflicts leaves the
        conflicts unknown.
        """
        plan = self.record["steps"][index]
        answer: dict[str, Any] | None = None
        try:
            answer = self._send(
                {
                    "v": 1,
                    "mode": "abort",
                    "device": self.device,
                    "txid": plan["txid"],
                }
            )
        except Exception:
            # The sender of this host broke: nothing says what the domain
            # controller holds.
            answer = None
        code = answer.get("code") if isinstance(answer, dict) else None
        if not isinstance(code, str):
            # A code that is not a word is no code at all.
            code = None
        conflicts: Any = None
        restored: Any = None
        if (
            answer is not None
            and code == "ok"
            and isinstance(answer.get("conflicts"), list)
        ):
            # The undo ran: the domain controller says what it restored and
            # what it left changed.  It records the step undone exactly when
            # it restored the target, so an undo that restored nothing is an
            # undo that failed.
            restored = answer.get("restored")
            conflicts = answer["conflicts"]
            state = "undone" if restored is True else "undo_failed"
            fields: dict[str, Any] = {
                "state": state,
                "code": "ok",
                "restored": restored,
                "conflicts": conflicts,
            }
        elif answer is None:
            # The connection failed: Newton does not know whether the undo
            # ran.  The step whose confirm was tried keeps confirm_unknown:
            # its confirm may have been recorded, and it is not put back
            # again.
            state = (
                "confirm_unknown" if self.confirm_tried[index] else "abort_failed"
            )
            fields = {"state": state, "code": "unavailable"}
        else:
            # The answer did not say the undo ran cleanly: the record of
            # the domain controller says what it holds.
            record = self._record_of(plan)
            held = record.get("state") if isinstance(record, dict) else None
            restored = record.get("restored") if isinstance(record, dict) else None
            if isinstance(held, str) and held in DC_RECORD_STATES:
                state = held
                if state == "undone" and restored is not True:
                    # The record says the step is undone but does not say
                    # that the undo restored the target: the undo did not
                    # put it back.
                    state = "undo_failed"
                listed = record.get("conflicts")
                conflicts = listed if isinstance(listed, list) else None
                fields = {
                    "state": state,
                    "code": code,
                    "restored": restored,
                    "conflicts": conflicts,
                }
            else:
                state = (
                    "confirm_unknown"
                    if self.confirm_tried[index]
                    else "abort_failed"
                )
                fields = {"state": state, "code": code}
        self.conflicts[index] = conflicts
        self.restored[index] = restored
        self._state(index, state, fields.get("code"))
        self._receipt(index, fields)

    # -- the cleanup ---------------------------------------------------

    def cleanup(self) -> None:
        """Put every step that may be written back, in reverse.

        The cleanup is the one undo of the run: every step whose apply
        may have gone out and whose state does not say that it leaves
        nothing changed is aborted, in the reverse order of the record.
        The call of an abort never raises: a step that cannot be put
        back keeps its state, and the answer of the run names it.
        """
        for index in reversed(range(len(self.states))):
            if not self._needs_abort(index):
                continue
            try:
                self._abort(index)
            except Exception:
                # The abort of the step failed on this host: the step
                # keeps what it knows, and the answer of the run names it.
                state = (
                    "confirm_unknown"
                    if self.confirm_tried[index]
                    else "abort_failed"
                )
                self._state(index, state, "error")
                self._receipt(index, {"state": state, "code": "error"})

    def _needs_abort(self, index: int) -> bool:
        """Whether the step may be written and has to be put back.

        A step that was never sent is not put back, a step the domain
        controller refused changed nothing, and a step the domain
        controller replayed belongs to an earlier apply: this run wrote
        nothing for it, so it is not put back and its receipt is left as
        it is.  A step that is known to leave nothing changed is not put
        back again, and neither is a step whose own undo already ran: a
        second abort would only overwrite what the domain controller said.
        """
        if not self.sent[index]:
            # The apply of the step never went out.
            return False
        state = str(self.states[index]["state"])
        if state == "confirmed":
            # The change stays written.
            return False
        if state in ("refused", "conflict"):
            # The domain controller refused the change: nothing was written.
            return False
        if state == apply.STATE_REPLAY:
            # The txid was spent by an earlier apply: this run wrote
            # nothing for the step, and the change of that apply is not
            # this run's to put back.
            return False
        if state in ("not_tested", "undone", "undo_failed"):
            # The undo of the step already ran.
            return False
        return not self._changed_nothing(index)

    # -- the run --------------------------------------------------------

    def _send(self, body: Mapping[str, Any]) -> dict[str, Any] | None:
        """One request of the run, or None when the session failed."""
        try:
            return self.sender(self.pdc, body)
        except apply.LINK_ERRORS:
            return None

    def outcome(self) -> str:
        """The outcome of the run: the states of the steps decide it.

        Every step confirmed is a confirmed run, and every one of those
        confirms is a confirm this run made: a step the domain controller
        holds confirmed from an earlier apply, or from a confirm this run
        did not make, is not a confirmed step of this run.  A run in which no
        step is confirmed and every step changed nothing is an aborted run,
        and every other run is a partial one: a step may stay written.
        """
        states = [str(one["state"]) for one in self.states]
        if all(state == "confirmed" for state in states) and all(
            self.confirmed_by_run
        ):
            return "confirmed"
        if all(self._changed_nothing(index) for index in range(len(states))):
            return "aborted"
        return "partial"

    def _changed_nothing(self, index: int) -> bool:
        """Whether the step is known to leave nothing changed."""
        state = str(self.states[index]["state"])
        verb = str(self.record["steps"][index].get("verb"))
        if verb == "unlock":
            # An unlock arms no undo: once it is written it stays written,
            # so an unlock that stops a run is a change unless it was
            # never sent or the domain controller refused it.
            return state in ("not_applied", "refused")
        if state in ("not_applied", "refused", "conflict"):
            # The step was never sent, or the domain controller refused it.
            return True
        if state == "not_tested":
            # The verify of the step failed and the step undid itself: it
            # changed nothing only when the undo ran, restored the target
            # and left no conflict.
            conflicts = self.conflicts[index]
            dc_state = self.dc_state[index]
            return (
                isinstance(conflicts, list)
                and not conflicts
                and dc_state in (None, "undone")
                and self.restored[index] is True
            )
        if state == apply.STATE_REPLAY:
            # The step was replayed: this run wrote nothing for it, but the
            # change of the earlier apply may be armed or confirmed on the
            # domain controller, so the run does not claim it changed
            # nothing.
            return False
        # The undo of the step ran and left nothing changed: only when the
        # domain controller said it restored the target and listed no
        # conflict.
        conflicts = self.conflicts[index]
        return (
            state == "undone"
            and isinstance(conflicts, list)
            and not conflicts
            and self.restored[index] is True
        )

    def stopped_text(self) -> str:
        """The answer to a run that stopped on an error of this host."""
        if self.outcome() == "aborted":
            # Every step is known to leave nothing changed.
            return STOPPED
        return STOPPED_PARTIAL

    def _reverse_list(self) -> list[dict[str, Any]]:
        """The reverse change the owner can plan for every step that stays
        written or may stay written."""
        return [
            {
                "step": index,
                "verb": str(self.record["steps"][index].get("verb")),
                "state": str(one["state"]),
                "reverse": _reverse_of(self.record["steps"][index]),
                **self._note_of(index),
            }
            for index, one in enumerate(self.states)
            # Every step not known to leave nothing changed: confirmed,
            # undo_failed, abort_failed, confirm_unknown, undone with
            # conflicts, and a stopping step that reads apply_unknown.
            if not self._changed_nothing(index)
        ]

    def _note_of(self, index: int) -> dict[str, str]:
        """The note of a step the domain controller holds confirmed while this
        run did not confirm it.

        The step is confirmed there: an earlier apply confirmed it, or the
        confirm of this run was not answered with ok.  This run does not
        claim it confirmed the step, so the answer says so.
        """
        if (
            str(self.states[index]["state"]) == "confirmed"
            and not self.confirmed_by_run[index]
        ):
            return {"note": CONFIRMED_ELSEWHERE_MESSAGE}
        return {}

    def _recipe_receipt(self, outcome: str, message: str | None) -> dict[str, Any]:
        """The receipt of the run: what it did with every step of it."""
        receipt: dict[str, Any] = {
            "v": 1,
            "recipe_id": self.recipe_id,
            "outcome": outcome,
            "steps": [
                {
                    "step": index,
                    "plan_id": str(step.get("plan_id")),
                    "verb": str(step.get("verb")),
                    "state": self.states[index]["state"],
                    "code": self.states[index]["code"],
                }
                for index, step in enumerate(self.record["steps"])
            ],
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }
        if message is not None:
            receipt["message"] = message
        if self.token_error is not None:
            # The approval of the recipe could not be deleted: its tokens
            # may still be on the disk, and the receipt says so.
            receipt["token_error"] = self.token_error
        return receipt

    def _write_recipe_receipt(
        self, receipt: Mapping[str, Any], *, keep_pending: bool
    ) -> None:
        """Write the receipt of the run on this host.

        The marker of the run is removed when the receipt is written: the
        receipt says what the run did.  A run that was interrupted keeps
        its marker: the recipe cannot run again until it is removed.
        """
        try:
            store.write_json(
                store.recipe_receipt_path(self.recipe_id), dict(receipt)
            )
        except OSError:
            # The receipt cannot be written: the marker of the run stays,
            # so the recipe cannot run again.
            if self.receipt_error is None:
                self.receipt_error = RECEIPT_ERROR_MESSAGE
        else:
            if not keep_pending:
                _remove_pending(self.recipe_id)

    def write_interrupted_receipt(self, error: str | None) -> None:
        """Write the receipt of a run that was interrupted.

        The receipt names the failure of the delete of the approval: the
        tokens of the approval may still be on the disk, so the owner
        deletes the file by hand.  The marker of the run stays: the recipe
        cannot run again until it is removed.

        A receipt of the run that is already final is not replaced: it says
        what the run did, and only the failure of the delete of the
        approval is added to it.
        """
        path = store.recipe_receipt_path(self.recipe_id)
        try:
            written = store.read_json(path) if path.exists() else None
        except (OSError, ValueError):
            written = None
        if isinstance(written, dict) and written.get("pending") is not True:
            # The receipt of the run is final: it says what the run did, so
            # the receipt of the interruption does not replace it.
            if error is None:
                return
            written["token_error"] = error
            try:
                store.write_json(path, written)
            except OSError:
                if self.receipt_error is None:
                    self.receipt_error = RECEIPT_ERROR_MESSAGE
            return
        receipt = self._recipe_receipt(self.outcome(), INTERRUPTED_MESSAGE)
        if error is not None:
            receipt["token_error"] = error
        self._write_recipe_receipt(receipt, keep_pending=True)

    def finish(self, outcome: str, message: str | None) -> dict[str, Any]:
        """Write the receipt of the run and answer the owner.

        The approval of the recipe is deleted whatever the outcome, so
        its tokens never stay on the disk.
        """
        self.token_error = _delete_approval(self.recipe_id)
        result: dict[str, Any] = {
            "result": "ok" if outcome == "confirmed" else "error",
            "recipe_id": self.recipe_id,
            "outcome": outcome,
            "steps": [dict(one) for one in self.states],
        }
        if message is not None:
            result["message"] = message
        if outcome == "partial":
            result["reverse"] = self._reverse_list()
        self._write_recipe_receipt(
            self._recipe_receipt(outcome, message), keep_pending=False
        )
        if self.token_error is not None:
            result["token_error"] = self.token_error
        if self.receipt_error is not None:
            result["receipt_error"] = self.receipt_error
        if self.password_error is not None:
            result["secret_error"] = self.password_error
        return result


def _is_a_stage_one(record: Mapping[str, Any]) -> bool:
    """Whether a record is the first stage of a recipe of two stages.

    A record of one stage holds no stage at all, and it is planned and
    approved as it always was.
    """
    return record.get("stage") == 1 and record.get("stages") == 2


def _plan_the_second_stage(
    record: Mapping[str, Any],
    device: str,
    *,
    send: apply.Send | None,
    devices: Mapping[str, Any],
) -> dict[str, Any]:
    """The second stage of an onboarding, planned after the first confirmed.

    The second stage is a record of its own: it has its own approval, its
    own pending marker, its own receipt and its own lock.  A stage 2
    that cannot be planned never changes the outcome of the stage 1: the
    account stays disabled, and the answer says how to plan the stage 2
    again.
    """
    parent_id = str(record.get("recipe_id"))
    try:
        planned = recipe.plan_stage_two(parent_id, send=send, devices=devices)
    except WriteError as exc:
        return {
            "result": "error",
            "stage": 2,
            "stages": 2,
            "parent": parent_id,
            "message": STAGE_TWO_FAILED.format(
                error=exc, device=device, parent=parent_id
            ),
            "error": str(exc),
            "plan_again": STAGE_TWO_AGAIN.format(device=device, parent=parent_id),
        }
    return {
        "result": "ok",
        "stage": 2,
        "stages": 2,
        "parent": parent_id,
        "recipe_id": planned["recipe_id"],
        "steps": planned["steps"],
        "risk": planned["risk"],
        "approve": planned["approve"],
    }


def apply_recipe(
    device: str,
    recipe_id: str,
    *,
    send: apply.Send | None = None,
    devices: Mapping[str, Any] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    now: datetime | None = None,
    poll_s: float = apply.POLL_S,
    timeout_s: float = apply.TIMEOUT_S,
) -> dict[str, Any]:
    """Apply every step of an approved recipe, in order, and confirm them.

    The device is the write entry that stands for the domain and the
    recipe id names the record of the recipe.  The recipe must be
    approved already: the approval comes from
    ``newton-approve ad-recipe <recipe_id>``, never from this server.

    Every step of the recipe goes out in the order of the record and
    stays armed until every step verified on every DC of the domain; the
    steps are then confirmed in the order they were applied.  A step that
    fails stops the run and puts the steps that were armed back, in
    reverse.  A confirm that is lost may leave the recipe half applied:
    the result says so, names the steps that stay written and the reverse
    change the owner can plan for them.

    One run of a recipe goes on at a time on this host, and the run holds
    the lock of every step it applies, so no step of it runs twice.  A
    recipe that already ran is refused.
    """
    if not isinstance(recipe_id, str) or store.PLAN_ID_RE.fullmatch(recipe_id) is None:
        raise WriteError(RECORD_INVALID)
    lock = _take_lock(recipe_id)
    step_locks: list[int] = []
    try:
        if _exists(store.recipe_pending_path(recipe_id)) or _exists(
            store.recipe_receipt_path(recipe_id)
        ):
            raise WriteError(ALREADY_RUN)
        record = _read_record(recipe_id)
        approval = _read_approval(recipe_id)
        _check_the_record(record, approval, device)
        _check_the_digests(record, approval)
        _check_the_passwords(record)
        inventory_devices = _plan.load_devices(devices)
        recipe._standing_device(inventory_devices, device)
        # The run talks to the domain controller the record pinned: that is
        # the DC that held the PDC role when the recipe was planned, and it
        # is not always the entry that stands for the domain.  A record
        # that pins no controller, one that pins a controller of another
        # domain, or one whose steps do not all pin the same controller is
        # refused: the run would go somewhere else than the plan did.
        pdc = _pdc_for(record, inventory_devices, device)
        moment = now if now is not None else datetime.now(timezone.utc)
        # The bound of the approval is read from the clock of this host when
        # the moment of the run is taken, and it counts the seconds of that
        # moment up: a moment that carries a fraction of a second leaves one
        # second less.
        start = clock()
        # The seconds of the run are the ones the window of the approval is
        # counted with, so the run bounds its sends with the same clock the
        # approval is counted with.
        now_seconds = int(moment.timestamp())
        _check_the_window(approval, now_seconds, len(record["steps"]))
        exp_cutoff = (
            start
            + (approval["exp"] - math.ceil(moment.timestamp()))
            - transport.TIMEOUT_S
        )
        step_locks = _take_step_locks(record)
        run: _Run | None = None
        interrupted = False
        started = False
        try:
            # No step of the recipe may have a receipt on this host: the run
            # is refused before anything is sent, before the marker of the
            # run is written, and the approval of the recipe is left as it
            # is.
            _check_no_step_receipt(record)
            # From this line on the marker of the run may be on the disk, so
            # the run may have started: the tokens of the approval never
            # outlive a run that may have started, whatever the outcome of it
            # is.  A marker that cannot be written deletes the approval too.
            started = True
            _write_pending(recipe_id, record, moment)
            run = _Run(
                device,
                recipe_id,
                record,
                approval,
                send=send,
                devices=inventory_devices,
                sleep=sleep,
                clock=clock,
                poll_s=poll_s,
                timeout_s=timeout_s,
                now=moment,
                pdc=pdc,
            )
            first_apply = clock()
            # The window of the run and the time the approval has left are
            # both bounds of the sends: no step goes out when its send
            # would land after the approval runs out.
            #
            # kiss: the run bounds the time of the domain controller by the
            # monotonic clock of this host; the drift between the clock of
            # this host and the clock of the controller is not measured, and
            # the undo_at of the controller is the backstop.  The bound of
            # the approval keeps one timeout for the preflight of a step
            # before its send.
            cutoff = min(
                first_apply
                + RECIPE_WINDOW_S
                - len(record["steps"]) * STEP_RESERVE_S,
                exp_cutoff,
            )
            message = run.apply_steps(cutoff)
            if message is None:
                # The confirms are bounded by the window of the run only: the
                # domain controller checks no expiry of the approval on a
                # confirm.
                message = run.confirm(
                    first_apply + RECIPE_WINDOW_S - CONFIRM_RESERVE_S
                )
            if message is not None:
                # The run stopped: every step that may be written is put
                # back, in reverse.
                run.cleanup()
            outcome = run.outcome()
            if outcome == "partial":
                # A step may stay written: the answer says so and names
                # the steps.
                message = PARTIAL_MESSAGE
            elif outcome == "confirmed":
                message = None
            else:
                # An aborted run says why it stopped: the message of the
                # step that stopped it.  Every one of those messages says
                # that the steps were put back, which is true only when
                # the run is aborted.
                message = run.stop_message
            result = run.finish(outcome, message)
            if outcome == "confirmed" and _is_a_stage_one(record):
                # The stage 1 is confirmed: the stage 2 is planned now, as
                # a record of its own.  A stage 2 that cannot be planned
                # never changes the outcome of the stage 1.
                result["next_stage"] = _plan_the_second_stage(
                    record, device, send=send, devices=inventory_devices
                )
            return result
        except Exception as exc:
            # The run stopped on an error of this host: the steps that may
            # be written are put back and the marker of the run is kept.
            if run is None:
                if isinstance(exc, WriteError):
                    # The run was refused before it began: nothing was sent
                    # and nothing is changed by it, so the refusal says why.
                    if started and _delete_approval(recipe_id) is not None:
                        # The approval is still on the disk: the refusal says
                        # so, so the owner deletes the file by hand.
                        raise WriteError(
                            str(exc) + APPROVAL_NOT_DELETED_SUFFIX
                        ) from None
                    raise
                # The run stopped on an error of this host before its first
                # step was sent: nothing was sent.  The marker of the run
                # stays only when it may be on the disk: an error before
                # the marker was written leaves no marker, and the approval
                # of the recipe is kept.
                # The answer is a fixed text: the error of this host is not
                # for the model.
                text = (
                    STOPPED_BEFORE_FIRST_STEP
                    if started
                    else STOPPED_BEFORE_THE_MARKER
                )
                if started and _delete_approval(recipe_id) is not None:
                    # The approval is still on the disk: the answer says so.
                    text += APPROVAL_NOT_DELETED_SUFFIX
                raise WriteError(text) from None
            try:
                run.cleanup()
            except BaseException:
                # The cleanup was interrupted: the receipt of the run says
                # the run was interrupted, and the interruption is not
                # hidden.
                interrupted = True
                raise
            text = run.stopped_text()
            if _delete_approval(recipe_id) is not None:
                # The approval is still on the disk: the answer says so.
                text += APPROVAL_NOT_DELETED_SUFFIX
            raise WriteError(text) from None
        except BaseException:
            # The run was interrupted: the steps that may be written are
            # put back and the interruption is not hidden.
            interrupted = True
            if run is not None:
                run.cleanup()
            raise
        finally:
            # The marker of the run is written, so the run may have sent
            # something: the tokens of the approval never stay on the disk
            # once the run is under way, whatever the outcome of it.
            if started:
                error = _delete_approval(recipe_id)
                if error is not None and interrupted:
                    # The approval is still on the disk and the run was
                    # interrupted: the receipt of the recipe says so, so the
                    # owner deletes the file by hand.
                    if run is not None:
                        run.token_error = error
                        run.write_interrupted_receipt(error)
                    else:
                        # The run was interrupted before it came to exist:
                        # the receipt of the recipe still says that the
                        # tokens of the approval may be on the disk.
                        _write_interrupted_receipt(recipe_id, error)

    finally:
        for held in step_locks:
            os.close(held)
        os.close(lock)


def recipe_status(
    device: str,
    recipe_id: str,
    *,
    send: apply.Send | None = None,
    devices: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Read where a recipe stands and what every step of it reads.

    The device is the write entry that stands for the domain and the
    recipe id names the record of the recipe.  The answer names the phase
    of the recipe: planned (it was planned and nothing else), approved (it
    was approved and never ran), running (a run of it is under way),
    finished (its run is over) or interrupted (a run of it was cut off).

    Every step of the recipe is named with the state the domain
    controller holds for it: the receipt of a step is a file the agent
    may write, so it never decides a state, and the status shows it as
    the receipt state of the step.  A step whose controller could not be
    read reads unknown, and the status says so: it names the step
    unread.  The steps that stay written or may stay written are named
    under reverse, with the change that would undo them.

    The record of the recipe is checked the way the run checks it, and
    the platform of the device is checked too: a recipe of a device that
    is not a Samba write entry is refused before anything is read of the
    domain controller.

    The status writes nothing: it reads the receipts of the steps, the
    marker of the run and the record of the domain controller, and it
    takes no lock.
    """
    if not isinstance(recipe_id, str) or store.PLAN_ID_RE.fullmatch(recipe_id) is None:
        raise WriteError(RECORD_INVALID)
    record = _read_record(recipe_id)
    if record.get("device") != device:
        raise WriteError(OTHER_DOMAIN)
    _check_the_steps(record, device)
    _check_the_step_digests(record)
    # The approval of the owner is still on the disk: the record must be
    # the record it was minted over, before anything is read of the
    # domain controller.
    _check_the_approval(record, device, recipe_id)
    inventory_devices = _plan.load_devices(devices)
    recipe._standing_device(inventory_devices, device)
    # The domain controller of the record: a controller that cannot be
    # resolved says nothing about the steps, so every one of them reads
    # unknown.
    pdc = _pdc_or_none(record, inventory_devices, device)
    sender = send if send is not None else transport.send
    steps = _dc_states(sender, pdc, record)
    receipts = _receipt_states(record)
    receipt = _read_recipe_receipt(recipe_id)
    phase = _phase_of(recipe_id)
    result: dict[str, Any] = {
        "result": "ok",
        "recipe_id": recipe_id,
        "phase": phase,
    }
    outcome = receipt.get("outcome") if receipt is not None else None
    if isinstance(outcome, str):
        result["outcome"] = outcome
    named: list[dict[str, Any]] = []
    for one, local in zip(steps, receipts):
        entry: dict[str, Any] = {
            "step": int(one["step"]),
            "verb": str(one["verb"]),
            "state": str(one["state"]),
            "dc_state": str(one["dc_state"]),
        }
        if local["receipt_state"] is not None:
            # The receipt of the step is shown, but it decides nothing.
            entry["receipt_state"] = str(local["receipt_state"])
        named.append(entry)
    result["steps"] = named
    stage = record.get("stage")
    if isinstance(stage, int) and not isinstance(stage, bool):
        result["stage"] = stage
    stages = record.get("stages")
    if isinstance(stages, int) and not isinstance(stages, bool):
        result["stages"] = stages
    child = _child_of(recipe_id)
    if child is not None:
        # The stage 2 of a recipe of two stages: the record of the child
        # and where it stands.
        child_id = str(child.get("recipe_id"))
        result["next_stage"] = {
            "recipe_id": child_id,
            "phase": _phase_of(child_id),
        }
    reverse = _reverse_entries(record, steps)
    if reverse:
        result["reverse"] = reverse
    if any(str(one["state"]) in ("armed", "unknown") for one in steps):
        # A step is still armed at the domain controller, or nothing says
        # what it holds for it: the answer names the deadline of the
        # controller, which puts it back.
        result["note"] = DC_DEADLINE_NOTE
    return result


def _abort_locked(
    device: str,
    recipe_id: str,
    record: Mapping[str, Any],
    *,
    send: apply.Send | None,
    devices: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """The abort of the recipe, with the lock of the recipe and the locks
    of its steps held.

    Every step of the record is read at the domain controller: the
    controller is the only truth about a step, and the receipt of a step
    is a file the agent may write.  Every step that the controller holds
    armed is put back, in the reverse order of the record: the abort of
    one step never stops the others.  Nothing is ever confirmed here.

    A recipe that the controller holds confirmed for every one of its
    steps is refused: the controller puts nothing back, so the owner
    plans the reverse changes of it.  The approval of the recipe is
    deleted on every path: no token of it stays on the disk.

    The approval of the owner is still on the disk: the record must be
    the record it was minted over, and a record that is not is refused
    before anything goes out and before the approval is deleted.
    """
    # The record is checked against the approval of the owner while the
    # approval is still on the disk: a record that is not the record the
    # owner approved is refused, and nothing of the disk is touched.
    _check_the_approval(record, device, recipe_id)
    sender = send if send is not None else transport.send
    inventory_devices: Mapping[str, Any] = _plan.load_devices(devices)
    # A recipe runs on the Samba write entry until a Windows live run
    # passes: the abort of a recipe of another platform is refused before
    # anything goes out, and the approval of the recipe is kept.
    recipe._standing_device(inventory_devices, device)
    # The domain controller of the record: a controller that cannot be
    # resolved says nothing about the steps, so every one of them reads
    # unknown and it may stay written.
    pdc = _pdc_or_none(record, inventory_devices, device)
    # The password of the new account leaves the record of the recipe,
    # whatever the state of its step is: the abort of a stage 1 that
    # never ran leaves no password on the disk.  The password leaves the
    # record BEFORE the approval of the recipe is deleted: an abort that
    # is cut off between the two leaves no password on the disk, and the
    # approval of the owner is still there.
    secret_error = _drop_the_password(
        record, recipe_id, SECRET_ERROR_ABORT_MESSAGE
    )
    # The record passed its checks, so the tokens of the approval never
    # stay on the disk, whatever the abort does with the steps.
    token_error = _delete_approval(recipe_id)
    steps = _dc_states(sender, pdc, record)
    run = _Run(
        device,
        recipe_id,
        record,
        {},
        send=sender,
        devices=inventory_devices,
        sleep=time.sleep,
        clock=time.monotonic,
        poll_s=apply.POLL_S,
        timeout_s=apply.TIMEOUT_S,
        now=datetime.now(timezone.utc),
        pdc=pdc,
    )
    # The receipt of the recipe records a failed delete of the approval:
    # its tokens may still be on the disk.
    run.token_error = token_error
    receipt_error: str | None = None
    if steps and all(one["state"] == "confirmed" for one in steps):
        # The domain controller holds every step of the recipe confirmed:
        # it puts nothing back, so the owner plans the reverse changes of
        # the recipe.
        for index, one in enumerate(steps):
            run._state(index, str(one["state"]), None)
            error = _write_step_receipt(
                record["steps"][index], {"state": str(one["state"]), "code": None}
            )
            if error is not None and receipt_error is None:
                receipt_error = error
        message = CONFIRMED_ABORT_MESSAGE
        result: dict[str, Any] = {
            "result": "error",
            "recipe_id": recipe_id,
            "outcome": "confirmed",
            "message": message,
            "reverse": _reverse_entries(record, steps),
            "steps": [
                {
                    "step": index,
                    "verb": str(run.states[index]["verb"]),
                    "state": str(run.states[index]["state"]),
                    "code": run.states[index]["code"],
                }
                for index in range(len(steps))
            ],
        }
        if token_error is not None:
            result["token_error"] = token_error
        if secret_error is not None:
            result["secret_error"] = secret_error
        run._write_recipe_receipt(
            run._recipe_receipt("confirmed", message), keep_pending=False
        )
        if receipt_error is not None:
            result["receipt_error"] = receipt_error
        return result
    for index in reversed(range(len(steps))):
        one = steps[index]
        if one["state"] == "armed":
            # The step is still armed at the domain controller: it is put
            # back, and the answer of the controller says what it did.
            state, code, word, fields = _abort_of_step(
                sender, pdc, record["steps"][index]
            )
            one["state"] = state
            one["dc_state"] = word
            one["code"] = code
        else:
            fields = {"state": str(one["state"]), "code": one.get("code")}
        if one["state"] != "unknown":
            # The receipt of the step carries the state it settled on, so a
            # later status that shows the receipt state agrees with it.  A
            # step that reads unknown (the controller could not be asked
            # about it) settled on nothing: its receipt is left as it is,
            # never overwritten with unknown.
            error = _write_step_receipt(record["steps"][index], fields)
            if error is not None and receipt_error is None:
                receipt_error = error
        run._state(index, str(one["state"]), one.get("code"))
    outcome = "aborted"
    if any(_may_stay_written(str(step["state"]), step.get("dc_state")) for step in steps):
        # A step stays written or may stay written: the answer says so and
        # names the steps.
        outcome = "partial"
    message = PARTIAL_MESSAGE if outcome == "partial" else None
    result = {
        "result": "ok" if outcome == "aborted" else "error",
        "recipe_id": recipe_id,
        "outcome": outcome,
        "steps": [
            {
                "step": index,
                "verb": str(run.states[index]["verb"]),
                "state": str(run.states[index]["state"]),
                "code": run.states[index]["code"],
            }
            for index in range(len(steps))
        ],
    }
    if message is not None:
        result["message"] = message
    if outcome == "partial":
        result["reverse"] = _reverse_entries(record, steps)
    if _names_the_deadline(steps):
        # Not every step of the recipe was put back: the answer names the
        # deadline of the domain controller, which puts back whatever is
        # still armed there.
        result["note"] = DC_DEADLINE_NOTE
    if token_error is not None:
        result["token_error"] = token_error
    if secret_error is not None:
        result["secret_error"] = secret_error
    run._write_recipe_receipt(run._recipe_receipt(outcome, message), keep_pending=False)
    if run.receipt_error is not None:
        result["receipt_error"] = run.receipt_error
    elif receipt_error is not None:
        result["receipt_error"] = receipt_error
    return result


def _abort_with_locks(
    device: str,
    recipe_id: str,
    *,
    send: apply.Send | None,
    devices: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """The abort of the recipe, with the lock of the recipe and the locks
    of every step of it held, as the run of the recipe holds them.

    The record of the recipe is checked the way the run checks it, before
    anything goes out: a record that fails a check is refused and the
    approval of the recipe is left as it is.
    """
    lock = _take_lock(recipe_id)
    step_locks: list[int] = []
    try:
        record = _read_record(recipe_id)
        if record.get("device") != device:
            raise WriteError(OTHER_DOMAIN)
        _check_the_steps(record, device)
        _check_the_step_digests(record)
        step_locks = _take_step_locks(record)
        return _abort_locked(
            device, recipe_id, record, send=send, devices=devices
        )
    finally:
        for held in step_locks:
            os.close(held)
        os.close(lock)


def abort_recipe(
    device: str,
    recipe_id: str,
    *,
    send: apply.Send | None = None,
    devices: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Put the steps of a recipe that are still armed back, in reverse.

    The device is the write entry that stands for the domain and the
    recipe id names the record of the recipe.  Every step of the recipe
    is read at the domain controller, and every step the controller holds
    armed is put back, in the reverse order of the record; the abort of
    one step never stops the others.  Nothing is ever confirmed here.

    A recipe that the domain controller holds confirmed for every one of
    its steps is refused: the controller puts nothing back, so the answer
    names the reverse changes the owner can plan for it.  A recipe that
    never ran is cancelled: its approval is deleted and the receipt of
    the recipe says so, so it can never be applied later.

    The approval of the recipe is deleted on every path, so no token of
    it stays on the disk.  The record of the recipe is checked the way
    the run checks it, before anything goes out: a record that fails a
    check is refused and its approval is left as it is.

    One abort of a recipe goes on at a time on this host, and the abort
    holds the lock of every step of the recipe, as the run of the recipe
    does.
    """
    if not isinstance(recipe_id, str) or store.PLAN_ID_RE.fullmatch(recipe_id) is None:
        raise WriteError(RECORD_INVALID)
    return _abort_with_locks(device, recipe_id, send=send, devices=devices)


def recover_interrupted_recipes(
    *,
    send: apply.Send | None = None,
    devices: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Abort every recipe whose run was cut off.

    A run is never resumed: at the start of the server every recipe that
    holds the marker of a run is aborted, the steps that the domain
    controller holds armed are put back and the approval of the recipe is
    deleted, so no token of it stays on the disk.  A recipe whose lock is
    held is left alone: a live run of it owns the recipe.  A recipe with
    no marker is left alone too: its approval stays valid until it runs
    out.

    The record of the recipe is checked the way the run checks it, and
    the recipe is recovered on the device of its own record.  A record
    that fails a check is reported with the fixed text and left alone:
    its approval and its marker stay as they are.

    The call never raises: a failure is a fixed text in the list it
    returns, and the other recipes are still recovered.
    """
    results: list[dict[str, Any]] = []
    try:
        markers = sorted(store.recipes_state_dir().glob("*.pending.json"))
    except OSError:
        return [{"result": "error", "message": RECOVERY_ERROR_MESSAGE}]
    for marker in markers:
        recipe_id = marker.name[: -len(".pending.json")]
        if store.PLAN_ID_RE.fullmatch(recipe_id) is None:
            results.append(
                {
                    "result": "error",
                    "recipe_id": recipe_id,
                    "message": RECOVERY_ERROR_MESSAGE,
                }
            )
            continue
        try:
            lock = _take_lock(recipe_id)
        except WriteError as exc:
            if str(exc) == BUSY:
                # A run of this recipe is under way: it owns the recipe.
                continue
            results.append(
                {
                    "result": "error",
                    "recipe_id": recipe_id,
                    "message": RECOVERY_ERROR_MESSAGE,
                }
            )
            continue
        step_locks: list[int] = []
        try:
            record = _read_record(recipe_id)
            # The recipe is recovered on the device of its own record.
            device = str(record["device"])
            _check_the_steps(record, device)
            _check_the_step_digests(record)
            step_locks = _take_step_locks(record)
            aborted = _abort_locked(
                device,
                recipe_id,
                record,
                send=send,
                devices=devices,
            )
            token_error = aborted.get("token_error")
            if aborted.get("outcome") == "aborted" and not isinstance(
                token_error, str
            ):
                entry: dict[str, Any] = {
                    "result": "ok",
                    "recipe_id": recipe_id,
                    "outcome": "aborted",
                }
            else:
                entry = {
                    "result": "error",
                    "recipe_id": recipe_id,
                    "outcome": aborted.get("outcome"),
                    "message": RECOVERY_ERROR_MESSAGE,
                }
            note = aborted.get("note")
            if isinstance(note, str):
                # Not every step of the recipe was put back: the answer
                # names the deadline of the domain controller, which puts
                # back whatever is still armed there.
                entry["note"] = note
            secret_error = aborted.get("secret_error")
            if isinstance(secret_error, str):
                # The record of the recipe could not be rewritten without
                # the password of the new account: it is still on the disk.
                entry["secret_error"] = secret_error
            if isinstance(token_error, str):
                # The approval of the recipe could not be deleted: its
                # tokens may still be on the disk, so the recovery is an
                # error that names it.
                entry["token_error"] = token_error
            results.append(entry)
        except WriteError:
            # The record of the recipe fails a check: the recipe is left
            # alone and the answer is the fixed text.
            results.append(
                {
                    "result": "error",
                    "recipe_id": recipe_id,
                    "message": RECOVERY_ERROR_MESSAGE,
                }
            )
        except Exception:
            results.append(
                {
                    "result": "error",
                    "recipe_id": recipe_id,
                    "message": RECOVERY_ERROR_MESSAGE,
                }
            )
        finally:
            for held in step_locks:
                os.close(held)
            os.close(lock)
    return results
