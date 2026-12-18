"""The AD recipe approvals: the two-stage recipe, the one-sitting recipe, their texts, binds and used markers.

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ad_change import _ad_high_reasons, _ask_ad_passphrase, _print_ad_password, _print_ad_plan
from .base import DEVICE_NAME_RE, PLAN_ID_RE, state_dir
from .terminal import (
    _confirm_typed,
    _flush_the_typed_ahead,
    _forbid_the_core_dump,
    _KeyBuffer,
    _read_the_typed_line,
    _sanitize_terminal_value,
)


#: The refusal of a recipe that was already applied, or whose apply is
#: under way.  A run that was refused before its send keeps its record,
#: and the password of a stage 1 in it, until the recipe is aborted: the
#: text says to abort it.
RECIPE_APPLIED = (
    "this recipe was already applied, or an apply of it is under way; "
    "abort it with newton_ad_abort_recipe, or plan it again"
)


#: The refusal of a stage 1 or of a recipe of one stage whose lock is
#: held: a run or an abort of the recipe is under way on this host.
RECIPE_BUSY = (
    "a run or an abort of this recipe is under way; try again when it is over"
)


#: The refusal of a record that is not one Newton wrote.
RECIPE_INVALID = "recipe record not found or invalid"


#: The refusal of a record whose recipe file cannot be loaded.
RECIPE_FILE_MISSING = (
    "the recipe file of this record cannot be loaded; plan it again"
)


#: The refusal of a record whose recipe file changed since it was planned.
RECIPE_FILE_CHANGED = (
    "the recipe file changed since this record was planned; plan it again"
)


#: The refusal of a stage 2 whose parent is not on record.
STAGE_TWO_PARENT_MISSING = (
    "the parent recipe of this stage 2 is not on record"
)


#: The refusal of a stage 2 whose parent is not a stage 1 of the same
#: recipe.
STAGE_TWO_PARENT_INVALID = (
    "the parent recipe of this stage 2 is not a stage 1 of the same recipe"
)


#: The refusal of a stage 2 whose parent is on another device.
STAGE_TWO_DEVICE = "the parent recipe of this stage 2 is on another device"


#: The refusal of a stage 2 whose values are not the values of its
#: parent.
STAGE_TWO_VALUES = (
    "the values of this stage 2 are not the values of its parent"
)


#: The refusal of a stage 2 whose steps do not aim at one account.
STAGE_TWO_ACCOUNT = "the steps of this stage 2 do not aim at one account"


#: The note of the screen of stage 1: the second approval follows.
STAGE_ONE_NOTE = (
    "This stage 1 creates the account disabled. Its groups and its enable "
    "are a second approval, planned after the domain controller confirms "
    "this one."
)


#: The warning of the screen of stage 2.
STAGE_TWO_WARNING = (
    "This stage 2 enables the account with the password that was shown at "
    "stage 1."
)


#: The refusal of a stage 2 whose stage 1 was not approved with the
#: values the stage 2 asks for.  The bind file of the stage 1 says what
#: the owner approved, and the agent cannot write it.
STAGE_TWO_NOT_BOUND = (
    "the stage 1 of this recipe was not approved with these values on this "
    "device; approval not created"
)


#: The refusal of a stage 2 whose parent already has a stage 2 that is
#: more than planned: one stage 2 of a parent at a time.
STAGE_TWO_ALREADY = (
    "a stage 2 of this recipe is already approved, running or finished"
)


#: The refusal of a stage 2 whose domain controller login is not on
#: record.  The login comes from the config of the owner and never from
#: the inventory, which the agent may write.
STAGE_TWO_NO_DC_LOGIN = (
    "the owner config ad-approve.toml names no login for this domain "
    "controller: add a [domains.<device>] table to it; approval not created"
)


#: The refusal of a stage 2 whose domain controller does not hold the
#: transaction of stage 1 confirmed.
STAGE_TWO_NOT_CONFIRMED = (
    "the domain controller does not hold the account of stage 1 confirmed; "
    "approval not created"
)


#: The refusal of a stage 2 whose domain controller did not answer.  A
#: controller that did not answer is not one that confirmed.
STAGE_TWO_DC_SILENT = (
    "the domain controller did not answer about the account of stage 1; "
    "approval not created"
)


#: The refusal of a stage 2 whose account is not the account of stage 1:
#: the controller holds another account, or it is not disabled as stage 1
#: left it.
STAGE_TWO_ACCOUNT_CHANGED = (
    "the account of stage 1 is not the account this stage 2 aims at; "
    "approval not created"
)


#: The refusal of a stage 2 whose stage 1 was approved more than seven
#: days ago: the bind of stage 1 is over.
STAGE_TWO_EXPIRED = (
    "the stage 1 approval of this recipe is older than seven days; plan the "
    "onboarding again; approval not created"
)


#: The refusal of a stage 2 whose groups are not the groups the owner was
#: shown at stage 1.
STAGE_TWO_GROUPS = "the groups of this stage 2 are not the groups of stage 1"


#: The refusal of a stage 2 that runs on another device than stage 1.
STAGE_TWO_CHILD_DEVICE = "this stage 2 is on another device than stage 1"


#: The refusal of a stage 2 that holds a step which is neither a group of
#: the account nor its enable.
STAGE_TWO_STEPS = (
    "the steps of this stage 2 are not the groups of the account and its "
    "enable"
)


#: How long the approval of stage 1 binds stage 2: seven days.  The
#: time of the approval is in the bind file and in the mac of the owner,
#: so the agent cannot move it.
STAGE_TWO_BIND_S = 7 * 86400


#: The refusal of a stage 1 whose domain controller login is not on
#: record.  The login comes from the config of the owner and never from
#: the inventory, which the agent may write: the stage 1 asks the
#: controller that its transaction is new, and it needs the login of the
#: owner for that.
STAGE_ONE_NO_DC_LOGIN = (
    "the owner config ad-approve.toml names no login for this domain "
    "controller: add a [domains.<device>] table to it; approval not created"
)


#: The refusal of a stage 1 whose transaction the domain controller
#: already knows.  The controller holds the record of every transaction
#: that was applied on it: a transaction it knows is not a new one, and
#: the plan of this onboarding is refused.
STAGE_ONE_TXID_USED = (
    "the transaction of this plan is already known to the domain controller; "
    "plan the onboarding again; approval not created"
)


#: The refusal of a stage 1 whose domain controller did not answer.  A
#: controller that did not answer is not one that said the transaction is
#: new.
STAGE_ONE_DC_SILENT = (
    "the domain controller did not answer about the transaction of this plan; "
    "approval not created"
)


#: The refusal of a stage 2 whose parent already had a stage 2 that was
#: approved.  The marker of the parent says so, and it is a file of the
#: owner: one stage 2 of a parent, once.
STAGE_TWO_USED = (
    "a stage 2 of this onboarding was already approved; plan the onboarding "
    "again; approval not created"
)


#: The refusal of a stage 2 whose lock is held: another approval of it or
#: a run of it is under way on this host.  The lock of the child is the
#: one the run of a recipe takes.
STAGE_TWO_BUSY = (
    "another approval or a run of this stage 2 is going on this host; "
    "approval not created"
)


#: The refusal of a stage 2 that was planned again while the owner was
#: approving it: the screen of the owner is of a child that is not there
#: any more.
STAGE_TWO_REPLANNED = (
    "the stage 2 was planned again while you approved it; approve the new one"
)


#: The refusal of a stage 2 whose marker could not be written on this
#: host.  The marker is the only thing that says that a stage 2 of a
#: parent was already approved: without it the approval is not created.
STAGE_TWO_MARKER = (
    "the marker of this stage 2 could not be written on this host, so the "
    "approval was not created"
)


#: The name of the directory of the markers of the stage 2s that were
#: approved.  It sits beside the approve config of the owner.
USED_MARKERS_DIR = "ad-approve.used"


#: The refusal of a record that is not the stage 1 of the onboarding
#: recipe: the one-sitting approval is for that record and no other.
ONE_SITTING_RECORD = (
    "the one-sitting approval is only for the stage 1 of the onboarding recipe"
)


#: The warning of the screen of stage 2 in one sitting: the account is
#: enabled now, with the password that was just shown.
ONE_SITTING_WARNING = (
    "This stage 2 enables the account NOW, with the password that was just "
    "shown at stage 1."
)


#: How long the one-sitting approval waits for the stage 2.
ONE_SITTING_WAIT_S = 900


#: How long the one-sitting approval waits between two polls.
ONE_SITTING_POLL_S = 10


#: How long the typed line of stage 2 is asked for.
ONE_SITTING_PROMPT_S = 120


#: The text of the end of the wait of the one-sitting approval: stage 2
#: is the normal second approval.
ONE_SITTING_WAIT_TEXT = (
    "Stage 2 was not ready in 15 minutes. It is the normal second approval: "
    "run newton-approve ad-recipe <child> with the id of the stage 2 record "
    "when the plan of the stage 2 is there."
)


#: The text of the end of the prompt of stage 2: stage 2 is the normal
#: second approval.
ONE_SITTING_PROMPT_TEXT = (
    "The stage 2 was not approved in two minutes. It is the normal second "
    "approval: run newton-approve ad-recipe <child> with the id of the stage "
    "2 record."
)


#: The refusal of a record whose stage does not match its steps: a
#: record that creates an account is a stage 1 of a recipe of two
#: stages, and a record of stage 2 is a record of a recipe of two
#: stages.
STAGE_INVALID = (
    "the stage of this recipe record does not match the steps of the "
    "recipe; plan it again"
)


#: The answer of an approval whose bind file could not be written on
#: this host: the approval is not created.
BIND_ERROR = (
    "the bind file of this recipe could not be written on this host, so "
    "the approval was not created"
)


def _recipe_record(recipe_id: str) -> tuple[dict[str, Any] | None, str]:
    """The record of one recipe, checked.

    The record is Newton's own file, but the agent may write it, so
    every field of it is checked before anything is shown or signed: the
    id, the device, the number of steps and every step of it.  A step
    that names another recipe, another device, another index or another
    window is refused, and so is a step whose plan id or transaction id
    is not its own.

    Every step of a record is pinned to one domain controller: the
    record names it, and a step of another controller is refused.
    """
    from ..ad.write.recipe import RECIPE_WINDOW_S

    path = state_dir() / "ad-recipes" / f"{recipe_id}.json"
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError, RecursionError):
        return None, RECIPE_INVALID
    if not isinstance(record, dict) or record.get("recipe_id") != recipe_id:
        return None, RECIPE_INVALID
    device = record.get("device")
    if not isinstance(device, str) or DEVICE_NAME_RE.fullmatch(device) is None:
        return None, RECIPE_INVALID
    pdc = record.get("pdc")
    if not isinstance(pdc, str) or not pdc:
        return None, RECIPE_INVALID
    steps = record.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 7:
        return None, RECIPE_INVALID
    plan_ids: set[str] = set()
    txids: set[str] = set()
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            return None, RECIPE_INVALID
        if step.get("recipe_id") != recipe_id:
            return None, RECIPE_INVALID
        if step.get("device") != device:
            return None, RECIPE_INVALID
        if type(step.get("step")) is not int or step.get("step") != index:
            # False is an int in Python, and False is the index of the
            # first step: the type is checked, not only the value.
            return None, RECIPE_INVALID
        if step.get("pdc") != pdc:
            return None, RECIPE_INVALID
        window = step.get("window")
        if type(window) is not int or window != RECIPE_WINDOW_S:
            # A float of the window is not the window, and the type is
            # checked, not only the value.
            return None, RECIPE_INVALID
        plan_id = step.get("plan_id")
        txid = step.get("txid")
        if not isinstance(plan_id, str) or PLAN_ID_RE.fullmatch(plan_id) is None:
            return None, RECIPE_INVALID
        if not isinstance(txid, str) or PLAN_ID_RE.fullmatch(txid) is None:
            return None, RECIPE_INVALID
        if plan_id in plan_ids or txid in txids:
            return None, RECIPE_INVALID
        plan_ids.add(plan_id)
        txids.add(txid)
    return record, ""


def _binds_the_values(step: Mapping[str, Any], planned: Mapping[str, Any]) -> bool:
    """True when the step targets what the recipe's values say.

    The record is a file the agent may write, so the target of a step
    and the after-image of a move are checked against the values the
    recipe resolves to: a step that disables another account, that takes
    another member out of another group or that moves the account to
    another OU is not the step the owner was shown.

    The fields that are checked are the ones the digest of the step
    binds, so a target that names another object changes the bytes the
    token is minted over.
    """
    target = step.get("target")
    if not isinstance(target, dict):
        return False
    verb = planned["verb"]
    names = planned["names"]
    value = planned.get("value")
    if verb in ("member-add", "member-remove"):
        if len(names) != 2:
            return False
        if target.get("group_sam") != names[0]:
            return False
        if target.get("member_sam") != names[1]:
            return False
    elif verb == "user-create":
        if target.get("sam") != names[0]:
            return False
        if target.get("parent_guid") != value:
            return False
    else:
        if target.get("sam") != names[0]:
            return False
    if verb == "move":
        after = step.get("after")
        if not isinstance(after, dict):
            return False
        if after.get("parent") != value:
            return False
    return True


def _shipped_recipe(
    record: Mapping[str, Any], *, values: Mapping[str, Any] | None = None
) -> tuple[dict[str, Any] | None, str]:
    """The recipe file the record came from, checked against the record.

    The record is a file the agent may write, so the screen never shows
    what the record says: the file is loaded from the recipes directory
    of the profiles, and the name, the version and the sha256 of the
    record must be the ones of the file.  The values of the record are
    resolved against the file again, and the steps of the record must be
    the steps the file gives, in the order the file gives them.

    A step of the record must also target what the values of the recipe
    say: the account of the ``user`` param, the group and the member of
    a member-remove and the delegated OU of a move.  A step that names
    another object is not the step of the recipe, and it is refused
    before anything is shown.

    A record of two stages holds the steps of its own stage only: the
    steps of stage 1 are the steps of the file's stage 1, and the steps
    of stage 2 are the steps of the file's stage 2.  The ``values`` are
    the values the steps are resolved with: the values of the parent of
    a stage 2.

    The delegated OUs of the resolve are the values of the record: the
    membership of the delegated OUs of the write entry was checked when
    the recipe was planned, and only the shape of the values and the
    list of the steps are checked here.
    """
    from ..ad import recipes as _recipes

    shown = record.get("recipe")
    if not isinstance(shown, dict):
        return None, RECIPE_INVALID
    name = shown.get("name")
    if not isinstance(name, str):
        return None, RECIPE_INVALID
    try:
        loaded = _recipes.load_recipe(name)
    except _recipes.RecipeError:
        return None, RECIPE_FILE_MISSING
    version = shown.get("version")
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or version != loaded["version"]
        or shown.get("sha256") != loaded["sha256"]
    ):
        return None, RECIPE_FILE_CHANGED
    record_values = record.get("values")
    if not isinstance(record_values, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in record_values.items()
    ):
        return None, RECIPE_INVALID
    used = record_values if values is None else values
    if not isinstance(used, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in used.items()
    ):
        return None, RECIPE_INVALID
    delegated = tuple(
        used[param]
        for param, spec in loaded["params"].items()
        if spec["kind"] == "ou" and param in used
    )
    stage = record.get("stage")
    try:
        if stage is None:
            resolved = _recipes.resolve(loaded, used, delegated)
        else:
            resolved = _recipes.resolve_stage(loaded, stage, used, delegated)
    except (_recipes.RecipeError, KeyError):
        return None, RECIPE_INVALID
    steps = record.get("steps")
    if not isinstance(steps, list) or len(steps) != len(resolved):
        return None, RECIPE_INVALID
    for step, planned in zip(steps, resolved):
        if not isinstance(step, dict) or step.get("verb") != planned["verb"]:
            return None, RECIPE_INVALID
        if not _binds_the_values(step, planned):
            return None, RECIPE_INVALID
    return loaded, ""


def _stage_two_parent(record: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """The parent of a stage-2 record, checked.

    The parent must be on record, a stage 1 of the same recipe, on the
    same device, and its values must be the values of the child: the
    child holds the groups of the account of the parent, and nothing
    else.

    The parent is a file the agent may write, so nothing of it is
    trusted: it is compared with the file of the recipe and with the
    child, never with a digest or a text of either record.
    """
    parent_id = record.get("parent")
    if not isinstance(parent_id, str) or PLAN_ID_RE.fullmatch(parent_id) is None:
        return None, STAGE_TWO_PARENT_MISSING
    parent, refusal = _recipe_record(parent_id)
    if parent is None:
        return None, STAGE_TWO_PARENT_MISSING
    if parent.get("stage") != 1 or parent.get("stages") != 2:
        return None, STAGE_TWO_PARENT_INVALID
    shown = record.get("recipe")
    parent_shown = parent.get("recipe")
    if (
        not isinstance(shown, dict)
        or not isinstance(parent_shown, dict)
        or shown.get("name") != parent_shown.get("name")
    ):
        return None, STAGE_TWO_PARENT_INVALID
    if parent.get("device") != record.get("device"):
        return None, STAGE_TWO_DEVICE
    if parent.get("values") != record.get("values"):
        return None, STAGE_TWO_VALUES
    return parent, ""


def _stage_two_account(record: Mapping[str, Any], parent: Mapping[str, Any]) -> str:
    """Every step of a stage 2 aims at the account of its parent.

    The guid and the sid of the account are the ones the child holds:
    every step of the child must aim at them, and at the name of the
    account of the parent.  A step that aims at another account is not
    a step of this stage 2.
    """
    account = record.get("account")
    if not isinstance(account, dict):
        return STAGE_TWO_ACCOUNT
    guid = account.get("guid")
    sid = account.get("sid")
    if not isinstance(guid, str) or not isinstance(sid, str):
        return STAGE_TWO_ACCOUNT
    values = parent.get("values")
    sam = values.get("user") if isinstance(values, dict) else None
    if not isinstance(sam, str):
        return STAGE_TWO_ACCOUNT
    steps = record.get("steps")
    if not isinstance(steps, list) or not steps:
        return STAGE_TWO_ACCOUNT
    for step in steps:
        if not isinstance(step, dict):
            return STAGE_TWO_ACCOUNT
        target = step.get("target")
        if not isinstance(target, dict):
            return STAGE_TWO_ACCOUNT
        if step.get("verb") in ("member-add", "member-remove"):
            step_guid = target.get("member_guid")
            step_sid = target.get("member_sid")
            step_sam = target.get("member_sam")
        else:
            step_guid = target.get("guid")
            step_sid = target.get("sid")
            step_sam = target.get("sam")
        if step_guid != guid or step_sid != sid or step_sam != sam:
            return STAGE_TWO_ACCOUNT
    return ""


def _stage_one_of(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """The step of stage 1 that creates the account, when it has one.

    A stage 1 of the onboarding holds exactly one: the step that creates
    the account.  Its digest binds the name of the account and the OU it
    is created in, and its plan id names the step in the bind file.
    """
    steps = record.get("steps")
    if not isinstance(steps, list):
        return None
    for step in steps:
        if isinstance(step, dict) and step.get("verb") == "user-create":
            return step
    return None


def _the_groups_of_stage_one(
    record: Mapping[str, Any], loaded: Mapping[str, Any]
) -> list[str]:
    """The groups the owner is shown at stage 1, in the order of the file.

    The names of the params come from the file of the recipe and the
    values from the record: the screen shows what the approval binds,
    and the stage 2 of the one-sitting approval is compared with exactly
    these groups.
    """
    values = record.get("values")
    if not isinstance(values, dict):
        return []
    params = loaded.get("params")
    if not isinstance(params, dict):
        return []
    groups: list[str] = []
    for name, spec in params.items():
        if not isinstance(spec, dict) or spec.get("kind") != "group":
            continue
        value = values.get(name)
        if isinstance(value, str) and value:
            groups.append(value)
    return groups


def _print_the_bound_values(
    record: Mapping[str, Any], loaded: Mapping[str, Any]
) -> None:
    """The values the owner binds at stage 1, shown before the typed line.

    The stage 2 of an onboarding adds the account to its groups and
    enables it: the owner sees at stage 1 what the stage 2 may do, and
    the approval of stage 1 binds exactly these values.

    The names of the params come from the file of the recipe and the
    values from the record: the screen shows what the approval binds.
    Every value is sanitised like every other value of a screen.
    """
    values = record.get("values")
    if not isinstance(values, dict):
        return
    sam = values.get("user")
    if not isinstance(sam, str) or not sam:
        return
    params = loaded.get("params")
    if not isinstance(params, dict):
        return
    groups = _the_groups_of_stage_one(record, loaded)
    ou = ""
    for name, spec in params.items():
        if not isinstance(spec, dict):
            continue
        value = values.get(name)
        if not isinstance(value, str) or not value:
            continue
        if spec.get("kind") == "ou" and not ou:
            ou = value
    if groups:
        names = ", ".join(_sanitize_terminal_value(one) for one in groups)
        print(
            f"Stage 2 will add {_sanitize_terminal_value(sam)} to: {names} "
            "and enable it"
        )
    else:
        print(f"Stage 2 will enable {_sanitize_terminal_value(sam)}")
    if ou:
        print(f"OU of the account: {_sanitize_terminal_value(ou)}")


def _the_password_is_there(record: Mapping[str, Any]) -> str:
    """The password of the new account is in the record, checked.

    The owner is shown the password of the new account once, at the
    first approval of the stage 1: a record that holds the hash of the
    password, or no password at all, is a record the agent wrote, and it
    is refused before anything is written.

    The answer is the text of a refusal, and it is empty when the record
    holds the password of the new account.
    """
    from ..ad.write.recipe_apply import PASSWORD_GONE

    step = _stage_one_of(record)
    if step is None:
        return PASSWORD_GONE
    if "secret_sha256" in step:
        return PASSWORD_GONE
    step_secret = step.get("secret")
    if not isinstance(step_secret, str) or not step_secret:
        return PASSWORD_GONE
    return ""


def _write_the_bind(
    record: Mapping[str, Any], k_hex: str, approved_at: int
) -> tuple[dict[str, Any] | None, str]:
    """The bind file of a stage 1: what the owner approved binds.

    The file holds the recipe, the device, the plan id and the
    transaction of the step that creates the account, the time of the
    approval, and the mac of the owner's key over them and the values of
    the recipe.  The agent cannot write it: it would need the key of the
    owner.

    The transaction of the step is in the file and in the mac: it is the
    field the domain controller is asked about, and the agent may write
    it in the record of the recipe.

    The time of the approval is in the file and in the mac too: it is
    how long the stage 1 binds the stage 2, and the agent may write it
    in the file.

    The file is not a token: the run, the abort, the recovery and the
    cleanup of an approval never delete it, because it only proves a
    past approval.

    The answer is the bind that was written and the text of a failure: a
    bind file that cannot be written refuses the approval, and nothing
    else is written.
    """
    from ..ad.write import recipe as _recipe
    from ..ad.write import store as _store

    recipe_id = str(record.get("recipe_id"))
    device = str(record.get("device"))
    values = record.get("values")
    step = _stage_one_of(record)
    if step is None or not isinstance(values, dict):
        # A stage 1 that creates no account binds no stage 2.
        return None, ""
    plan_id = step.get("plan_id")
    txid = step.get("txid")
    if not isinstance(plan_id, str) or not isinstance(txid, str):
        return None, ""
    bind = {
        "recipe_id": recipe_id,
        "device": device,
        "plan_id": plan_id,
        "txid": txid,
        "approved_at": approved_at,
        "mac": _recipe.bind_mac(
            k_hex, recipe_id, device, plan_id, txid, approved_at, values
        ),
    }
    try:
        _store.write_json(_recipe.bind_path(recipe_id), bind)
    except (OSError, ValueError):
        return None, BIND_ERROR
    return bind, ""


def _check_the_bind(
    parent: Mapping[str, Any], k_hex: str
) -> tuple[dict[str, Any] | None, str]:
    """The bind file of the stage 1 of the parent, checked.

    The bind file of the stage 1 is the one thing the agent cannot
    write: it holds a mac of the owner's key over the recipe, the
    device, the step that creates the account, its plan id, its
    transaction, the time of the approval and the values of the recipe.
    A file that is not there, that cannot be read, that names another
    recipe, another device, a different step or a different transaction,
    that holds no time, or whose mac is not the one the owner signed,
    refuses the stage 2.

    A file of the first or of the second version holds no time of the
    approval: it is refused the same way.

    Neither the mac of the file nor the one that is computed here ever
    reaches a message.
    """
    from ..ad.write import recipe as _recipe
    from ..ad.write import store as _store

    recipe_id = str(parent.get("recipe_id"))
    device = str(parent.get("device"))
    values = parent.get("values")
    step = _stage_one_of(parent)
    if step is None or not isinstance(values, dict):
        return None, STAGE_TWO_NOT_BOUND
    plan_id = step.get("plan_id")
    txid = step.get("txid")
    if not isinstance(plan_id, str) or not isinstance(txid, str):
        return None, STAGE_TWO_NOT_BOUND
    try:
        bind = _store.read_json(_recipe.bind_path(recipe_id))
    except (OSError, ValueError):
        return None, STAGE_TWO_NOT_BOUND
    if not isinstance(bind, dict):
        return None, STAGE_TWO_NOT_BOUND
    approved_at = bind.get("approved_at")
    if isinstance(approved_at, bool) or not isinstance(approved_at, int):
        return None, STAGE_TWO_NOT_BOUND
    if (
        bind.get("recipe_id") != recipe_id
        or bind.get("device") != device
        or bind.get("plan_id") != plan_id
        or bind.get("txid") != txid
    ):
        return None, STAGE_TWO_NOT_BOUND
    mac = bind.get("mac")
    if not isinstance(mac, str):
        return None, STAGE_TWO_NOT_BOUND
    if not hmac.compare_digest(
        mac,
        _recipe.bind_mac(
            k_hex, recipe_id, device, plan_id, txid, approved_at, values
        ),
    ):
        return None, STAGE_TWO_NOT_BOUND
    return bind, ""


def _the_bind_is_over(bind: Mapping[str, Any], now: datetime) -> str:
    """The approval of stage 1 binds stage 2 for seven days.

    The time of the approval is in the bind file and in the mac of the
    owner: the agent cannot move it, and a stage 2 that is approved
    after the seven days is refused.
    """
    approved_at = bind.get("approved_at")
    if isinstance(approved_at, bool) or not isinstance(approved_at, int):
        return STAGE_TWO_NOT_BOUND
    if int(now.timestamp()) > approved_at + STAGE_TWO_BIND_S:
        return STAGE_TWO_EXPIRED
    return ""


def _the_dc_target(device: str) -> Any:
    """The login of the domain controller, from the config of the owner.

    The inventory is a file the agent may write, so it is never read for
    this: the login comes from the config of the owner, and the answer
    is None when that config names no login of the device.
    """
    from ..ad import approve_config as _approve_config

    try:
        config = _approve_config.load_config()
        return config.target_for(device)
    except _approve_config.ApproveConfigError:
        return None


def _the_status_of_the_step(
    target: Any, device: str, txid: str, *, send: Any = None
) -> tuple[str, str]:
    """The state of the transaction of stage 1 at the domain controller.

    The answer is the state the controller holds, or a refusal: a
    controller that did not answer is not one that confirmed, and its own
    words never reach a message.
    """
    from ..ad.write import transport as _transport

    sender = send if send is not None else _transport.send
    try:
        answer = sender(
            target,
            {
                "v": 1,
                "mode": "status",
                "device": device,
                "txid": txid,
            },
        )
    except Exception:
        return "", STAGE_TWO_DC_SILENT
    if not isinstance(answer, dict) or answer.get("code") != "ok":
        return "", STAGE_TWO_NOT_CONFIRMED
    state = answer.get("state")
    if not isinstance(state, str):
        return "", STAGE_TWO_NOT_CONFIRMED
    return state, ""


def _the_dc_holds_the_step(
    target: Any, device: str, txid: str, *, send: Any = None
) -> bool:
    """Whether the controller holds the transaction of stage 1 confirmed."""
    state, refusal = _the_status_of_the_step(target, device, txid, send=send)
    return refusal == "" and state == "confirmed"


def _the_dc_has_no_record_of(
    target: Any, device: str, txid: str, *, send: Any = None
) -> str:
    """Whether the domain controller holds no record of the transaction.

    The transaction of the step that creates the account must be new:
    the controller answers ``not_found`` for a transaction it never
    heard of, and it holds the record of every transaction that was
    applied on it.  An answer that is not ``not_found`` says that the
    controller knows the transaction of this plan, and the plan is
    refused.

    The answer is the text of a refusal, and it is empty when the
    controller does not know the transaction.  The text of an exception
    never reaches a message.
    """
    from ..ad.write import transport as _transport

    sender = send if send is not None else _transport.send
    try:
        answer = sender(
            target,
            {
                "v": 1,
                "mode": "status",
                "device": device,
                "txid": txid,
            },
        )
    except Exception:
        return STAGE_ONE_DC_SILENT
    if not isinstance(answer, dict) or answer.get("code") != "not_found":
        return STAGE_ONE_TXID_USED
    return ""


def _read_the_account_of_stage_one(
    target: Any, device: str, sam: str, *, send: Any = None
) -> tuple[dict[str, Any], str]:
    """The read of the account of stage 1 at the domain controller.

    The read is the one of the plan of the recipe: the account is
    resolved by its name and the controller answers with its ids and its
    live values.  Only reads go out: nothing is written.

    The answer is the ids and the state of the account, or a refusal.
    """
    from ..ad.write import transport as _transport

    sender = send if send is not None else _transport.send
    try:
        answer = sender(
            target,
            {
                "v": 1,
                "mode": "read",
                "device": device,
                "verb": "enable",
                "target": {"sam": sam},
            },
        )
    except Exception:
        return {}, STAGE_TWO_DC_SILENT
    ids = answer.get("ids") if isinstance(answer, dict) else None
    live = answer.get("live") if isinstance(answer, dict) else None
    if (
        not isinstance(answer, dict)
        or answer.get("code") != "ok"
        or not isinstance(ids, dict)
        or not isinstance(live, dict)
    ):
        return {}, STAGE_TWO_ACCOUNT_CHANGED
    guid = ids.get("guid")
    sid = ids.get("sid")
    if not isinstance(guid, str) or not isinstance(sid, str):
        return {}, STAGE_TWO_ACCOUNT_CHANGED
    return {"guid": guid, "sid": sid, "uac": live.get("uac")}, ""


def _ask_the_dc_about_the_account(
    target: Any,
    device: str,
    txid: str,
    sam: str,
    account: Any,
    *,
    send: Any = None,
) -> tuple[dict[str, Any], str]:
    """The domain controller is asked about the account of stage 1.

    The status of the transaction the bind file holds must read
    ``confirmed``: the controller is the only truth about a step.  The
    read of the name must answer the ids of the account of the child and
    its state: the account of stage 1 is the one the controller holds,
    and it is disabled as stage 1 left it.

    The answer is what the controller holds of the account and the text
    of a refusal: the refusal is empty when the controller holds the
    account of stage 1.
    """
    from ..ad.write.recipe import NEW_ACCOUNT_UAC

    state, refusal = _the_status_of_the_step(target, device, txid, send=send)
    if refusal:
        return {}, refusal
    if state != "confirmed":
        return {}, STAGE_TWO_NOT_CONFIRMED
    read, refusal = _read_the_account_of_stage_one(
        target, device, sam, send=send
    )
    if refusal:
        return {}, refusal
    if not isinstance(account, dict):
        return {}, STAGE_TWO_ACCOUNT_CHANGED
    if read["guid"] != account.get("guid") or read["sid"] != account.get("sid"):
        return {}, STAGE_TWO_ACCOUNT_CHANGED
    if read["uac"] != NEW_ACCOUNT_UAC:
        return {}, STAGE_TWO_ACCOUNT_CHANGED
    return read, ""


def _the_stage_two_child(parent_id: str) -> dict[str, Any] | None:
    """The stage 2 that was planned for a parent, when it is there.

    A file under the recipes that names no record of a recipe is
    skipped: the bind file of a stage 1 and a file the agent wrote are
    not children, and they never break the wait.

    The newest child is the one of the last plan: the plan of a stage 2
    replaces the children that were only planned.
    """
    from ..ad.write import recipe as _recipe
    from ..ad.write import store as _store

    children: list[dict[str, Any]] = []
    try:
        paths = sorted(_store.recipes_state_dir().glob("*.json"))
    except OSError:
        return None
    for path in paths:
        child_id = _recipe.record_id_of(path)
        if child_id is None:
            continue
        try:
            record = _store.read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("recipe_id") != child_id:
            continue
        if record.get("parent") != parent_id or record.get("stage") != 2:
            continue
        children.append(record)
    if not children:
        return None
    children.sort(
        key=lambda one: (
            str(one.get("created_at", "")),
            str(one.get("recipe_id", "")),
        )
    )
    return children[-1]


def _live_children_of(parent_id: str, child_id: str) -> list[str]:
    """The other children of a parent that are more than planned.

    A child that was approved, whose run is under way or that ran is
    live: it may hold armed steps at the domain controller, and it may
    have enabled the account of the parent already.  The child that is
    being approved is not one of them.

    A file under the recipes that names no record of a recipe is
    skipped: the bind file of a stage 1 and a file the agent wrote are
    not children, and they never break an approval.
    """
    from ..ad.write import recipe as _recipe
    from ..ad.write import store as _store

    live: list[str] = []
    try:
        paths = sorted(_store.recipes_state_dir().glob("*.json"))
    except OSError:
        return live
    for path in paths:
        other_id = _recipe.record_id_of(path)
        if other_id is None or other_id == child_id:
            continue
        try:
            record = _store.read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("recipe_id") != other_id:
            continue
        if record.get("parent") != parent_id:
            continue
        for other in (
            _store.recipe_approval_path(other_id),
            _store.recipe_pending_path(other_id),
            _store.recipe_receipt_path(other_id),
        ):
            try:
                exists = other.exists()
            except OSError:
                exists = True
            if exists:
                live.append(other_id)
                break
    return live


def _the_used_markers_dir() -> Path:
    """The directory of the markers of the stage 2s that were approved.

    It sits beside the approve config of the owner: it is his alone.
    """
    from ..ad import approve_config as _approve_config

    return _approve_config.config_path().parent / USED_MARKERS_DIR


def _the_marker_dir_is_safe(directory: Path) -> str:
    """The directory of the markers belongs to the owner alone.

    A directory another user may write holds no marker that Newton can
    trust: the marker is the only thing that says that a stage 2 of a
    parent was already approved.

    The answer is the text of a refusal, and it is empty when the
    directory is the owner's alone or when it is not there yet.
    """
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return ""
    except OSError:
        return STAGE_TWO_MARKER
    if not stat.S_ISDIR(info.st_mode):
        return STAGE_TWO_MARKER
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return STAGE_TWO_MARKER
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        return STAGE_TWO_MARKER
    return ""


def _write_the_used_marker(parent_id: str, child_id: str, now: int) -> str:
    """The marker of a stage 2 that is approved now.

    One stage 2 of a parent is approved once: the marker of the parent
    says so, and a stage 2 of a parent that has one is refused.  The
    marker lives beside the approve config of the owner, in a directory
    of his own, and Newton never deletes it.

    The answer is the text of a refusal, and it is empty when the marker
    was written.
    """
    from ..ad.build import config as _build_config

    if PLAN_ID_RE.fullmatch(parent_id) is None:
        return STAGE_TWO_MARKER
    directory = _the_used_markers_dir()
    refusal = _the_marker_dir_is_safe(directory)
    if refusal:
        return refusal
    try:
        directory.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        # The directory is there: the check below says whether it is the
        # owner's alone.
        pass
    except OSError:
        return STAGE_TWO_MARKER
    else:
        # The mode of the directory is the owner's, whatever the umask
        # of this process is.
        try:
            os.chmod(directory, 0o700)
        except OSError:
            return STAGE_TWO_MARKER
    refusal = _the_marker_dir_is_safe(directory)
    if refusal:
        return refusal
    path = directory / parent_id
    body = f"{child_id} {now}\n".encode("ascii")
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # Something is already at the place of the marker: the marker of
        # a stage 2 that was approved, or a file that is not one.
        try:
            info = path.lstat()
        except OSError:
            return STAGE_TWO_USED
        if not stat.S_ISREG(info.st_mode):
            return STAGE_TWO_MARKER
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return STAGE_TWO_MARKER
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            return STAGE_TWO_MARKER
        return STAGE_TWO_USED
    except OSError:
        return STAGE_TWO_MARKER
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(body)
        os.chmod(path, 0o600)
    except OSError:
        # The marker was not written: it says nothing about a stage 2
        # that was approved, and it is removed.
        try:
            path.unlink()
        except OSError:
            pass
        return STAGE_TWO_MARKER
    try:
        _build_config._check_file_mode(path)
    except _build_config.BuildConfigError:
        return STAGE_TWO_MARKER
    return ""


def _the_bytes_of_the_record(recipe_id: str) -> bytes | None:
    """The bytes of the record of a recipe, or None when they cannot be read.

    The bytes are read before the record is: a record that changes
    between the two is refused later, under the lock of the child, and
    the screen of the owner is never of a record that is not there.
    """
    from ..ad.write import store as _store

    try:
        return _store.recipe_path(recipe_id).read_bytes()
    except (OSError, ValueError):
        return None


def _take_the_lock_of_the_child(recipe_id: str) -> tuple[int | None, str]:
    """The lock of a recipe: one approval of it at a time.

    The child of a stage 2 takes it, and so do a stage 1 and a recipe of
    one stage (1.6.3).  The lock is the one the run and the abort of a
    recipe take, and it is the same
    file and the same lock: a run of the child that is under way holds
    it, and so does another approval of the same stage 2.

    The answer is the descriptor of the lock and the text of a refusal:
    the refusal is empty when the lock was taken, and the descriptor is
    None then.
    """
    from ..ad.write import recipe_apply as _recipe_apply
    from ..ad.write.errors import WriteError

    try:
        return _recipe_apply._take_lock(recipe_id), ""
    except WriteError:
        # The lock is held, or it could not be taken: the approval is
        # refused, and nothing is written.
        return None, STAGE_TWO_BUSY


def _the_recipe_has_not_run(recipe_id: str) -> str:
    """The recipe has no pending marker and no receipt.

    A run of the recipe writes its pending marker, and a run or an abort
    of it leaves its receipt.  Both hold the lock of the recipe while
    they write, so the answer read under that lock is final.

    The answer is the text of a refusal, and it is empty when the recipe
    never ran and was never aborted.
    """
    from ..ad.write import store as _store

    if (
        _store.recipe_pending_path(recipe_id).exists()
        or _store.recipe_receipt_path(recipe_id).exists()
    ):
        return RECIPE_APPLIED
    return ""


def _the_child_is_the_one_on_the_screen(recipe_id: str, shown: bytes | None) -> str:
    """The child of the screen is still the child on the disk.

    The record of the child is read again under the lock of the child: a
    re-plan that wrote another child while the owner was looking at the
    screen means that the screen is of a child that is not there any
    more.

    The answer is the text of a refusal, and it is empty when the child
    on the disk is the one of the screen.
    """
    from ..ad.write import store as _store

    try:
        current = _store.recipe_path(recipe_id).read_bytes()
    except (OSError, ValueError):
        current = None
    if shown is None or current is None or current != shown:
        return STAGE_TWO_REPLANNED
    return ""


def _print_the_steps_of_the_recipe(
    loaded: Mapping[str, Any],
    steps: list[dict[str, Any]],
    device: str,
    recipe_id: str,
) -> None:
    """The recipe, its steps and the banner of the risk, on one screen.

    The name and the version of the recipe come from the file that
    ships with Newton and never from the record: the record is a file
    the agent may write.
    """
    print(f"Recipe: {_sanitize_terminal_value(loaded['title'])}")
    print(f"Name: {_sanitize_terminal_value(loaded['id'])}")
    print(f"Version: {_sanitize_terminal_value(loaded['version'])}")
    print(f"SHA256: {_sanitize_terminal_value(loaded['sha256'][:12])}")
    for index, step in enumerate(steps):
        print(f"Step {index + 1} of {len(steps)}")
        _print_ad_plan(step)
    if any(step.get("risk") == "HIGH" for step in steps):
        print(
            f"NEWTON  HIGH RISK  APPROVAL  {_sanitize_terminal_value(device)}  "
            f"recipe {recipe_id[:8]}"
        )
        print("WHY THIS IS HIGH RISK")
        for step in steps:
            if step.get("risk") != "HIGH":
                continue
            for reason in _ad_high_reasons(step.get("facts")):
                print(f"  - {_sanitize_terminal_value(reason)}")


def approve_ad_recipe(
    recipe_id: str,
    *,
    now: datetime | None = None,
    send: Any = None,
    keep: "_StageOneState | None" = None,
) -> tuple[bool, str]:
    """The interactive approval of one Active Directory recipe.

    Every step of the recipe is shown on one screen, with its risk, and
    the owner approves the whole recipe once: one typed line, one
    passphrase and one token per step.

    The screen names the recipe file that ships with Newton, never the
    record: the record is a file the agent may write, so the file is
    loaded again, the values of the record are resolved against it and
    the steps of the record must be its steps.

    The digest of every step is computed here, through
    ``request.canonical_bytes`` of the write package: the digest in the
    record is never read, because the agent can write that file.

    A recipe of two stages (1.6.3) is approved in two screens: the
    first one shows the account that is created disabled and its
    password, which is shown once, and the second one shows the groups
    of the account and its enable.  The first screen asks the domain
    controller that the transaction of the plan is new to it: the
    controller holds the record of every transaction that was applied on
    it, and a transaction it does not know is one this plan minted.  The
    second screen checks the parent of the record against the file of
    the recipe and against the record of the child, and it asks the
    domain controller about the account of stage 1: the controller is
    the only truth about the transaction of stage 1 and about the
    account it created.
    """
    from ..ad import recipes as _recipes
    from ..ad.write import request as _ad_request
    from ..ad.write import store as _store

    if not isinstance(recipe_id, str) or PLAN_ID_RE.fullmatch(recipe_id) is None:
        return False, "recipe id must be 32 lowercase hexadecimal characters"
    # The first check saves the owner a screen: it is made again under
    # the lock of the recipe, before anything is written.
    refusal = _the_recipe_has_not_run(recipe_id)
    if refusal:
        return False, refusal
    # The bytes of the record are read before the record itself: they
    # are what the screen of the owner is of, and the record is read
    # again under the lock of the child before anything is written.
    shown = _the_bytes_of_the_record(recipe_id)
    record, refusal = _recipe_record(recipe_id)
    if record is None:
        return False, refusal
    steps = record["steps"]
    device = str(record["device"])
    stage = record.get("stage")
    stages = record.get("stages")
    # The stage of the record must match its steps: a record that
    # creates an account is a stage 1 of a recipe of two stages, and a
    # record of stage 2 is a record of a recipe of two stages.
    if stage == 2 and stages != 2:
        return False, STAGE_INVALID
    creates_an_account = any(
        isinstance(step, dict) and step.get("verb") == "user-create"
        for step in steps
    )
    if creates_an_account and (stage != 1 or stages != 2):
        return False, STAGE_INVALID
    if creates_an_account:
        # The password of the new account must be in the record: the
        # owner is shown it once, at this approval, and an account whose
        # password nobody ever saw is not the one the owner approved.
        refusal = _the_password_is_there(record)
        if refusal:
            return False, refusal
    parent: dict[str, Any] | None = None
    parent_values: Mapping[str, Any] | None = None
    if stage == 2:
        # The stage 2 is checked against its parent and against the file
        # of the recipe, and it is checked against the domain controller:
        # the controller holds the transaction of stage 1 and the account
        # it created.
        parent, refusal = _stage_two_parent(record)
        if parent is None:
            return False, refusal
        refusal = _stage_two_account(record, parent)
        if refusal:
            return False, refusal
        # One stage 2 of a parent at a time: a child of the parent that
        # was approved, that runs or that ran is live, and a second
        # stage 2 of the same account is refused.
        parent_id = str(parent.get("recipe_id", ""))
        if _live_children_of(parent_id, recipe_id):
            return False, STAGE_TWO_ALREADY
        parent_values = parent.get("values")
    loaded, refusal = _shipped_recipe(record, values=parent_values)
    if loaded is None:
        return False, refusal
    two_stage = _recipes.is_two_stage(loaded)
    if creates_an_account and not two_stage:
        # A recipe of one stage never creates an account: the owner
        # would never see the password of it.
        return False, STAGE_INVALID
    digests: list[str] = []
    for step in steps:
        try:
            canonical = _ad_request.canonical_bytes(step)
        except (_ad_request.RequestRefused, KeyError, TypeError, ValueError):
            return False, RECIPE_INVALID
        digests.append(hashlib.sha256(canonical).hexdigest())

    if stage == 2:
        values = parent.get("values") if parent is not None else {}
        sam = values.get("user") if isinstance(values, dict) else ""
        parent_id = str(parent.get("recipe_id", "")) if parent is not None else ""
        print(
            f"Stage 2 of recipe {_sanitize_terminal_value(parent_id[:8])}: "
            f"groups and enable of {_sanitize_terminal_value(str(sam))}"
        )
        print(STAGE_TWO_WARNING)
    _print_the_steps_of_the_recipe(loaded, steps, device, recipe_id)
    if stage == 1:
        print(STAGE_ONE_NOTE)
        if two_stage:
            # The values the owner binds: the stage 2 may do exactly this.
            _print_the_bound_values(record, loaded)

    if creates_an_account:
        # The transaction of the step that creates the account must be
        # new to the domain controller: the controller holds the record
        # of every transaction that was applied on it, and a transaction
        # it does not know is one this plan minted.  The login comes from
        # the config of the owner and never from the inventory, which the
        # agent may write.
        target = _the_dc_target(device)
        if target is None:
            return False, STAGE_ONE_NO_DC_LOGIN
        step = _stage_one_of(record)
        txid = step.get("txid") if step is not None else None
        if not isinstance(txid, str):
            return False, RECIPE_INVALID
        refusal = _the_dc_has_no_record_of(target, device, txid, send=send)
        if refusal:
            return False, refusal

    expected = f"approve {recipe_id[:8]}"
    refusal = _confirm_typed(expected)
    if refusal is not None:
        return False, f"{refusal}; approval not created"

    k_hex, refusal = _ask_ad_passphrase(device)
    if refusal is not None:
        return False, refusal

    # The time of this approval: it is the not-before of its tokens and
    # the time the bind of a stage 1 holds.
    created = datetime.now(timezone.utc) if now is None else now
    not_before = int(created.timestamp())
    not_after = not_before + 1800

    # The lock of the recipe: it is held from the first write to the
    # approval file, and it is given back on every path out of here.
    lock: int | None = None
    try:
        if stage != 2:
            # A stage 1 and a recipe of one stage take the lock of the
            # recipe before their first write: a run or an abort of the
            # recipe holds it, and the pending marker and the receipt are
            # read again under it.
            lock, refusal = _take_the_lock_of_the_child(recipe_id)
            if refusal:
                del k_hex
                return False, RECIPE_BUSY
            refusal = _the_recipe_has_not_run(recipe_id)
            if refusal:
                del k_hex
                return False, refusal
        if stage == 2:
            # The stage 1 of the parent was approved with the values of the
            # parent: the bind file of the stage 1 says so, and the agent
            # cannot write it.
            bind, refusal = (
                _check_the_bind(parent, k_hex)
                if parent is not None
                else (None, STAGE_TWO_NOT_BOUND)
            )
            if refusal or bind is None:
                del k_hex
                return False, refusal or STAGE_TWO_NOT_BOUND
            # The approval of stage 1 binds stage 2 for seven days.
            refusal = _the_bind_is_over(bind, created)
            if refusal:
                del k_hex
                return False, refusal
            # The domain controller is asked about the account of stage 1:
            # the status of the transaction the bind file holds, and the read
            # of the name the owner approved.
            target = _the_dc_target(device)
            if target is None:
                del k_hex
                return False, STAGE_TWO_NO_DC_LOGIN
            parent_values_map = parent.get("values") if parent is not None else {}
            sam = (
                parent_values_map.get("user")
                if isinstance(parent_values_map, dict)
                else None
            )
            if not isinstance(sam, str) or not sam:
                del k_hex
                return False, STAGE_TWO_ACCOUNT_CHANGED
            _read, refusal = _ask_the_dc_about_the_account(
                target,
                device,
                str(bind.get("txid", "")),
                sam,
                record.get("account"),
                send=send,
            )
            if refusal:
                del k_hex
                return False, refusal
            # The child holds its lock from here to the approval file: a
            # re-plan that runs now finds the lock held, and the record of
            # the child is read again under it.  The child that is approved
            # is the child that was on the screen of the owner.
            lock, refusal = _take_the_lock_of_the_child(recipe_id)
            if refusal:
                del k_hex
                return False, refusal
            refusal = _the_child_is_the_one_on_the_screen(recipe_id, shown)
            if refusal:
                del k_hex
                return False, refusal
            # An abort or a run of the child that landed before the lock
            # left its receipt or its pending marker: under the lock the
            # answer is final, and no marker and no token are written.
            refusal = _the_recipe_has_not_run(recipe_id)
            if refusal:
                del k_hex
                return False, refusal
            # One stage 2 of a parent, once: the marker of the parent is a
            # file of the owner, and it says that a stage 2 of this parent
            # was already approved.  It is written before any token, and a
            # failure to write it refuses the approval.
            refusal = _write_the_used_marker(parent_id, recipe_id, not_before)
            if refusal:
                del k_hex
                return False, refusal
        elif stage == 1:
            # The bind file of the stage 1: what the owner approves now
            # binds what the stage 2 may do.
            bind, refusal = _write_the_bind(record, k_hex, not_before)
            if refusal:
                del k_hex
                return False, refusal
            if keep is not None:
                # The one-sitting approval keeps what the owner was shown:
                # the key, the device, the name of the account, the groups
                # and the bind.
                values = record.get("values")
                keep.key = _KeyBuffer(k_hex)
                keep.device = device
                keep.sam = (
                    str(values.get("user", "")) if isinstance(values, dict) else ""
                )
                keep.groups = _the_groups_of_stage_one(record, loaded)
                keep.bind = dict(bind) if isinstance(bind, dict) else {}

        signed: list[dict[str, Any]] = []
        try:
            for step, digest in zip(steps, digests):
                signed.append(
                    {
                        "plan_id": step["plan_id"],
                        "digest": digest,
                        "token": _ad_request.token(
                            k_hex, digest, not_before, not_after
                        ),
                    }
                )
        except ValueError as exc:
            del k_hex
            return False, f"{exc}; approval not created"
        del k_hex
        approval = {
            "recipe_id": recipe_id,
            "device": device,
            "nbf": not_before,
            "exp": not_after,
            "steps": signed,
            "created_at": created.isoformat(),
            "approved_by": os.environ.get("SUDO_USER", ""),
        }
        # The password of the new account is shown once, at the first
        # approval of the record: a later approval of the same record says
        # it was shown before.
        first = not _store.recipe_approval_path(recipe_id).exists()
        try:
            _store.write_json(_store.recipe_approval_path(recipe_id), approval)
        except OSError as exc:
            return False, f"could not write approval: {exc}"
        print(f"Approved recipe {recipe_id} ({len(steps)} steps) for 30 minutes.")
        if stage == 1:
            for step in steps:
                if step.get("verb") == "user-create":
                    _print_ad_password(step, first)
                    break
        return True, ""
    finally:
        if lock is not None:
            os.close(lock)


class _StageOneState:
    """What the approval of a stage 1 hands to the one-sitting approval.

    It holds the key of the owner, the device, the name of the account,
    the groups the owner was shown and the bind file: nothing else.
    """

    def __init__(self) -> None:
        self.key = _KeyBuffer()
        self.device = ""
        self.sam = ""
        self.groups: list[str] = []
        self.bind: dict[str, Any] = {}

    def drop(self) -> None:
        """The key of the owner leaves the memory of this process."""
        self.key.drop()


def _the_child_holds_what_stage_one_showed(
    child: Mapping[str, Any], state: _StageOneState, guid: str, sid: str
) -> str:
    """The stage 2 holds the groups the owner was shown at stage 1.

    The stage 2 holds a member-add of every group of stage 1, in the
    order they were shown, and the enable of the account: nothing else.
    Every step aims at the account the controller holds, in the domain
    of stage 1.

    The comparison is with what this session showed at stage 1 and kept
    in its memory: never with the text or the digests of a record, which
    the agent may write.
    """
    steps = child.get("steps")
    if not isinstance(steps, list) or not steps:
        return STAGE_TWO_STEPS
    expected: list[tuple[str, str]] = [
        ("member-add", group) for group in state.groups
    ]
    expected.append(("enable", state.sam))
    if len(steps) != len(expected):
        return STAGE_TWO_STEPS
    for step, (verb, name) in zip(steps, expected):
        if not isinstance(step, dict) or step.get("verb") != verb:
            return STAGE_TWO_STEPS
        target = step.get("target")
        if not isinstance(target, dict):
            return STAGE_TWO_STEPS
        if verb == "member-add":
            if target.get("group_sam") != name:
                return STAGE_TWO_GROUPS
            if target.get("member_sam") != state.sam:
                return STAGE_TWO_ACCOUNT_CHANGED
            if (
                target.get("member_guid") != guid
                or target.get("member_sid") != sid
            ):
                return STAGE_TWO_ACCOUNT_CHANGED
        else:
            if target.get("sam") != state.sam:
                return STAGE_TWO_ACCOUNT_CHANGED
            if target.get("guid") != guid or target.get("sid") != sid:
                return STAGE_TWO_ACCOUNT_CHANGED
    return ""


def approve_ad_recipe_one_sitting(
    recipe_id: str,
    *,
    now: datetime | None = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    send: Any = None,
) -> tuple[bool, str]:
    """The approval of an onboarding of a user in one sitting (1.6.3).

    The owner types one passphrase and approves both stages of the
    onboarding in one session: the stage 1 is approved as it always is,
    the session then waits for the domain controller to confirm it and
    for the plan of the stage 2, and the stage 2 is approved on its own
    screen with its own typed line.

    The session asks the domain controller itself, through the login of
    the owner's approve config: the inventory is a file the agent may
    write, and it is never read here.

    The wait is fifteen minutes: when it is over, the stage 2 is the
    normal second approval and the session says so.

    The core dump of the process is forbidden before the passphrase is
    asked, and the key of the owner is wiped before the session ends, on
    every path out of it.
    """
    from ..ad import recipes as _recipes
    from ..ad.write import request as _ad_request
    from ..ad.write import store as _store
    from ..ad.write.recipe import ONBOARD_RECIPE

    if not isinstance(recipe_id, str) or PLAN_ID_RE.fullmatch(recipe_id) is None:
        return False, "recipe id must be 32 lowercase hexadecimal characters"
    record, refusal = _recipe_record(recipe_id)
    if record is None:
        return False, refusal
    if record.get("stage") != 1 or record.get("stages") != 2:
        return False, ONE_SITTING_RECORD
    shown = record.get("recipe")
    if not isinstance(shown, dict) or shown.get("name") != ONBOARD_RECIPE:
        return False, ONE_SITTING_RECORD
    refusal = _forbid_the_core_dump()
    if refusal:
        return False, refusal
    device = str(record["device"])
    target = _the_dc_target(device)
    if target is None:
        return False, STAGE_ONE_NO_DC_LOGIN

    state = _StageOneState()
    try:
        # The approval of stage 1 is inside the try: the key of the owner
        # is derived while it runs, and the buffer that holds it is wiped
        # on every path out of here, an exception and a Ctrl-C among them.
        ok, refusal = approve_ad_recipe(recipe_id, now=now, send=send, keep=state)
        if not ok:
            return False, refusal

        the_clock = clock if clock is not None else time.monotonic
        the_sleep = sleep if sleep is not None else time.sleep
        txid = str(state.bind.get("txid", ""))
        deadline = the_clock() + ONE_SITTING_WAIT_S
        announced = False
        child: dict[str, Any] | None = None
        while True:
            child = _the_stage_two_child(recipe_id)
            confirmed = _the_dc_holds_the_step(target, device, txid, send=send)
            if confirmed and not announced:
                announced = True
                print("Stage 1 is confirmed. Waiting for the plan of stage 2.")
            if child is not None:
                break
            if the_clock() >= deadline:
                # The stage 2 was never planned: it is the normal second
                # approval, and the owner runs it himself.
                print(ONE_SITTING_WAIT_TEXT)
                return True, ""
            the_sleep(ONE_SITTING_POLL_S)

        # The checks of the stage 2: the controller holds the transaction
        # of stage 1 confirmed, and the account is the one of stage 1.
        child_id = str(child.get("recipe_id", ""))
        # The bytes of the child are read before the child itself: they
        # are what the screen of the owner is of, and the child is read
        # again under its lock before anything is written.
        child_shown = _the_bytes_of_the_record(child_id)
        checked, refusal = _recipe_record(child_id)
        if checked is None:
            return False, refusal
        child = checked
        if child.get("parent") != recipe_id or child.get("stage") != 2:
            return False, STAGE_TWO_STEPS
        if child.get("device") != device:
            return False, STAGE_TWO_CHILD_DEVICE
        # One stage 2 of a parent at a time: a child of the parent that
        # was approved, that runs or that ran is live, and a second
        # stage 2 of the same account is refused.
        if _live_children_of(recipe_id, child_id):
            return False, STAGE_TWO_ALREADY
        read, refusal = _ask_the_dc_about_the_account(
            target,
            device,
            txid,
            state.sam,
            child.get("account"),
            send=send,
        )
        if refusal:
            return False, refusal
        refusal = _the_child_holds_what_stage_one_showed(
            child, state, str(read["guid"]), str(read["sid"])
        )
        if refusal:
            return False, refusal

        # The screen of stage 2: it is its own screen, with the warning
        # that the account is enabled now, with the password just shown.
        # The recipe of the screen is the file that ships with Newton,
        # never the record of the child: the record is a file the agent
        # may write.
        try:
            loaded = _recipes.load_recipe(ONBOARD_RECIPE)
        except _recipes.RecipeError:
            return False, RECIPE_FILE_MISSING
        print(
            f"Stage 2 of recipe {_sanitize_terminal_value(recipe_id[:8])}: "
            f"groups and enable of {_sanitize_terminal_value(state.sam)}"
        )
        print(STAGE_TWO_WARNING)
        print(ONE_SITTING_WARNING)
        _print_the_steps_of_the_recipe(loaded, child["steps"], device, child_id)

        # The line that answers this screen is read now: a line that was
        # typed during the wait does not answer it.
        _flush_the_typed_ahead()
        expected = f"approve stage 2 of {recipe_id[:8]}"
        print(f"Type {expected!r} to approve: ", end="", flush=True)
        line = _read_the_typed_line(ONE_SITTING_PROMPT_S)
        if line is None:
            # The owner did not type in time: the stage 2 is the normal
            # second approval, and the owner runs it himself.
            print(ONE_SITTING_PROMPT_TEXT)
            return True, ""
        if line.strip() != expected:
            return False, (
                f"confirmation did not match: type {expected!r} exactly; "
                "approval not created"
            )

        created = datetime.now(timezone.utc) if now is None else now
        not_before = int(created.timestamp())
        not_after = not_before + 1800
        # The child holds its lock from here to the approval file: a
        # re-plan that runs now finds the lock held, and the record of the
        # child is read again under it.  The child that is approved is the
        # child that was on the screen of the owner.
        lock, refusal = _take_the_lock_of_the_child(child_id)
        if refusal:
            return False, refusal
        try:
            refusal = _the_child_is_the_one_on_the_screen(child_id, child_shown)
            if refusal:
                return False, refusal
            # An abort or a run of the child that landed before the lock
            # left its receipt or its pending marker: under the lock the
            # answer is final, and no marker and no token are written.
            refusal = _the_recipe_has_not_run(child_id)
            if refusal:
                return False, refusal
            # One stage 2 of a parent, once: the marker of the parent is a
            # file of the owner, and it says that a stage 2 of this parent
            # was already approved.  It is written before any token, and a
            # failure to write it refuses the approval.
            refusal = _write_the_used_marker(recipe_id, child_id, not_before)
            if refusal:
                return False, refusal
            signed: list[dict[str, Any]] = []
            try:
                for step in child["steps"]:
                    canonical = _ad_request.canonical_bytes(step)
                    digest = hashlib.sha256(canonical).hexdigest()
                    signed.append(
                        {
                            "plan_id": step["plan_id"],
                            "digest": digest,
                            "token": _ad_request.token(
                                state.key.hex, digest, not_before, not_after
                            ),
                        }
                    )
            except (_ad_request.RequestRefused, KeyError, TypeError, ValueError) as exc:
                return False, f"{exc}; approval not created"
            approval = {
                "recipe_id": child_id,
                "device": device,
                "nbf": not_before,
                "exp": not_after,
                "steps": signed,
                "created_at": created.isoformat(),
                "approved_by": os.environ.get("SUDO_USER", ""),
            }
            try:
                _store.write_json(_store.recipe_approval_path(child_id), approval)
            except OSError as exc:
                return False, f"could not write approval: {exc}"
            print(f"Approved recipe {child_id} ({len(signed)} steps) for 30 minutes.")
            return True, ""
        finally:
            os.close(lock)
    finally:
        # The key of the owner leaves the memory of this process on
        # every path: the wait ended, the owner refused, or something
        # failed.
        state.drop()
