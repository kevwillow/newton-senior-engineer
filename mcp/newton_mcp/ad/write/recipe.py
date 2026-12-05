"""The record of an Active Directory recipe (1.6.2, 1.6.3).

A recipe is planned whole: every step of it is planned against the
domain now, and the plans are written in ONE record under
``<state_dir>/ad-recipes/``.  A step of a recipe is never written under
``ad-plans/``, so the apply of the AD change tools cannot pick it up: the
recipe has its own tools, and the change tools refuse a plan that
carries a recipe id.

The record holds the recipe it came from (its name, its version, the
sha256 of its bytes and its title), the device it was planned against,
the domain controller it pinned, the window every step is signed with,
the values the owner gave and the plan of every step.

The owner approves the whole record in one screen with
``newton-approve ad-recipe <recipe_id>``: one typed line, one
passphrase and one token per step.

A recipe of two stages (1.6.3) is planned in two records: stage 1 is
the record the owner approves first, and stage 2 is a record of its own,
planned after the domain controller confirmed stage 1.  Each record has
its own approval, its own pending marker, its own receipt, its own lock
and its own status, so the tools of a recipe work on a stage as they do
on a recipe of one stage.  A recipe that holds no stage is a recipe of
one stage, and behaves as it always did.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from ...adapters.ssh_cli import RunnerRefused
from .. import recipes
from . import inventory, plan, recipe_script, render, store, transport
from .errors import WriteError


#: The undo window of every step of a recipe, in seconds.  Every step of
#: a recipe is signed with the same window, so the whole run fits in one
#: approval (the design note's W).
RECIPE_WINDOW_S = 1200

#: The refusal of a recipe on a platform that has no live run yet.
WINDOWS_ONLY = (
    "recipes run on ad-samba-write only until a Windows live run passes"
)

#: The refusal of a recipe that creates a user: the onboarding is not
#: built yet, and so is the handling of its password.  It stays for a
#: recipe of one stage: a recipe of two stages creates its account in
#: stage 1 (1.6.3).
ONBOARDING_NOT_BUILT = "onboarding is not built yet"

#: The refusal of a recipe that names the same group twice.  The params
#: are named with it, and never the value: a name of the directory is
#: data that never reaches a message.
GROUP_TWICE = "the same group is named twice"

#: The refusal of a group param that names an object that is not a
#: group.
NOT_A_GROUP = "the target of the param is not a group"

#: The refusal of a stage 2 whose account is not as stage 1 left it.
NOT_AS_STAGE_ONE = "the new account is not as stage 1 left it"

#: The userAccountControl of an account as stage 1 created it: a normal
#: account, disabled.
NEW_ACCOUNT_UAC = 514

#: The name of the recipe that onboards a user.
ONBOARD_RECIPE = "ad-onboard-user"

#: The refusal of a record that is not there.
RECORD_INVALID = "the recipe record is not found or is invalid"

#: The refusal of a stage 2 whose parent is not a stage 1 of the
#: onboarding recipe.
PARENT_INVALID = (
    "the parent of this stage 2 is not a stage 1 of the onboarding recipe"
)

#: The refusal of a stage 2 whose parent did not confirm.
PARENT_NOT_CONFIRMED = "the parent of this stage 2 is not confirmed"

#: The refusal of a stage 2 whose status the domain controller did not
#: answer: the controller said nothing about the account of stage 1, so
#: nothing was planned and the stage 2 is planned again.
DC_NO_ANSWER = (
    "the domain controller did not answer the status of stage 1; nothing "
    "was planned; plan stage 2 again"
)

#: The refusal of a stage 2 whose account the domain controller does not
#: hold confirmed.
DC_NOT_CONFIRMED = (
    "the domain controller does not hold the account of stage 1 confirmed"
)

#: The refusal of a stage 2 whose steps do not aim at the account of
#: stage 1.
ACCOUNT_MISMATCH = "the steps of stage 2 do not aim at the account of stage 1"

#: The refusal of a second stage 2 of the same parent: one stage 2 is
#: live at a time.
CHILD_ALIVE = (
    "a stage 2 of this recipe is already approved, running or finished"
)

#: The note of the answer of stage 1: the second stage is planned after
#: the domain controller confirms the first one.
STAGE_TWO_NOTE = (
    "Stage 2 (the groups of the account and its enable) is planned after "
    "the domain controller confirms stage 1: it is a second approval, and "
    "the account stays disabled until it is approved."
)

#: The refusal of a domain controller that changed while the recipe was
#: being planned.
PDC_MOVED = (
    "the PDC emulator role moved while the recipe was being planned; "
    "plan it again"
)

#: The refusal of a plan whose after= names a recipe that is not the
#: onboarding recipe.
AFTER_RECIPE = (
    "the after= of a plan names the stage 1 of the onboarding: the recipe "
    "must be ad-onboard-user"
)

#: The refusal of a plan whose after= names another device than the one
#: of the stage 1 it names.
AFTER_DEVICE = (
    "the after= of a plan names the stage 1 of the onboarding: the device "
    "must be the device of that stage 1"
)

#: The prefix of the message of the mac of a stage 1.
BIND_PREFIX = b"newton-recipe-stage1-v3"


def bind_path(recipe_id: str) -> Path:
    """The path of the bind file of one stage 1.

    The bind file sits beside the records of the recipes.  It is not a
    token: it holds no key of the owner and no token of an approval, it
    only proves that the owner approved the stage 1 with the values the
    file names.
    """
    if not isinstance(recipe_id, str) or store.PLAN_ID_RE.fullmatch(recipe_id) is None:
        raise ValueError("the recipe id must be 32 lowercase hexadecimal characters")
    return store.recipes_state_dir() / f"{recipe_id}.bind.json"


def canonical_values(values: Mapping[str, Any]) -> str:
    """The canonical text of the values of a recipe.

    The values are the ones the owner gave, in the order of their names
    and in ASCII only, so the same values always give the same text.
    """
    return json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def bind_mac(
    k_hex: str,
    recipe_id: str,
    device: str,
    plan_id: str,
    txid: str,
    approved_at: int,
    values: Mapping[str, Any],
) -> str:
    """The mac of a stage 1: what the owner approved at stage 1 binds.

    The mac is an HMAC of the owner's key over the id of the recipe, the
    device, the step that creates the account, its plan id, its
    transaction, the time of the approval and the values of the recipe.
    The agent cannot write it: it would need the key of the owner.

    The transaction of the step is in the mac: it is the field the
    domain controller is asked about, and the agent may write it in the
    record of the recipe.

    The time of the approval is in the mac too: it is how long the stage
    1 binds the stage 2, and the agent may write it in the bind file.

    The key is the key of the owner itself, the same key the tokens of
    the approvals are minted with.
    """
    message = (
        BIND_PREFIX
        + b"\n"
        + str(recipe_id).encode("utf-8")
        + b"\n"
        + str(device).encode("utf-8")
        + b"\n"
        + str(plan_id).encode("utf-8")
        + b"\n"
        + str(txid).encode("utf-8")
        + b"\n"
        + str(approved_at).encode("ascii")
        + b"\n"
        + canonical_values(values).encode("utf-8")
        + b"\n"
    )
    return hmac.new(bytes.fromhex(k_hex), message, hashlib.sha256).hexdigest()


def record_id_of(path: Any) -> str | None:
    """The id of the record a file under the recipes directory names.

    A file whose name is not the name of a record names no record: the
    bind file of a stage 1 and a file the agent wrote are both skipped.
    The id of a record is never taken from the record itself: the name
    of the file is the name of the record.
    """
    name = getattr(path, "name", "")
    if not isinstance(name, str) or not name.endswith(".json"):
        return None
    recipe_id = name[: -len(".json")]
    if store.PLAN_ID_RE.fullmatch(recipe_id) is None:
        return None
    return recipe_id


def _standing_device(devices: Mapping[str, Any], domain: str) -> Any:
    """The device that stands for the domain, checked.

    A recipe runs on the Samba write entry until a Windows live run
    passes: the Windows helper is not measured yet, and a recipe that
    plans against it would plan changes nobody has run.
    """
    standing = inventory.domain_device(devices, domain)
    if getattr(standing, "platform", None) != "ad-samba-write":
        raise WriteError(WINDOWS_ONLY)
    return standing


def _read_record(recipe_id: str) -> dict[str, Any]:
    """The record of a recipe.

    The record is a file the agent may write, so nothing of it is
    trusted: the id is checked here, and every field that binds a run is
    checked where it is used.
    """
    try:
        record = store.read_json(store.recipe_path(recipe_id))
    except (OSError, ValueError):
        raise WriteError(RECORD_INVALID) from None
    if not isinstance(record, dict) or record.get("recipe_id") != recipe_id:
        raise WriteError(RECORD_INVALID)
    return record


def _check_the_groups(
    domain: str,
    recipe: Mapping[str, Any],
    resolved: Mapping[str, str],
    *,
    send: Any = None,
    devices: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Every group the owner named is read now.

    The read is the one ``plan.build_plan`` does for the group of a
    member-add: the group is resolved by its name and the controller
    answers with its facts, so a group that is not there, that is not a
    group or that is privileged stops the planning before any account
    exists.  The account does not exist yet at stage 1, so the group is
    its own member in that read: nothing is written, and the facts of the
    group are the ones of the member-add.

    The answer is the id of every group, by the name of its param: the
    directory compares names without their case, so two params may name
    one group, and only the id of the group tells them apart.
    """
    guids: dict[str, str] = {}
    for name, spec in recipe["params"].items():
        if spec["kind"] != "group" or name not in resolved:
            continue
        group = resolved[name]
        try:
            built = plan.build_plan(
                domain,
                "member-add",
                [group, group],
                None,
                window=RECIPE_WINDOW_S,
                send=send,
                devices=devices,
                now=now,
            )
        except WriteError as exc:
            raise WriteError(
                f"the group of the param {name} cannot be used: {exc}"
            ) from None
        facts = built.get("facts")
        group_facts = facts.get("group") if isinstance(facts, dict) else None
        classes = (
            [str(one) for one in group_facts.get("object_class") or []]
            if isinstance(group_facts, dict)
            else []
        )
        if "group" not in classes:
            raise WriteError(f"{NOT_A_GROUP}: {name}")
        target = built.get("target")
        guid = target.get("group_guid") if isinstance(target, dict) else None
        if isinstance(guid, str) and guid:
            guids[name] = guid
    return guids


def _refuse_one_group_twice(guids: Mapping[str, str]) -> None:
    """Two params that name one group are refused.

    The directory compares names without their case, so two params may
    name the same group with two spellings: the id of the group is what
    tells them apart, and the id of the two of them is one.  The refusal
    names the params and never the value: a name of the directory is
    data that never reaches a message.
    """
    seen: dict[str, str] = {}
    for name, guid in guids.items():
        key = guid.lower()
        if key in seen:
            raise WriteError(f"{GROUP_TWICE}: {seen[key]} and {name}")
        seen[key] = name


def plan_recipe(
    domain: str,
    name: str,
    values: Mapping[str, str] | None,
    *,
    send: Any = None,
    devices: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Plan every step of one recipe against one domain, now.

    The domain is the name of the write entry that stands for it.  The
    name is the id of a recipe file and the values are the values of its
    params.  Every step is planned with the same window, the same
    recipe id and its own plan id, in the order of the file.

    Nothing is applied and nothing is approved here: the record is
    written once and the owner approves it out of band with
    ``newton-approve ad-recipe <recipe_id>``.

    A script recipe (1.6.3) is not planned into a record: the answer
    holds the reviewed commands the owner runs as their own admin, and
    nothing is sent and nothing is written.

    A recipe of two stages is planned in its first stage only: the
    second stage is planned after the domain controller confirms the
    first one, and it is a record of its own.
    """
    inventory_devices = plan.load_devices(devices)
    dcs = inventory.domain_dcs(inventory_devices, domain)
    if not dcs:
        raise WriteError("the domain has no write entry")
    standing = _standing_device(inventory_devices, domain)

    try:
        recipe = recipes.load_recipe(name)
    except recipes.RecipeError as exc:
        raise WriteError(str(exc)) from None

    two_stage = recipes.is_two_stage(recipe)
    if two_stage:
        # The same group twice is refused before anything is planned: the
        # account would be taken out of the same group twice.
        pair = recipes.named_twice(recipe, values)
        if pair is not None:
            raise WriteError(f"{GROUP_TWICE}: {pair[0]} and {pair[1]}")

    delegated_ous = tuple(getattr(standing, "delegated_ous", ()) or ())
    try:
        resolved = recipes.resolved_values(recipe, values, delegated_ous)
        if recipe["tier"] == "script":
            # A script recipe (1.6.3): the parent is proven delegated and
            # the name allowed, and the owner gets the reviewed commands.
            # Nothing is sent to a domain controller and nothing is
            # written: no record, no recipe id, no approval.
            return recipe_script.answer(recipe, resolved, domain)
        steps = recipes.resolve(recipe, values, delegated_ous)
    except recipes.RecipeError as exc:
        raise WriteError(str(exc)) from None

    if two_stage:
        # The groups of the second stage are read now, so a group that
        # is not there stops the planning before any account exists.
        guids = _check_the_groups(
            domain,
            recipe,
            resolved,
            send=send,
            devices=inventory_devices,
            now=now,
        )
        # Two params that name one group are refused: the account would
        # be taken out of the same group twice.
        _refuse_one_group_twice(guids)
        steps = [step for step in steps if step["stage"] == 1]
    else:
        for step in steps:
            if step["verb"] == "user-create":
                # A recipe of one stage that creates a user: the
                # onboarding is not built for it, its password handling
                # and its second stage are not.  The recipe is refused
                # here, before anything is read of the domain, so no
                # password is ever planned into a record.
                raise WriteError(ONBOARDING_NOT_BUILT)

    recipe_id = secrets.token_hex(16)
    step_plans: list[dict[str, Any]] = []
    for index, step in enumerate(steps):
        try:
            step_plan = plan.build_plan(
                domain,
                step["verb"],
                step["names"],
                step["value"],
                window=RECIPE_WINDOW_S,
                recipe_id=recipe_id,
                send=send,
                devices=inventory_devices,
                now=now,
            )
        except plan.WriteError as exc:
            raise WriteError(
                f"the step {index} of the recipe ({step['verb']}) cannot be "
                f"planned: {exc}"
            ) from None
        step_plans.append(step_plan)

    # Every step is pinned to one domain controller: a role that moves
    # while the recipe is planned would leave the steps on two
    # controllers, and the undo of one of them would not be the undo of
    # the run.
    pdc = step_plans[0]["pdc"] if step_plans else ""
    for step_plan in step_plans:
        if step_plan["pdc"] != pdc:
            raise WriteError(PDC_MOVED)

    for index, step_plan in enumerate(step_plans):
        step_plan["step"] = index

    created = datetime.now(timezone.utc) if now is None else now
    record = {
        "v": 1,
        "recipe_id": recipe_id,
        "recipe": {
            "name": recipe["id"],
            "version": recipe["version"],
            "sha256": recipe["sha256"],
            "title": recipe["title"],
        },
        "device": domain,
        "pdc": pdc,
        "window": RECIPE_WINDOW_S,
        "values": resolved,
        "steps": step_plans,
        "created_at": created.isoformat(),
    }
    if two_stage:
        record["stage"] = 1
        record["stages"] = 2
    store.write_json(store.recipe_path(recipe_id), record)

    answer = {
        "result": "ok",
        "recipe_id": recipe_id,
        "recipe": recipe["id"],
        "device": domain,
        "pdc": pdc,
        "steps": [
            {
                "step": step_plan["step"],
                "verb": step_plan["verb"],
                "risk": step_plan["risk"],
                # The values are the directory's own: every string of
                # them goes into the envelope, like every other AD plan.
                # The record on disk keeps the raw bytes: it is signed.
                "target": render.values(step_plan["target"]),
                "before": render.values(step_plan["before"]),
                "after": render.values(step_plan["after"]),
            }
            for step_plan in step_plans
        ],
        "risk": "HIGH" if any(step["risk"] == "HIGH" for step in step_plans) else "MED",
        "approve": (
            "sudo -u newton /usr/local/bin/newton-approve ad-recipe " + recipe_id
        ),
    }
    if two_stage:
        answer["stage"] = 1
        answer["stages"] = 2
        answer["note"] = STAGE_TWO_NOTE
    return answer


# ---- the second stage -------------------------------------------------------


def _pinned_pdc(
    parent: Mapping[str, Any], devices: Mapping[str, Any], device: str
) -> Any:
    """The domain controller the parent pinned, checked.

    The run of stage 2 talks to the controller the parent pinned: that
    is the controller that held the PDC role when the account was
    created, and the account lives there.
    """
    name = parent.get("pdc")
    if not isinstance(name, str) or not name:
        raise WriteError(PDC_MOVED)
    for one in inventory.domain_dcs(devices, device):
        if str(getattr(one, "name", "")) == name:
            return one
    raise WriteError(PDC_MOVED)


def _read_the_account(
    device: str,
    sam: str,
    pdc: Any,
    *,
    send: Any = None,
) -> dict[str, Any]:
    """The read of the new account at the domain controller.

    The read is the one of ``plan.build_plan`` for a one-name verb: the
    account is resolved by its name and the controller answers with its
    ids, its live values and its facts.  Only reads go out: nothing is
    written.
    """
    sender = send if send is not None else transport.send
    try:
        answer = sender(
            pdc,
            {
                "v": 1,
                "mode": "read",
                "device": device,
                "verb": "enable",
                "target": {"sam": sam},
            },
        )
    except transport.TransportError as exc:
        reason = exc.message
    except RunnerRefused:
        reason = "the session was refused before it started"
    else:
        ids = answer.get("ids") if isinstance(answer, dict) else None
        live = answer.get("live") if isinstance(answer, dict) else None
        if (
            isinstance(answer, dict)
            and answer.get("code") == "ok"
            and isinstance(ids, dict)
            and isinstance(live, dict)
        ):
            return {
                "guid": ids.get("guid"),
                "sid": ids.get("sid"),
                "uac": live.get("uac"),
            }
        reason = "the domain controller did not answer the read"
    raise WriteError(
        f"the domain controller {getattr(pdc, 'name', '')} did not answer "
        f"the read of the new account ({reason}); nothing was written"
    )


def _dc_holds_it_confirmed(
    parent: Mapping[str, Any], pdc: Any, *, send: Any = None
) -> None:
    """The domain controller holds the account of stage 1 confirmed.

    The controller is the only truth about a step: the receipt of a step
    is a file the agent may write, so it never says what the controller
    holds.

    A controller that did not answer is not one that did not confirm: the
    answer of a controller that did not answer says that nothing was
    planned, and it never repeats the error of the transport.
    """
    steps = parent.get("steps")
    if not isinstance(steps, list):
        raise WriteError(PARENT_INVALID)
    step = None
    for one in steps:
        if isinstance(one, dict) and one.get("verb") == "user-create":
            step = one
            break
    if step is None:
        raise WriteError(PARENT_INVALID)
    sender = send if send is not None else transport.send
    try:
        answer = sender(
            pdc,
            {
                "v": 1,
                "mode": "status",
                "device": str(step.get("device")),
                "txid": str(step.get("txid")),
            },
        )
    except Exception:
        # The controller did not answer: it said nothing about the
        # account of stage 1.
        raise WriteError(DC_NO_ANSWER) from None
    if (
        not isinstance(answer, dict)
        or answer.get("code") != "ok"
        or answer.get("state") != "confirmed"
    ):
        raise WriteError(DC_NOT_CONFIRMED)


def _children_of(parent_id: str) -> list[dict[str, Any]]:
    """Every child of a parent: the records that name it.

    A file under the recipes that names no record of a recipe is skipped:
    the bind file of a stage 1 and a file the agent wrote are not
    children, and they never break the planning of a stage 2.
    """
    children: list[dict[str, Any]] = []
    try:
        paths = sorted(store.recipes_state_dir().glob("*.json"))
    except OSError:
        return children
    for path in paths:
        child_id = record_id_of(path)
        if child_id is None:
            continue
        try:
            record = store.read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("recipe_id") != child_id:
            continue
        if record.get("parent") == parent_id:
            children.append(record)
    return children


def _is_live(recipe_id: str) -> bool:
    """Whether a record of a recipe is more than planned.

    A record that was approved, whose run is under way or that ran is
    live: it may hold armed steps at the domain controller, and its
    tokens may still be on the disk.
    """
    for path in (
        store.recipe_approval_path(recipe_id),
        store.recipe_pending_path(recipe_id),
        store.recipe_receipt_path(recipe_id),
    ):
        try:
            if path.exists():
                return True
        except OSError:
            return True
    return False


def _check_no_live_child(parent_id: str) -> None:
    """One stage 2 at a time: a child that is more than planned is refused.

    A child that was approved, whose run is under way or that ran is
    live: it may hold armed steps at the domain controller, and its
    tokens may still be on the disk.
    """
    for child in _children_of(parent_id):
        if _is_live(str(child.get("recipe_id"))):
            raise WriteError(CHILD_ALIVE)


def _replace_the_planned_children(parent_id: str, keep: str) -> None:
    """The children that were only planned are deleted, the new one excepted.

    The new child is written before this runs: a re-plan that fails
    leaves the child that was planned in place, and the files of the old
    child are never there beside the new one.

    The lock of every old child is taken before its files are deleted:
    the approval of a child holds that lock, and so does the run of it.
    A child whose lock is held is live, and a re-plan refuses it and
    deletes nothing of it.  The lock of a child is given back when it is
    done, whatever the path out of it is.
    """
    from . import recipe_apply as _recipe_apply

    for child in _children_of(parent_id):
        child_id = str(child.get("recipe_id"))
        if child_id == keep:
            # The child that was just written is the one that stays.
            continue
        try:
            lock = _recipe_apply._take_lock(child_id)
        except WriteError as exc:
            if str(exc) != _recipe_apply.BUSY:
                raise
            # The child is approved, running or being approved: it is
            # live, and none of its files is deleted.
            raise WriteError(CHILD_ALIVE) from None
        try:
            # Under the lock the child is looked at again: the approval
            # of it may have been written while the lock was taken.
            if _is_live(child_id):
                raise WriteError(CHILD_ALIVE)
            for path in (
                store.recipe_path(child_id),
                store.recipe_approval_path(child_id),
            ):
                try:
                    path.unlink()
                except OSError:
                    pass
        finally:
            os.close(lock)


def _group_plans_of(
    loaded: Mapping[str, Any],
    values: Mapping[str, Any],
    step_plans: list[dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    """The member-add plans of a stage 2, with the param of every one.

    The file of the recipe names the param of every member-add, and the
    steps that stay are the ones whose param was given: the steps of the
    file and the plans of the stage 2 are in the same order.
    """
    file_steps = [
        step
        for step in loaded["steps"]
        if step.get("stage", 1) == 2
        and (step.get("when") is None or step.get("when") in values)
    ]
    pairs: list[tuple[str, dict[str, Any]]] = []
    for step, step_plan in zip(file_steps, step_plans):
        if step.get("verb") != "member-add" or step_plan.get("verb") != "member-add":
            continue
        names = step.get("names")
        param = str(names[0]) if isinstance(names, list) and names else ""
        pairs.append((param, step_plan))
    return pairs


def _account_of(step: Mapping[str, Any]) -> tuple[Any, Any, Any]:
    """The account a step of stage 2 aims at: its guid, its sid and its
    name."""
    target = step.get("target")
    if not isinstance(target, dict):
        return (None, None, None)
    if step.get("verb") in ("member-add", "member-remove"):
        return (
            target.get("member_guid"),
            target.get("member_sid"),
            target.get("member_sam"),
        )
    return (target.get("guid"), target.get("sid"), target.get("sam"))


def _account_of_the_user_create(parent: Mapping[str, Any]) -> str | None:
    """The account the step that creates it creates.

    The step of stage 1 that creates the account is the one the owner
    approved: its digest binds the name of the account and the OU it is
    created in.  The values of the record are a file the agent may
    write, so they never say what the account is.
    """
    steps = parent.get("steps")
    if not isinstance(steps, list):
        return None
    for step in steps:
        if not isinstance(step, dict) or step.get("verb") != "user-create":
            continue
        target = step.get("target")
        if not isinstance(target, dict):
            return None
        sam = target.get("sam")
        return sam if isinstance(sam, str) and sam else None
    return None


def plan_stage_two(
    parent_id: str,
    *,
    device: str | None = None,
    recipe: str | None = None,
    send: Any = None,
    devices: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Plan the second stage of an onboarding, after the first one confirmed.

    The parent is the record of the stage 1 of the onboarding: it must
    be a stage 1 of the onboarding recipe, its run must have confirmed
    it, and the domain controller must hold the account of the stage 1
    confirmed.  The second stage is a record of its own: it has its own
    approval, its own pending marker, its own receipt and its own lock.

    The steps of the second stage are the groups of the account and its
    enable, in the order of the file.  Every one of them aims at the
    account of the stage 1: the guid and the sid of the read of the
    account, and the account is disabled as the stage 1 created it.

    The ``device`` and the ``recipe`` are what the caller asked for: the
    ``after=`` of a plan names the stage 1 of the onboarding, and it
    names it on its own device.  They are None when the stage 2 is
    planned by the run of the stage 1 itself.
    """
    if not isinstance(parent_id, str) or store.PLAN_ID_RE.fullmatch(parent_id) is None:
        raise WriteError(RECORD_INVALID)
    parent = _read_record(parent_id)
    if parent.get("stage") != 1 or parent.get("stages") != 2:
        raise WriteError(PARENT_INVALID)
    shown = parent.get("recipe")
    if not isinstance(shown, dict) or shown.get("name") != ONBOARD_RECIPE:
        raise WriteError(PARENT_INVALID)
    if recipe is not None and recipe != ONBOARD_RECIPE:
        raise WriteError(AFTER_RECIPE)
    standing = str(parent.get("device"))
    if device is not None and device != standing:
        raise WriteError(AFTER_DEVICE)
    values = parent.get("values")
    if not isinstance(values, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in values.items()
    ):
        raise WriteError(RECORD_INVALID)
    # The account of the stage 2 is the account of the step that created
    # it: the record of the parent is a file the agent may write, and the
    # values of it say nothing about the account of the step.
    sam = _account_of_the_user_create(parent)
    if sam is None or sam != values.get("user"):
        raise WriteError(PARENT_INVALID)

    inventory_devices = plan.load_devices(devices)
    _standing_device(inventory_devices, standing)
    pdc = _pinned_pdc(parent, inventory_devices, standing)

    # The run of the stage 1 confirmed it: the receipt of the run says
    # so, and the domain controller holds the account confirmed.
    try:
        receipt = store.read_json(store.recipe_receipt_path(parent_id))
    except (OSError, ValueError):
        receipt = None
    if not isinstance(receipt, dict) or receipt.get("outcome") != "confirmed":
        raise WriteError(PARENT_NOT_CONFIRMED)
    _dc_holds_it_confirmed(parent, pdc, send=send)

    # One stage 2 at a time: a child that is more than planned is
    # refused, and a child that was only planned is replaced by the new
    # one once it is written.
    _check_no_live_child(parent_id)

    try:
        loaded = recipes.load_recipe(ONBOARD_RECIPE)
    except recipes.RecipeError as exc:
        raise WriteError(str(exc)) from None
    delegated = tuple(
        value
        for name, value in values.items()
        if loaded["params"].get(name, {}).get("kind") == "ou"
    )
    try:
        steps = recipes.resolve_stage(loaded, 2, values, delegated)
    except recipes.RecipeError as exc:
        raise WriteError(str(exc)) from None

    # The account of the stage 1: its guid, its sid and its state.  It is
    # disabled as the stage 1 created it.
    account = _read_the_account(standing, sam, pdc, send=send)
    if account["uac"] != NEW_ACCOUNT_UAC:
        raise WriteError(NOT_AS_STAGE_ONE)

    child_id = secrets.token_hex(16)
    step_plans: list[dict[str, Any]] = []
    for index, step in enumerate(steps):
        try:
            step_plan = plan.build_plan(
                standing,
                step["verb"],
                step["names"],
                step["value"],
                window=RECIPE_WINDOW_S,
                recipe_id=child_id,
                send=send,
                devices=inventory_devices,
                now=now,
            )
        except plan.WriteError as exc:
            raise WriteError(
                f"the step {index} of stage 2 ({step['verb']}) cannot be "
                f"planned: {exc}"
            ) from None
        guid, sid, name = _account_of(step_plan)
        if guid != account["guid"] or sid != account["sid"] or name != sam:
            # Every step of stage 2 aims at the account of the stage 1.
            raise WriteError(ACCOUNT_MISMATCH)
        step_plans.append(step_plan)

    # Two member-adds of one group are refused: the account would be
    # taken out of the same group twice.  The id of the group is what
    # tells two groups apart, and the id of the two of them is one.
    group_guids: dict[str, str] = {}
    for param, step_plan in _group_plans_of(loaded, values, step_plans):
        target = step_plan.get("target")
        guid = target.get("group_guid") if isinstance(target, dict) else None
        if isinstance(guid, str) and guid:
            group_guids[param] = guid
    _refuse_one_group_twice(group_guids)

    # Every step is pinned to one domain controller, as in stage 1.
    pdc_name = step_plans[0]["pdc"] if step_plans else str(getattr(pdc, "name", ""))
    for step_plan in step_plans:
        if step_plan["pdc"] != pdc_name:
            raise WriteError(PDC_MOVED)

    for index, step_plan in enumerate(step_plans):
        step_plan["step"] = index

    created = datetime.now(timezone.utc) if now is None else now
    record = {
        "v": 1,
        "recipe_id": child_id,
        "recipe": {
            "name": loaded["id"],
            "version": loaded["version"],
            "sha256": loaded["sha256"],
            "title": loaded["title"],
        },
        "device": standing,
        "pdc": pdc_name,
        "window": RECIPE_WINDOW_S,
        "values": dict(values),
        "steps": step_plans,
        "created_at": created.isoformat(),
        "stage": 2,
        "stages": 2,
        "parent": parent_id,
        "account": {"guid": account["guid"], "sid": account["sid"]},
    }
    store.write_json(store.recipe_path(child_id), record)

    # The child that was planned before is deleted now that the new one is
    # written: a re-plan that failed left it in place, and the files of
    # the old child are never there beside the new one.
    _replace_the_planned_children(parent_id, child_id)

    return {
        "result": "ok",
        "recipe_id": child_id,
        "recipe": loaded["id"],
        "device": standing,
        "pdc": pdc_name,
        "stage": 2,
        "stages": 2,
        "parent": parent_id,
        "steps": [
            {
                "step": step_plan["step"],
                "verb": step_plan["verb"],
                "risk": step_plan["risk"],
                "target": render.values(step_plan["target"]),
                "before": render.values(step_plan["before"]),
                "after": render.values(step_plan["after"]),
            }
            for step_plan in step_plans
        ],
        "risk": "HIGH" if any(step["risk"] == "HIGH" for step in step_plans) else "MED",
        "approve": (
            "sudo -u newton /usr/local/bin/newton-approve ad-recipe " + child_id
        ),
    }
