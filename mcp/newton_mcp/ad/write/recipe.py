"""The record of an Active Directory recipe (1.6.2).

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
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any, Mapping

from .. import recipes
from . import inventory, plan, render, store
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
#: built yet, and so is the handling of its password.
ONBOARDING_NOT_BUILT = "onboarding is not built yet"

#: The refusal of a domain controller that changed while the recipe was
#: being planned.
PDC_MOVED = (
    "the PDC emulator role moved while the recipe was being planned; "
    "plan it again"
)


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
    """
    inventory_devices = plan.load_devices(devices)
    dcs = inventory.domain_dcs(inventory_devices, domain)
    if not dcs:
        raise WriteError("the domain has no write entry")
    standing = _standing_device(inventory_devices, domain)

    try:
        recipe = recipes.load_recipe(name)
        delegated_ous = tuple(getattr(standing, "delegated_ous", ()) or ())
        resolved = recipes.resolved_values(recipe, values, delegated_ous)
        steps = recipes.resolve(recipe, values, delegated_ous)
    except recipes.RecipeError as exc:
        raise WriteError(str(exc)) from None

    for step in steps:
        if step["verb"] == "user-create":
            # The onboarding is not built yet: its password handling and
            # its second stage are not.  The recipe is refused here,
            # before anything is read of the domain, so no password is
            # ever planned into a record.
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
    store.write_json(store.recipe_path(recipe_id), record)

    return {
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
