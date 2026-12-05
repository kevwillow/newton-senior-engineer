"""The Active Directory recipe files (1.6.2).

A recipe is a reviewed TOML file that plans a common Active Directory
job: it names the params the owner gives and the steps the recipe runs,
every step one verb of the write contract of ``ad/write/request.py``.

The files live in ``profiles/ad/recipes/``, and the loader finds them the
way ``fixes.py`` finds the fixes table of the audit: next to the
profiles of the platform, so an installed server finds them under
``NEWTON_HOME/profiles/ad/recipes``.

The file is checked whole when it loads, so a recipe that could never
plan is refused before it plans half of a domain: a step of a verb that
is not a recipe verb, a step whose names are not the arity of its verb,
a param of a kind the verb cannot take, a ``when`` that names no
optional param, an optional param no ``when`` names, a step that takes
an optional param and does not drop it and a recipe whose every step is
dropped are all refusals.

A script recipe (1.6.3) holds no step: planning it answers the owner
with the reviewed commands they run themselves (``write/recipe_script``).
The one script recipe is ``ad-department-ou``, and a script recipe of
other params is refused.

A refusal of the file names the recipe and the key.  A refusal of a
value names the param and never the value: a name of the directory is
data that never reaches a message.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any, Mapping, Sequence

from .. import probes
from .write import plan as write_plan
from .write import request


class RecipeError(Exception):
    """An AD recipe file, or a value for one of its params, is refused.

    The message names the recipe and the key, or the param, and never the
    value the caller gave.
    """


#: The id of a recipe: the file stem and the ``id`` key are the same.
RECIPE_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")

#: The name of a param.
PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

#: The keys of the header of a recipe file.
HEADER_KEYS = frozenset(
    {"id", "platform", "version", "title", "summary", "tier", "params", "steps"}
)

#: The keys of a param.
PARAM_KEYS = frozenset({"kind", "help", "optional"})

#: The keys of a step.
STEP_KEYS = frozenset({"kind", "verb", "names", "value", "when", "stage"})

#: The stages a step of a recipe may carry.  A step of stage 1 runs
#: first and is approved on its own; a step of stage 2 runs after the
#: domain controller confirmed stage 1, and is a second approval.
STAGES: tuple[int, ...] = (1, 2)

#: The verbs a step of stage 2 may carry: the groups of the account and
#: its enable.  The account itself is created in stage 1.
STAGE_TWO_VERBS: tuple[str, ...] = ("member-add", "enable")

#: The only platform of a recipe of 1.6.2.
PLATFORMS: tuple[str, ...] = ("ad",)

#: The tiers of a recipe.  A ``newton`` recipe holds steps Newton plans,
#: the owner approves and Newton runs.  A ``script`` recipe (1.6.3) holds
#: no step: planning it answers the owner with the reviewed commands
#: they run as their own admin, and Newton never runs them.
TIERS: tuple[str, ...] = ("newton", "script")

#: The only step kind of 1.6.2.
STEP_KINDS: tuple[str, ...] = ("ad",)

#: The kinds a param may have.  ``ou_name`` (1.6.3) is the name of a new
#: OU: only the script recipe ``ad-department-ou`` takes one, since no
#: verb of the write contract creates an OU.
PARAM_KINDS: tuple[str, ...] = ("sam", "group", "ou", "ou_name")

#: The params of a script recipe, in the order of the file: the one
#: script recipe of 1.6.3 creates a department OU under a delegated OU.
#: This is one script recipe, not an engine: a script recipe of other
#: params is refused.
SCRIPT_PARAMS: tuple[tuple[str, str], ...] = (("parent", "ou"), ("ou_name", "ou_name"))

#: The name of a new OU: 1 to 64 characters of ASCII letters, digits,
#: ``.``, ``_``, ``-`` and space, starting and ending with a letter or a
#: digit.  It is an allow-list: a quote, ``$``, a backtick, a backslash,
#: the DN specials ``, + " \ < > ; = #``, a control character and every
#: non-ASCII character are refused by construction, so the name can be
#: put in a command without an escaper.  It is applied with
#: ``fullmatch`` (``$`` would accept a trailing newline), and two spaces
#: in a row are refused on top of it.
OU_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._ -]{0,62}[A-Za-z0-9])?", re.ASCII)

#: The refusal of a name of a new OU: it names the rule, never the value.
OU_NAME_RULE = (
    "1 to 64 characters of letters, digits, '.', '_', '-' and single "
    "spaces, starting and ending with a letter or digit"
)

#: The verbs a recipe step may carry.  The ten verbs of the contract are
#: not all of them: ``uac-clear``, ``enc-types``, ``maq`` and ``unlock``
#: are no recipe verbs.
VERBS: tuple[str, ...] = (
    "disable",
    "enable",
    "member-add",
    "member-remove",
    "move",
    "user-create",
)

#: The params that may be optional.  A recipe names at most five groups.
OPTIONAL_PARAMS: tuple[str, ...] = ("group1", "group2", "group3", "group4", "group5")

#: The biggest number of steps of a recipe: every step is one signature
#: the owner approves, and the DC checks every step on its own.
MAX_STEPS = 7

MAX_TITLE = 80
MAX_SUMMARY = 400
MAX_HELP = 200

#: The refusal of an ``ou`` param on a write entry that lists no
#: delegated OU at all.
NO_DELEGATED_OUS = (
    "the write entry lists no delegated_ous; run the write setup again and "
    "copy its delegated_ous line into the entry"
)

#: The refusal of a group that is named twice.
GROUP_TWICE = "a group is named twice"

#: The refusal of a value name the recipe does not declare.  The name
#: itself is not in the message: it is a name the caller sent, and a
#: name of the directory is data that never reaches a message.
UNKNOWN_VALUE_NAME = "a value name is not a param of this recipe"


def recipes_dir() -> Path:
    """The directory the AD recipe files live in.

    It sits next to the profiles of the platform, the way the fixes table
    of the audit does: the launcher installs it there and the installed
    server finds it there.
    """
    return Path(probes.manifest_path()).parent.parent / "ad" / "recipes"


def _refuse(recipe_id: str, message: str) -> RecipeError:
    """A refusal of a recipe file."""
    return RecipeError(f"recipe {recipe_id}: {message}")


def _text(value: Any, limit: int, what: str, recipe_id: str) -> str:
    """One line of printable text."""
    if not isinstance(value, str):
        raise _refuse(recipe_id, f"the {what} must be text")
    if len(value) > limit:
        raise _refuse(recipe_id, f"the {what} is longer than {limit} characters")
    if not value.isprintable():
        raise _refuse(recipe_id, f"the {what} is not printable")
    return value


def _unknown_keys(keys: Any, allowed: frozenset[str], what: str, recipe_id: str) -> None:
    """Refuse a key Newton does not know."""
    unknown = sorted(set(keys) - allowed)
    if unknown:
        raise _refuse(recipe_id, f"unknown key(s) in {what}: {', '.join(unknown)}")


def _arity_of(verb: str) -> int:
    """The number of names the verb of the write contract takes."""
    if verb in write_plan.TWO_NAMES:
        return 2
    if verb in write_plan.NO_NAMES:
        return 0
    return 1


def _check_param(recipe_id: str, name: str, spec: Any) -> dict[str, Any]:
    """One param of the recipe, checked."""
    if not PARAM_NAME_RE.fullmatch(name):
        raise _refuse(
            recipe_id,
            f"the param name {name!r} must match [a-z][a-z0-9_]{{0,31}}",
        )
    if not isinstance(spec, dict):
        raise _refuse(recipe_id, f"the param {name!r} must be a table")
    _unknown_keys(spec, PARAM_KEYS, f"the param {name!r}", recipe_id)
    kind = spec.get("kind")
    if not isinstance(kind, str) or kind not in PARAM_KINDS:
        raise _refuse(
            recipe_id,
            f"the param {name!r} has the unknown kind {kind!r} "
            f"(1.6.2 knows {', '.join(PARAM_KINDS)})",
        )
    help_text = spec.get("help")
    if not isinstance(help_text, str) or not help_text:
        raise _refuse(recipe_id, f"the param {name!r} needs a help text")
    _text(help_text, MAX_HELP, f"help of the param {name!r}", recipe_id)
    optional = spec.get("optional", False)
    if not isinstance(optional, bool):
        raise _refuse(recipe_id, f"the optional of the param {name!r} must be true or false")
    if optional and name not in OPTIONAL_PARAMS:
        raise _refuse(
            recipe_id,
            f"the param {name!r} may not be optional: only "
            f"{', '.join(OPTIONAL_PARAMS)} may be",
        )
    return {"kind": kind, "help": help_text, "optional": optional}


def _check_step(
    recipe_id: str, index: int, step: Any, params: Mapping[str, dict[str, Any]]
) -> dict[str, Any]:
    """One step of the recipe, checked."""
    if not isinstance(step, dict):
        raise _refuse(recipe_id, f"the step {index} must be a table")
    _unknown_keys(step, STEP_KEYS, f"the step {index}", recipe_id)
    kind = step.get("kind")
    if kind not in STEP_KINDS:
        raise _refuse(
            recipe_id,
            f"the step {index} has the unknown kind {kind!r} "
            f"(1.6.2 knows {', '.join(STEP_KINDS)})",
        )
    verb = step.get("verb")
    if not isinstance(verb, str) or verb not in VERBS:
        raise _refuse(
            recipe_id,
            f"the verb {verb!r} of the step {index} is not one of the verbs of "
            f"a recipe ({', '.join(VERBS)})",
        )
    raw_names = step.get("names")
    if not isinstance(raw_names, list) or not all(
        isinstance(name, str) for name in raw_names
    ):
        raise _refuse(recipe_id, f"the names of the step {index} must be a list of names")
    names: list[str] = []
    for name in raw_names:
        if name not in params:
            raise _refuse(recipe_id, f"the step {index} names the param {name!r}, which is not one")
        if params[name]["kind"] == "ou":
            raise _refuse(
                recipe_id,
                f"the step {index} names the param {name!r}, which is an OU: "
                "an OU is the value of a step, never a name of its target",
            )
        names.append(name)
    if len(names) != _arity_of(verb):
        raise _refuse(
            recipe_id,
            f"the verb {verb} of the step {index} takes {_arity_of(verb)} name(s) "
            "of the target",
        )
    checked: dict[str, Any] = {"kind": kind, "verb": verb, "names": names}
    # Every step carries the stage it runs in: stage 1 when the file does
    # not name one.
    checked["stage"] = 1
    if "value" in step:
        value_param = step["value"]
        if not isinstance(value_param, str) or not value_param:
            raise _refuse(recipe_id, f"the value of the step {index} must name a param")
        if value_param not in params:
            raise _refuse(
                recipe_id,
                f"the step {index} names the param {value_param!r} as its value, "
                "which is not one",
            )
        if verb in ("move", "user-create") and params[value_param]["kind"] != "ou":
            raise _refuse(
                recipe_id,
                f"the value of the step {index} is the param {value_param!r}, "
                "which is not an OU: a move and a user-create take an OU",
            )
        checked["value"] = value_param
    if "when" in step:
        when = step["when"]
        if not isinstance(when, str) or not when:
            raise _refuse(recipe_id, f"the when of the step {index} must name a param")
        if when not in params:
            raise _refuse(
                recipe_id,
                f"the step {index} names the param {when!r} as its when, which is not one",
            )
        if not params[when]["optional"]:
            raise _refuse(
                recipe_id,
                f"the when of the step {index} names the param {when!r}, which is "
                "not optional: only an optional param may drop a step",
            )
        checked["when"] = when
    if "stage" in step:
        stage = step["stage"]
        if isinstance(stage, bool) or not isinstance(stage, int) or stage not in STAGES:
            raise _refuse(
                recipe_id,
                f"the stage of the step {index} must be one of the stages of "
                f"a recipe ({', '.join(str(one) for one in STAGES)})",
            )
        checked["stage"] = stage

    # A step that takes an optional param must drop it: the param is the
    # target of the step, and a step whose target is not given is a step
    # that cannot be planned.  A step drops one param at most.
    taken = [name for name in names if params[name]["optional"]]
    if "value" in checked and params[checked["value"]]["optional"]:
        taken.append(checked["value"])
    if len(taken) > 1:
        raise _refuse(
            recipe_id,
            f"the step {index} takes the optional params {taken[0]!r} and "
            f"{taken[1]!r}: a step takes one optional param at most",
        )
    if taken and checked.get("when") != taken[0]:
        raise _refuse(
            recipe_id,
            f"the step {index} takes the optional param {taken[0]!r} and does "
            "not drop it: a step that takes an optional param must name it "
            "as its when",
        )
    return checked


def _check(recipe_id: str, data: Any) -> dict[str, Any]:
    """The recipe of a parsed file, checked."""
    if not isinstance(data, dict):
        raise _refuse(recipe_id, "the file is not a table")
    _unknown_keys(data, HEADER_KEYS, "the header", recipe_id)
    for key in ("id", "platform", "version", "title", "summary", "tier"):
        if key not in data:
            raise _refuse(recipe_id, f"the header needs {key}")
    file_id = data["id"]
    if not isinstance(file_id, str) or not RECIPE_ID_RE.fullmatch(file_id):
        raise _refuse(recipe_id, "the id must match [a-z][a-z0-9-]{0,31}")
    if file_id != recipe_id:
        raise _refuse(
            recipe_id,
            f"the id of the file is {file_id!r}, which is not the name of the file",
        )
    if data["platform"] not in PLATFORMS:
        raise _refuse(
            recipe_id,
            f"the platform {data['platform']!r} is not known in 1.6.2 "
            f"({', '.join(PLATFORMS)})",
        )
    version = data["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise _refuse(recipe_id, "the version must be an integer of 1 or more")
    if data["tier"] not in TIERS:
        raise _refuse(
            recipe_id,
            f"the tier {data['tier']!r} is not one of the tiers of 1.6.2 "
            f"({', '.join(TIERS)})",
        )
    title = _text(data["title"], MAX_TITLE, "title", recipe_id)
    summary = _text(data["summary"], MAX_SUMMARY, "summary", recipe_id)

    raw_params = data["params"] if "params" in data else {}
    if not isinstance(raw_params, dict):
        raise _refuse(recipe_id, "the params must be a table")
    params: dict[str, dict[str, Any]] = {}
    for name, spec in raw_params.items():
        params[name] = _check_param(recipe_id, name, spec)

    if data["tier"] == "script":
        return _check_script(recipe_id, data, version, title, summary, params)

    for name, spec in params.items():
        if spec["kind"] == "ou_name":
            raise _refuse(
                recipe_id,
                f"the param {name!r} is the name of a new OU: only a script "
                "recipe takes one, no verb of a recipe creates an OU",
            )
    if "steps" not in data:
        raise _refuse(recipe_id, "the header needs steps")
    raw_steps = data["steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise _refuse(recipe_id, "the recipe needs a step")
    if len(raw_steps) > MAX_STEPS:
        raise _refuse(
            recipe_id,
            f"the recipe holds {len(raw_steps)} steps: it may hold {MAX_STEPS} at most",
        )
    steps = [
        _check_step(recipe_id, index, step, params)
        for index, step in enumerate(raw_steps)
    ]

    # The stages of the recipe: a recipe that holds stage 2 holds stage 1
    # too, the steps of stage 1 come first in the file, the account is
    # created in stage 1, and stage 2 holds the groups of the account and
    # its enable.
    stages = {step.get("stage", 1) for step in steps}
    if 2 in stages and 1 not in stages:
        raise _refuse(
            recipe_id,
            "the recipe holds steps of stage 2 and no step of stage 1: "
            "stage 1 comes first",
        )
    seen_stage_two = False
    for index, step in enumerate(steps):
        stage = step.get("stage", 1)
        if stage != 2:
            if seen_stage_two:
                raise _refuse(
                    recipe_id,
                    f"the step {index} is a step of stage 1 and comes after "
                    "a step of stage 2: the steps of stage 1 come first",
                )
            continue
        seen_stage_two = True
        if step["verb"] == "user-create":
            raise _refuse(
                recipe_id,
                f"the step {index} is a user-create and may not be a step of "
                "stage 2: the account is created in stage 1",
            )
        if step["verb"] not in STAGE_TWO_VERBS:
            raise _refuse(
                recipe_id,
                f"the step {index} is a step of stage 2 and the verb "
                f"{step['verb']!r} is no verb of stage 2 "
                f"({', '.join(STAGE_TWO_VERBS)})",
            )

    # Every optional param is the when of a step: an optional param that
    # no step drops is a param the owner may leave out for nothing.
    whenned = {step["when"] for step in steps if "when" in step}
    for name, spec in params.items():
        if spec["optional"] and name not in whenned:
            raise _refuse(
                recipe_id,
                f"the param {name!r} is optional and no step drops it: a step must "
                f"name it as its when",
            )

    # A recipe runs at least one step: the steps that are never dropped.
    if all("when" in step for step in steps):
        raise _refuse(
            recipe_id,
            "the recipe needs a step that is always run: every step of it "
            "drops an optional param",
        )

    return {
        "id": file_id,
        "platform": data["platform"],
        "version": version,
        "title": title,
        "summary": summary,
        "tier": data["tier"],
        "params": params,
        "steps": steps,
    }


def _check_script(
    recipe_id: str,
    data: Mapping[str, Any],
    version: int,
    title: str,
    summary: str,
    params: Mapping[str, dict[str, Any]],
) -> dict[str, Any]:
    """A script recipe, checked: no step, and exactly the params of the
    department OU recipe.

    Newton never runs a script recipe, so it holds no steps key at all,
    not even an empty one.
    """
    if "steps" in data:
        raise _refuse(
            recipe_id,
            "a script recipe holds no step: the owner runs its commands, "
            "Newton runs nothing",
        )
    shape = tuple(
        (name, spec["kind"]) for name, spec in params.items() if not spec["optional"]
    )
    if shape != SCRIPT_PARAMS or len(params) != len(SCRIPT_PARAMS):
        raise _refuse(
            recipe_id,
            "a script recipe takes exactly the params parent (kind ou) and "
            "ou_name (kind ou_name)",
        )
    return {
        "id": data["id"],
        "platform": data["platform"],
        "version": version,
        "title": title,
        "summary": summary,
        "tier": data["tier"],
        "params": dict(params),
        "steps": [],
    }


def _parse(recipe_id: str, raw: bytes) -> dict[str, Any]:
    """The recipe of the bytes of one file."""
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _refuse(recipe_id, f"the file is not a valid table ({exc})") from exc
    recipe = _check(recipe_id, data)
    recipe["sha256"] = hashlib.sha256(raw).hexdigest()
    return recipe


def load_recipe(name: str) -> dict[str, Any]:
    """Load and check one recipe file.

    The name is checked against the recipe id shape BEFORE any path is
    built, so a name that walks out of the recipes directory never
    reaches the disk.  The file is then read, parsed and checked; the
    recipe carries the ``sha256`` of its bytes, so a record says which
    file it came from.

    A refused name is not echoed: the message names the shape the name
    must have, and the name itself is data that never reaches a message.
    """
    if not isinstance(name, str) or not RECIPE_ID_RE.fullmatch(name):
        raise RecipeError("the recipe id must match [a-z][a-z0-9-]{0,31}")
    path = recipes_dir() / f"{name}.toml"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise _refuse(name, "the file cannot be read") from exc
    return _parse(name, raw)


def list_recipes() -> list[dict[str, Any]]:
    """Every recipe file, sorted by id.

    A file that does not load is listed as ``{"id": <stem>, "error":
    <message>}``: it is never skipped silently, so the owner sees that a
    recipe file is broken.
    """
    listed: list[dict[str, Any]] = []
    directory = recipes_dir()
    if not directory.is_dir():
        return listed
    for path in sorted(directory.glob("*.toml")):
        stem = path.stem
        try:
            listed.append(load_recipe(stem))
        except RecipeError as exc:
            listed.append({"id": stem, "error": str(exc)})
    return listed


def listing() -> list[dict[str, Any]]:
    """Every recipe of the installer, with its params and its steps.

    A file that does not load is listed with its error, so the owner
    sees that a recipe file is broken.
    """
    listed: list[dict[str, Any]] = []
    for entry in list_recipes():
        if "error" in entry:
            listed.append({"name": entry["id"], "error": entry["error"]})
            continue
        listed.append(
            {
                "name": entry["id"],
                "title": entry["title"],
                "summary": entry["summary"],
                "version": entry["version"],
                "tier": entry["tier"],
                "params": [
                    {
                        "name": name,
                        "kind": spec["kind"],
                        "help": spec["help"],
                        "optional": spec["optional"],
                    }
                    for name, spec in entry["params"].items()
                ],
                "steps": [
                    {"verb": step["verb"], "names": list(step["names"])}
                    for step in entry["steps"]
                ],
            }
        )
    return listed


# ---- the values ------------------------------------------------------------


def _is_sam(value: str) -> bool:
    """True when the value is a name of the write contract.

    A sam is 1 to 20 characters of lower-case letters, digits, ``.``,
    ``_`` and ``-``: no ``$``, so a computer's name cannot be named.
    """
    return request.SAM_RE.fullmatch(value) is not None


def is_ou_name(value: Any) -> bool:
    """True when the value is an allowed name of a new OU.

    ``fullmatch`` with the ASCII flag, and no two spaces in a row: see
    ``OU_NAME_RE``.
    """
    return (
        isinstance(value, str)
        and OU_NAME_RE.fullmatch(value) is not None
        and "  " not in value
    )


def _is_guid(value: str) -> bool:
    """True when the value is a guid of the write contract."""
    return request.GUID_RE.fullmatch(value) is not None


def resolved_values(
    recipe: Mapping[str, Any],
    values: Mapping[str, str] | None,
    delegated_ous: Sequence[str] = (),
) -> dict[str, str]:
    """The values of the recipe, checked and resolved.

    Every value is checked by the kind of its param before anything else
    happens, and a refusal names the param and never the value.  An
    ``ou`` value is a guid of one of the delegated OUs of the write
    entry, and a group named twice across the optional group params is
    refused: the recipe would take the account out of the same group
    twice.

    The directory compares the names of its objects without their case, so
    a group named in any case is the same group: the name of a group is
    folded before it is read, and the folded name decides whether two
    params name one group.  ``Sales`` and ``sales`` in two params are one
    group, and they are refused.

    A value name the recipe does not declare is refused without its
    name: the name is a name the caller sent, and it never reaches a
    message.

    A param that was not given is a param whose key is absent: an empty
    value is a value, and it fails the kind of its param like any other
    value does.
    """
    params: Mapping[str, dict[str, Any]] = recipe["params"]
    given: Mapping[str, Any] = values if values is not None else {}
    if not isinstance(given, Mapping):
        raise RecipeError("the values must be a dict or None")
    for name in given:
        if not isinstance(name, str):
            raise RecipeError("the value names must be text")
    extra = [name for name in given if name not in params]
    if extra:
        # The name is not echoed: it is a name the agent sent, and it
        # never reaches a message.
        raise RecipeError(UNKNOWN_VALUE_NAME)
    missing = sorted(
        name for name, spec in params.items() if name not in given and not spec["optional"]
    )
    if missing:
        raise RecipeError(f"missing value for param(s): {', '.join(missing)}")

    resolved: dict[str, str] = {}
    groups: dict[str, str] = {}
    for name, spec in params.items():
        if name not in given:
            continue
        value = given[name]
        if not isinstance(value, str):
            raise RecipeError(f"param {name}: the value must be text")
        kind = spec["kind"]
        if kind == "ou_name":
            # The name of a new OU is kept as the owner wrote it: it is
            # not folded and not trimmed, so the owner sees exactly what
            # they typed.
            if not is_ou_name(value):
                raise RecipeError(f"param {name}: {OU_NAME_RULE}")
            resolved[name] = value
            continue
        if kind in ("sam", "group"):
            # The directory compares names without their case: the name of
            # a group is folded before it is read, and the name of an
            # account is the name the owner wrote.
            named = value.lower() if kind == "group" else value
            if not _is_sam(named):
                raise RecipeError(
                    f"param {name}: the value is not a name of the write contract: "
                    "1 to 20 characters of lower-case letters, digits, '.', '_' "
                    "and '-', starting with a letter or a digit"
                )
        else:  # ou
            if not delegated_ous:
                raise RecipeError(f"param {name}: {NO_DELEGATED_OUS}")
            # The guid of the write contract is lower case, and the
            # delegated OUs of the entry are stored lower case: the value
            # is folded before it is compared with either of them.
            value = value.lower()
            if not _is_guid(value):
                raise RecipeError(
                    f"param {name}: the value is not a guid of an OU"
                )
            if value not in {guid.lower() for guid in delegated_ous}:
                raise RecipeError(
                    f"param {name}: the value is not one of the delegated OUs of "
                    "the write entry"
                )
        if kind == "group":
            value = value.lower()
        if kind == "group" and name in OPTIONAL_PARAMS:
            # The folded name decides: the directory compares names
            # without their case, so two spellings are one group.
            if value in groups:
                raise RecipeError(GROUP_TWICE)
            groups[value] = name
        resolved[name] = value
    return resolved


def resolve(
    recipe: Mapping[str, Any],
    values: Mapping[str, str] | None,
    delegated_ous: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """The steps of the recipe, with the values filled in.

    A step whose ``when`` names an optional param that was not given is
    dropped, and the order of the file is kept: the order of the steps
    is the order the recipe runs them in.  Every step carries the stage
    it runs in: a step of stage 1 runs first and is approved on its own,
    a step of stage 2 runs after the domain controller confirmed stage 1.
    """
    resolved = resolved_values(recipe, values, delegated_ous)
    steps: list[dict[str, Any]] = []
    for step in recipe["steps"]:
        when = step.get("when")
        if when is not None and when not in resolved:
            continue
        names = [resolved[name] for name in step["names"]]
        if "value" in step:
            value_param = step["value"]
            if value_param not in resolved:
                raise RecipeError(f"param {value_param}: the value is not given")
            value = resolved[value_param]
        else:
            value = None
        steps.append(
            {
                "verb": step["verb"],
                "names": names,
                "value": value,
                "stage": step.get("stage", 1),
            }
        )
    return steps


def resolve_stage(
    recipe: Mapping[str, Any],
    stage: int,
    values: Mapping[str, str] | None,
    delegated_ous: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """The steps of one stage of the recipe, with the values filled in.

    The steps of the other stages are dropped, and the order of the file
    is kept among the steps that stay: the stages run in the order of the
    file, and each of them is approved on its own.
    """
    if isinstance(stage, bool) or not isinstance(stage, int):
        raise RecipeError("the stage of a recipe must be an integer")
    return [
        step
        for step in resolve(recipe, values, delegated_ous)
        if step["stage"] == stage
    ]


def stages_of(recipe: Mapping[str, Any]) -> tuple[int, ...]:
    """The stages the recipe holds, in the order they run in.

    A recipe that holds no stage is a one-stage recipe: every one of its
    steps runs in stage 1.
    """
    stages = {int(step.get("stage", 1)) for step in recipe["steps"]}
    return tuple(sorted(stages)) or (1,)


def is_two_stage(recipe: Mapping[str, Any]) -> bool:
    """Whether the recipe holds a second stage.

    A recipe that holds stage 2 holds stage 1 too, and each of its stages
    is approved on its own.
    """
    return 2 in stages_of(recipe)


def named_twice(
    recipe: Mapping[str, Any], values: Mapping[str, str] | None
) -> tuple[str, str] | None:
    """The two params of the recipe that name the same group.

    The params are the optional group params of the recipe, and the
    refusal names them and never the value: a name of the directory is
    data that never reaches a message.  A value that is not text is no
    value of a group param, and the kind of the param refuses it.

    The directory compares names without their case, so the folded name
    decides: ``Sales`` and ``sales`` are one group.
    """
    given = values if values is not None else {}
    if not isinstance(given, Mapping):
        return None
    seen: dict[str, str] = {}
    for name, spec in recipe["params"].items():
        if spec["kind"] != "group" or name not in given:
            continue
        value = given[name]
        if not isinstance(value, str):
            continue
        folded = value.lower()
        if folded in seen:
            return (seen[folded], name)
        seen[folded] = name
    return None

