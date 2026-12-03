"""The AD change plan (DESIGN-1.4 section 1, SPEC-1.4-REQUEST).

A plan is built from two reads of the domain controller: the first one
resolves the names to ids, the second one takes the before-image.  The
plan holds the verb, the target by id, the before- and after-images, the
risk and the window, and it is written under the state directory with
mode 0600.

The plan never carries a filter, a DN or free text: everything in it is
an id, an int or one of the words of the contract.

For a ``user-create`` the plan holds the password Newton generated.  It
is written in the plan file and nowhere else: it never reaches a tool
result, a receipt or a log.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from ...adapters.ssh_cli import RunnerRefused
from . import inventory, request, store, transport
from .errors import WriteError


#: The function that sends one request to one helper.
Send = Callable[[Any, Mapping[str, Any]], dict[str, Any]]

#: The undo window of a plan, in seconds (SPEC-1.4-REQUEST section 2).
DEFAULT_WINDOW_S = 600

#: The length of the password of a user-create.
PASSWORD_LENGTH = 24

#: The printable set of section 2: 0x21..0x7e, without the backslash.
#: The terminal prints a literal backslash as two, so a password holding
#: one would reach the owner as another password.
PASSWORD_ALPHABET = "".join(
    chr(code) for code in range(0x21, 0x7F) if chr(code) != "\\"
)

#: The verbs that take one name.
ONE_NAME = (
    "uac-clear",
    "disable",
    "enable",
    "enc-types",
    "unlock",
    "user-create",
    "move",
)

#: The verbs that take two names.
TWO_NAMES = ("member-add", "member-remove")

#: The verbs that take no name.
NO_NAMES = ("maq",)


def load_devices(devices: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The inventory, or the one the caller passes."""
    if devices is not None:
        return devices
    from ...server import load_inventory

    return load_inventory()


def _names(target_names: Any) -> list[str]:
    """The names of the target, as a list of text."""
    if target_names is None:
        return []
    if isinstance(target_names, str) or not isinstance(target_names, Sequence):
        raise WriteError("the names of the target must be a list")
    names: list[str] = []
    for name in target_names:
        if not isinstance(name, str):
            raise WriteError("a name of the target is not text")
        names.append(name)
    return names


#: The refusal of a name outside the sam pattern names the pattern: the
#: agent can then write a mixed-case name in lowercase (both helpers compare
#: names without their case) and knows that some names cannot be named.
SAM_PATTERN_REFUSAL = (
    "a name of the target is outside the sam pattern: a name is 1 to 20 "
    "characters of lowercase letters, digits, '.', '_' and '-', starting "
    "with a letter or a digit (a computer's name ends in $). Write a "
    "mixed-case name in lowercase (JSmith as jsmith): the directory compares "
    "names without their case. A name with a space or any other character "
    "cannot be named: change that object with the admin tools."
)


def _check_names(verb: str, names: list[str]) -> None:
    """The names of the target: the right count, and every one a sam."""
    if verb in TWO_NAMES:
        expected = 2
    elif verb in NO_NAMES:
        expected = 0
    else:
        expected = 1
    if len(names) != expected:
        raise WriteError(
            f"the verb {verb} takes {expected} name(s) of the target"
        )
    for name in names:
        if (
            request.SAM_RE.fullmatch(name) is None
            and request.COMPUTER_SAM_RE.fullmatch(name) is None
        ):
            raise WriteError(SAM_PATTERN_REFUSAL)


#: TRUSTED_FOR_DELEGATION: the directory lets only a holder of
#: SeEnableDelegationPrivilege change it (measured 2026-11-13, LDAP error 50).
TRUSTED_FOR_DELEGATION = 524288

TRUST_BIT_REFUSAL = (
    "Newton does not clear bit 524288 (TRUSTED_FOR_DELEGATION): the "
    "directory lets only a holder of SeEnableDelegationPrivilege change it, "
    "and the write account does not hold that privilege by design. Clear it "
    "with the Active Directory admin tools."
)


def _check_value(verb: str, value: Any) -> None:
    """The value of the change: an int or a guid, where the verb needs one."""
    if verb == "uac-clear":
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value not in request.UAC_CLEAR_BITS
        ):
            raise WriteError("the bit is not one of the bits of the table")
        if value == TRUSTED_FOR_DELEGATION:
            raise WriteError(TRUST_BIT_REFUSAL)
    elif verb == "enc-types":
        if not isinstance(value, int) or isinstance(value, bool):
            raise WriteError("the encryption types must be an integer")
    elif verb == "maq":
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 0 <= value <= 1000
        ):
            raise WriteError("the quota must be an integer from 0 to 1000")
    elif verb in ("move", "user-create"):
        if not isinstance(value, str) or request.GUID_RE.fullmatch(value) is None:
            raise WriteError("the value must be a guid")
    elif value is not None:
        raise WriteError("this verb takes no value")


def _read_target(
    verb: str,
    names: list[str],
    value: Any,
    devices: Mapping[str, Any],
    domain: str,
) -> dict[str, Any]:
    """The target of the first read: the names, or the guid the verb needs."""
    if verb in TWO_NAMES:
        return {"group_sam": names[0], "member_sam": names[1]}
    if verb == "maq":
        return {"guid": inventory.domain_guid(devices, domain)}
    if verb == "user-create":
        return {"parent_guid": value, "sam": names[0]}
    return {"sam": names[0]}


def _pdc_of(dcs: list[Any], answers: Mapping[str, Any]) -> Any | None:
    """The domain controller of the domain, by the read facts."""
    for device in dcs:
        facts = answers.get(device.name, {}).get("facts") or {}
        if not isinstance(facts, dict):
            continue
        for one in facts.values():
            if isinstance(one, dict) and one.get("pdc") is True:
                return device
    return None


def _full_target(verb: str, ids: Mapping[str, Any], value: Any) -> dict[str, Any]:
    """The target of the request: the ids of the object, and what the verb adds."""
    target = dict(ids)
    if verb == "uac-clear":
        target["bit"] = value
    return target


#: The verbs whose before-image must be one the outcome read shows too.
_READ_BEFORE_VERBS = frozenset({"uac-clear", "disable", "enable", "maq", "move"})


def _after(verb: str, before: Mapping[str, Any], value: Any) -> dict[str, Any]:
    """The after-image of the change."""
    if verb == "uac-clear":
        return {"uac": int(before["uac"]) & ~int(value)}
    if verb == "disable":
        return {"uac": int(before["uac"]) | request.ACCOUNTDISABLE}
    if verb == "enable":
        return {"uac": int(before["uac"]) & ~request.ACCOUNTDISABLE}
    if verb == "enc-types":
        return {"etypes": value}
    if verb == "unlock":
        return {"lockout": 0}
    if verb == "member-add":
        if before.get("member") != "absent":
            raise WriteError("the member is already in the group")
        return {"member": "present"}
    if verb == "member-remove":
        if before.get("member") != "present":
            raise WriteError("the member is not in the group")
        return {"member": "absent"}
    if verb == "maq":
        return {"maq": value}
    if verb == "user-create":
        if before.get("object") != "absent":
            raise WriteError("an object with that name is already there")
        return {"object": "present"}
    if verb == "move":
        return {"parent": value}
    raise WriteError("the verb is not one of the verbs of the contract")


def _check_facts(
    verb: str,
    target: Mapping[str, Any],
    facts: Mapping[str, Any],
) -> None:
    """The rules of the table and of section 5 that the facts answer."""
    for one in facts.values():
        if not isinstance(one, dict):
            continue
        privileged = one.get("privileged") is True
        dc_account = one.get("dc_account") is True
        classes = [str(item) for item in one.get("object_class") or []]
        if privileged and verb not in ("uac-clear", "enc-types", "unlock"):
            raise WriteError(
                "the target is privileged; only uac-clear, enc-types and "
                "unlock are allowed on it"
            )
        if dc_account:
            if verb in ("disable", "move"):
                raise WriteError(
                    "a domain controller account is never disabled or moved"
                )
            if verb == "uac-clear" and target.get("bit") == 524288:
                raise WriteError(
                    "the trust bit is never cleared on a domain controller account"
                )
        if verb in ("disable", "enable") and not (
            {"user", "computer"} & set(classes)
        ):
            raise WriteError("only a user or a computer may be disabled or enabled")
        if verb == "maq" and "domainDNS" not in classes:
            raise WriteError("the target of a maq is the domain head")


def _risk(verb: str, facts: Mapping[str, Any]) -> str:
    """The risk of the change (SPEC-1.4-REQUEST section 5)."""
    for one in facts.values():
        if not isinstance(one, dict):
            continue
        if one.get("privileged") is True:
            return "HIGH"
        if one.get("admin_count") == 1:
            return "HIGH"
        if one.get("dc_account") is True:
            return "HIGH"
    if verb == "unlock":
        return "LOW"
    return "MED"


def _password() -> str:
    """A password of 24 characters of the printable set of section 2."""
    return "".join(
        secrets.choice(PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH)
    )


def _window(verb: str) -> int:
    """The undo window of the plan."""
    if verb == "unlock":
        return request.UNLOCK_WINDOW_S
    return DEFAULT_WINDOW_S


#: The plain line every plan carries: Newton reads back only the DCs it knows.
UNLISTED_DC_WARNING = (
    "Newton verifies the change only on the DCs listed in dcs: the DCs of "
    "the domain with a write entry in the inventory. A DC of the domain "
    "without a write entry is never read before the confirm, so set up "
    "every DC of the domain (SKILL.md, the AD write setup) before you "
    "approve."
)


def _read(sender: Send, device: Any, read_request: dict[str, Any]) -> dict[str, Any]:
    """One read of the plan, or a WriteError that names the DC.

    A plan only reads, so a DC that did not answer has written nothing.
    The reason is the transport's own fixed text, never the device's.
    """
    try:
        return sender(device, read_request)
    except transport.TransportError as exc:
        reason = exc.message
    except RunnerRefused:
        reason = "the session was refused before it started"
    raise WriteError(
        f"the domain controller {device.name} did not answer the read "
        f"({reason}); nothing was written. Check the host and key of "
        f"{device.name} in devices.toml and that newton-ad-setup was run "
        "on this DC"
    )


#: The id of a recipe: 32 lowercase hexadecimal characters, like a plan id.
RECIPE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _recipe_id_of(recipe_id: str) -> str:
    """The id of the recipe a plan is a step of.

    The id is a file name in the state directory, so it is checked
    against the shape of a plan id before it is carried in a record.
    """
    if not isinstance(recipe_id, str) or RECIPE_ID_RE.fullmatch(recipe_id) is None:
        raise WriteError("the recipe id must be 32 lowercase hexadecimal characters")
    return recipe_id


def _fix_of(fix: Mapping[str, Any]) -> dict[str, str]:
    """The fix of a plan: the check it fixes and the title of that check.

    The title is the title of the catalogue of the audit, so it is
    Newton's own text and never a text of the directory.  The record
    carries the two of them and nothing else.
    """
    check_id = fix.get("check_id")
    title = fix.get("title")
    if not isinstance(check_id, str) or not check_id:
        raise WriteError("the fix of the plan needs the check it fixes")
    if not isinstance(title, str) or not title:
        raise WriteError("the fix of the plan needs the title of the check")
    if any(not character.isprintable() for character in check_id + title):
        raise WriteError("the fix of the plan holds text that is not printable")
    return {"check_id": check_id, "title": title}


def build_plan(
    domain: str,
    verb: str,
    target_names: Any,
    value: Any = None,
    *,
    window: int | None = None,
    recipe_id: str | None = None,
    fix: Mapping[str, Any] | None = None,
    send: Send | None = None,
    devices: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build the plan of one change in one domain, without writing it.

    The domain is the name of the device that stands for it.  The verb is
    one of the verbs of the contract, the names are the sams of the
    target and the value is the int or the guid the verb needs.

    The ``window`` is the undo window of the plan in seconds.  It is the
    window of the verb when it is None, and it is the window the caller
    names otherwise: every step of a recipe is signed with the same
    window, and it is checked with the rules of the verb like any other.

    The ``fix`` is the finding the change fixes: the check id and the
    title of that check.  It is carried in the record, so the approval
    screen names the finding the owner approves.

    The ``recipe_id`` is the id of the recipe the plan is a step of.  It
    is carried in the record and it is NOT part of the digest: the
    digest of a step is the digest of the change itself, so the helper
    checks the same bytes whatever the recipe the step came from.

    Nothing is written here: the caller decides where the plan goes.
    """
    if not isinstance(domain, str) or not domain:
        raise WriteError("the domain is not a name")
    if not isinstance(verb, str) or verb not in request.VERBS:
        raise WriteError("the verb is not one of the verbs of the contract")
    names = _names(target_names)
    _check_names(verb, names)
    _check_value(verb, value)

    inventory_devices = load_devices(devices)
    dcs = inventory.domain_dcs(inventory_devices, domain)
    if not dcs:
        raise WriteError("the domain has no write entry")
    sender = send if send is not None else transport.send

    read_target = _read_target(verb, names, value, inventory_devices, domain)
    answers: dict[str, Any] = {}
    for device in dcs:
        answer = _read(
            sender,
            device,
            {
                "v": 1,
                "mode": "read",
                "device": domain,
                "verb": verb,
                "target": read_target,
            },
        )
        if answer.get("code") != "ok":
            raise WriteError("a domain controller of the domain did not answer the read")
        answers[device.name] = answer
    pdc = _pdc_of(dcs, answers)
    if pdc is None:
        raise WriteError("the domain has no domain controller")

    ids = answers[pdc.name].get("ids")
    if not isinstance(ids, dict):
        raise WriteError("the domain controller did not resolve the target")
    target = _full_target(verb, ids, value)
    # The rules the first read's facts already answer come first: a BUILTIN
    # group's SID (S-1-5-32-...) fails the request pattern of the full
    # target, so its read answers schema, never the privileged refusal.
    first_facts = answers[pdc.name].get("facts")
    if isinstance(first_facts, dict):
        _check_facts(verb, target, first_facts)
    before_answer = _read(
        sender,
        pdc,
        {
            "v": 1,
            "mode": "read",
            "device": domain,
            "verb": verb,
            "target": target,
        },
    )
    if before_answer.get("code") != "ok":
        raise WriteError("the domain controller did not answer the read")
    live = before_answer.get("live")
    if not isinstance(live, dict):
        raise WriteError("the domain controller did not answer the read")
    # A quota, a userAccountControl or a move's parent the DC's account
    # cannot read reads 0 (or no parent) in the planning image and is missing
    # from the outcome image: a before-image nobody read, which the undo
    # would write back.  A member-add's group that shows no member, an
    # unlock's missing lockoutTime and a missing enc-types value are read as
    # the planning image takes them (an empty group, an account never locked,
    # no value): the add is a write the server checks, an unlock has no undo
    # and removing the value puts back "no value".
    if verb in _READ_BEFORE_VERBS and before_answer.get("outcome") != live:
        raise WriteError("the domain controller's account cannot read the target's current value")
    before = dict(live)
    facts = before_answer.get("facts")
    if not isinstance(facts, dict):
        facts = {}
    after = _after(verb, before, value)
    _check_facts(verb, target, facts)

    planned = {
        "v": 1,
        "mode": "apply",
        "device": domain,
        "verb": verb,
        "target": target,
        "before": before,
        "after": after,
        "window": _window(verb) if window is None else window,
    }
    try:
        request.check_verb_rules(planned)
    except request.RequestRefused as exc:
        raise WriteError(f"the change does not fit the rules of the verb: {exc}") from None

    risk = _risk(verb, facts)
    plan_id = secrets.token_hex(16)
    txid = secrets.token_hex(16)
    created = datetime.now(timezone.utc) if now is None else now
    plan: dict[str, Any] = {
        "v": 1,
        "plan_id": plan_id,
        "txid": txid,
        "device": domain,
        "domain": domain,
        "pdc": pdc.name,
        "verb": verb,
        "target": target,
        "before": before,
        "after": after,
        "window": planned["window"],
        "risk": risk,
        "facts": facts,
        "created_at": created.isoformat(),
    }
    if verb == "user-create":
        plan["secret"] = _password()
    if fix is not None:
        plan["fix"] = _fix_of(fix)
    if recipe_id is not None:
        plan["recipe_id"] = _recipe_id_of(recipe_id)
    plan["digest"] = request.digest(plan)
    return plan


def plan_change(
    domain: str,
    verb: str,
    target_names: Any,
    value: Any = None,
    *,
    fix: Mapping[str, Any] | None = None,
    send: Send | None = None,
    devices: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build the plan of one change in one domain.

    The domain is the name of the device that stands for it.  The verb is
    one of the verbs of the contract, the names are the sams of the
    target and the value is the int or the guid the verb needs.

    The ``fix`` is the finding the change fixes: the check id and the
    title of that check.  It is carried in the record, so the approval
    screen names the finding the owner approves.

    The plan is written under ``<state_dir>/ad-plans/`` with mode 0600
    and a fresh transaction id.  The result never holds the password of a
    user-create.
    """
    inventory_devices = load_devices(devices)
    plan = build_plan(
        domain,
        verb,
        target_names,
        value,
        fix=fix,
        send=send,
        devices=inventory_devices,
        now=now,
    )
    store.write_json(store.plan_path(plan["plan_id"]), plan)
    dcs = inventory.domain_dcs(inventory_devices, domain)
    return {
        "result": "ok",
        "plan_id": plan["plan_id"],
        "txid": plan["txid"],
        "device": domain,
        "verb": verb,
        "risk": plan["risk"],
        "window": plan["window"],
        "target": dict(plan["target"]),
        "before": dict(plan["before"]),
        "after": dict(plan["after"]),
        "dcs": sorted(device.name for device in dcs),
        "warning": UNLISTED_DC_WARNING,
    }
