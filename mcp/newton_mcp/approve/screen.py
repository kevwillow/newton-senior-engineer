"""The plan screen: what the owner reads before approving (plan head, explanation, rules, blast radius, recovery card, plan tail).

Moved from approve.py unchanged; approve/__init__.py re-exports every name.
"""

from __future__ import annotations

import contextlib
import io
import re
import textwrap
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

from .. import consequences as _consequences
from .. import explanation as _explanation
from .. import net_rules as _net_rules
from .. import policy as _policy
from .. import redact
from ..adapters.registry import VENDOR_WRITE_PLATFORMS
from ..openwrt import owner_records
from ..openwrt.client_checks import CLIENT_KINDS
from .base import HEX64_RE, RECOVERY_PREFIX, ApprovalRefused, state_dir
from .terminal import _masked, _sanitize_terminal_value


# the router rejects a stage older than ``2700 - t - 60`` seconds
# after staging (``t`` = the plan's timeout_s).  The matching line on
# the router is ``device/openwrt/newton-router/newton-router`` near
# :2477 (``age_limit=$(( 2700 - t - 60 ))``); if that number changes,
# this is the one host-side function that has to follow.  Returns the
# expiry as a tz-aware ``datetime`` in UTC, or ``None`` when the record
# carries no usable ``staged_at`` (caller prints ``unknown``).
STAGE_TOTAL_BUDGET_S = 2700


STAGE_OVERHEAD_S = 60

#: The longest ``timeout_s`` a plan record may carry; the planner stops at 600.
MAX_PLAN_TIMEOUT_S = 3600


def stage_expiry(plan: dict[str, Any], now: datetime | None = None) -> datetime | None:
    """When does the router stop accepting this staged plan?

    ``expiry = staged_at + (STAGE_TOTAL_BUDGET_S - timeout_s - STAGE_OVERHEAD_S)``.
    The 2700/60 constants mirror the router's ``age_limit`` calculation
    (see module docstring); keeping them as named module constants means
    a single edit updates both this helper and any future refactor.
    """
    raw = plan.get("staged_at")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        staged_at = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if staged_at.tzinfo is None:
        return None
    try:
        timeout_s = int(plan["timeout_s"])
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    if timeout_s < 0:
        return None
    try:
        return staged_at + timedelta(
            seconds=STAGE_TOTAL_BUDGET_S - timeout_s - STAGE_OVERHEAD_S
        )
    except OverflowError:
        return None


_CHECK_WORD_RE = re.compile(r"[a-z0-9-]{1,40}")


def _staged_check_lines(staged: Any) -> list[str]:
    """Newton's own words for the staged-config check; anything odd is "unknown"."""
    if not isinstance(staged, dict):
        return ["Staged check: unknown"]
    fw4, reason, missing = staged.get("fw4"), staged.get("reason"), staged.get("not_checked")
    if (
        fw4 not in ("pass", "skipped-untouched", "not-checked")
        or not isinstance(reason, str)
        or (reason and not _CHECK_WORD_RE.fullmatch(reason))
        or not isinstance(missing, list)
        or not all(isinstance(m, str) and _CHECK_WORD_RE.fullmatch(m) for m in missing)
    ):
        return ["Staged check: unknown"]
    if fw4 == "pass":
        lines = ["Staged check: fw4 passed on the staged config"]
    elif fw4 == "skipped-untouched":
        lines = ["Staged check: fw4 not needed, the firewall config is untouched"]
    else:
        lines = [f"Staged check: fw4 NOT CHECKED ({reason or 'no reason given'})"]
    if missing:
        lines.append("NOT CHECKED before apply: " + ", ".join(missing))
    return lines


EXPLANATION_HEADING = "Agent's explanation (unchecked claims)"


#: The heading of the block that lists the owner's network rules.
RULES_HEADING = "Your network rules checked on this change:"


def _rule_claims(expect: Any) -> list[dict[str, Any]]:
    """The rule claims of an expect list: the claims the server added.

    A rule claim carries ``source: "rule"`` and the rule's id; the
    agent may not write either (explanation.py refuses an explanation
    that does), so every claim that carries them came from the owner's
    rules file.
    """
    return [
        claim
        for claim in (expect if isinstance(expect, list) else [])
        if isinstance(claim, dict) and claim.get("source") == "rule"
    ]


def _rule_labels(rule_ids: list[Any]) -> dict[str, str]:
    """The labels of the rules, read from the rules file at approval time.

    The label is the owner's own text and it is NOT in the claim: it is
    read here, by rule id, from the rules file next to the inventory.  A
    file that cannot be loaded (gone, broken, refused) or a rule that is
    not in it gives no label: the rule is then shown without one.
    """
    wanted = {rule_id for rule_id in rule_ids if isinstance(rule_id, str)}
    if not wanted:
        return {}
    try:
        loaded = _net_rules.load_rules(_net_rules.rules_file())
    except _net_rules.NetRuleError:
        return {}
    labels: dict[str, str] = {}
    for rules in loaded.values():
        for rule in rules:
            if rule.id in wanted and rule.label:
                labels[rule.id] = rule.label
    return labels


def _rule_lines(expect: Any) -> list[str]:
    """One line per rule claim: ``- <rule id>: <sentence>`` and the label.

    The sentence is built from the claim's own fields (never from a
    device), and the label is read from the rules file at approval time.
    A label is escaped the way approve.py escapes every other piece of
    owner text, so no control byte ever reaches the terminal.
    """
    claims = _rule_claims(expect)
    if not claims:
        return []
    labels = _rule_labels([claim.get("rule") for claim in claims])
    lines: list[str] = []
    for claim in claims:
        rule = _net_rules.claim_rule(claim)
        if rule is None:
            continue
        line = f"- {rule.id}: {_net_rules.rule_sentence(rule)}"
        label = labels.get(rule.id)
        if label:
            line += f" ({_sanitize_terminal_value(label)})"
        lines.append(line)
    return lines


def _canonical_claim_line(line: str, platform: str = "vyos") -> str:
    """The vendor claim line as it is sealed, not as the agent wrote it.

    The sealed probe carries the canonical re-render of the line, so the
    owner has to be shown that text: what the owner approves is what the
    device is checked against.  A line the vendor tokenizer refuses has no
    canonical form; the explanation was validated before this point, so
    that cannot happen, and the raw line is the last resort.
    """
    try:
        return _explanation.canonical_claim_line(line, platform)
    except ValueError:
        return line


def _claim_line(claim: dict[str, Any], platform: str = "vyos") -> str:
    kind = claim.get("kind")
    if kind == "uci_equals":
        return f"{claim['path']} == {claim['equals']}"
    if kind == "config_has":
        return f"config has: {_canonical_claim_line(claim['line'], platform)}"
    if kind == "ping":
        return f"ping: {claim['host']}"
    if kind in CLIENT_KINDS:
        # A client claim is printed in words: the zone and what the client
        # must see.  The addresses it is checked against are never printed.
        return _explanation.describe_claim(claim)
    return "probe: " + " ".join(claim["probe"])


AGENT_MARK = "| "


COLUMNS = 80


def platform_can_write(platform: str) -> bool:
    """True when Newton can write to a device of this platform.

    Only the vendor write path writes without the device-side guard of
    OpenWrt, so only those platforms carry the note that the approval is
    checked by the host alone.  A platform that cannot write at all
    never gets that note, and OpenWrt does not either: the guard on the
    device re-checks the approval there.
    """
    return platform in VENDOR_WRITE_PLATFORMS


def _print_agent(masked, label: str, value: str) -> None:
    """Print agent text after ``label``, wrapped so every row carries ``| ``.

    Runs of whitespace collapse to one space and the text wraps to fit
    ``COLUMNS`` including the label and marker, so the terminal never wraps a
    row to column 0 where the agent's text could pass for a Newton line.
    """
    text = " ".join(masked(value).split())
    width = max(20, COLUMNS - len(label) - len(AGENT_MARK))
    rows = textwrap.wrap(text, width=width, break_long_words=True, break_on_hyphens=False) or [""]
    pad = " " * len(label)
    for index, row in enumerate(rows):
        print(f"{label if index == 0 else pad}{AGENT_MARK}{row}")


def _print_explanation(explanation: dict[str, Any], plan: dict[str, Any], masked) -> None:
    """Print the agent's explanation below Newton's own facts.

    Everything here is the agent's claim, and every line of agent text starts
    with ``| `` after its indent; Newton's own lines (the heading, the notice,
    the mechanical check) never do.  The mechanical check compares the steps
    with the sections Newton itself found in the diff and the router's
    section facts; it only flags, it never blocks.
    """
    print(EXPLANATION_HEADING)
    print("  These are the agent's own statements; Newton has not verified them.")
    print("  Lines starting with '|' are the agent's text.")
    print("  Each expected claim will be checked after apply; a false one rolls the change back.")
    _print_agent(masked, "  Intent: ", explanation["intent"])
    print("  Steps:")
    for number, step in enumerate(explanation["steps"], start=1):
        _print_agent(masked, f"    {number}. ", step)
    print("  Expected after apply:")
    claim_platform = plan.get("platform")
    if not isinstance(claim_platform, str) or not claim_platform:
        claim_platform = "vyos"
    for claim in explanation["expect"]:
        if isinstance(claim, dict) and claim.get("source") == "rule":
            # the owner's own rules are listed in their own block below,
            # not as the agent's text
            continue
        _print_agent(masked, "    - ", _claim_line(claim, claim_platform))
    rule_lines = _rule_lines(explanation["expect"])
    if rule_lines:
        print(f"  {RULES_HEADING}")
        for line in rule_lines:
            print(f"    {line}")
    risk_lines = explanation["risk"].split("\n")
    _print_agent(masked, "  Risk: ", risk_lines[0])
    for extra in risk_lines[1:]:
        _print_agent(masked, "        ", extra)
    sections = plan.get("router_sections")
    check = _explanation.mechanical_check(
        explanation["steps"],
        str(plan.get("diff", "")),
        [str(item) for item in sections] if isinstance(sections, list) else [],
    )
    if check.disagreements:
        print("  DISAGREEMENT between the steps and Newton's facts above:")
        for flag in check.disagreements:
            print(f"    - {masked(flag)}")
    if check.also_touches:
        print("  Newton also touches (anonymous sections no step names):")
        for name in check.also_touches:
            print(f"    - {masked(name)}")
    if check.unparsed:
        word = "line" if check.unparsed == 1 else "lines"
        print(
            f"  Mechanical check: INCOMPLETE. Newton could not check {check.unparsed} diff {word} "
            "(not understood); read the Diff above yourself."
        )
    elif not check.disagreements:
        print(
            "  Mechanical check: no disagreement found between the steps and Newton's "
            "touched sections (this does not mean the explanation is right)."
        )


def validate_plan_for_approval(plan: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """The checks the terminal path runs before it shows anything.

    Returns the parsed explanation (the plain-JSON form of
    ``_explanation.Explanation``) and the router digest the approval token
    binds to.  Raises ``ApprovalRefused`` with the exact wording
    newton-approve prints for each refusal, so both the terminal path and
    the in-client dialog say the same thing.
    """
    router_digest = plan.get("router_digest")
    if not isinstance(router_digest, str) or not HEX64_RE.fullmatch(router_digest):
        raise ApprovalRefused(
            "plan record has no valid router digest "
            "(64 lowercase hex); there is nothing to bind an approval token to"
        )
    if plan.get("requires_approval") is not True and plan.get("router_requires_approval") is not True:
        raise ApprovalRefused("nothing to approve: the plan does not require approval")
    # The plan hash is not a secret, so a hand-edited record can carry
    # the hash of its own edit: the shapes the screen reads are checked here.
    probes = plan.get("probes")
    timeout_s = plan.get("timeout_s")
    if (
        not isinstance(probes, list)
        or not all(isinstance(probe, (list, tuple)) for probe in probes)
        or (
            isinstance(timeout_s, int)
            and not isinstance(timeout_s, bool)
            and not 0 <= timeout_s <= MAX_PLAN_TIMEOUT_S
        )
    ):
        raise ApprovalRefused(
            "plan record was modified or is invalid; plan it again; approval not created"
        )
    # a plan with no valid explanation is never shown for approval.  The
    # check re-runs the planner's own rules, so a record edited by hand (or
    # one that carries control characters) is refused before anything prints.
    try:
        # The record says which platform the change is for: an OpenWrt
        # record carries the router's own claim kinds, a vendor record the
        # vendor ones.  A record without the field is an OpenWrt record.
        # This is the STORED explanation, so the client claims' targets
        # Newton derived are expected here.
        platform = plan.get("platform")
        if not isinstance(platform, str) or not platform:
            platform = "openwrt"
        explanation = _explanation.parse_explanation(
            plan.get("explanation"),
            change_lines=_explanation.change_lines(str(plan.get("uci_batch", ""))),
            platform=platform,
            allow_targets=True,
        )
    except (RuntimeError, OSError) as exc:
        raise ApprovalRefused(f"cannot mask the plan for display: {exc}") from None
    except _explanation.ExplanationError as exc:
        raise ApprovalRefused(
            f"plan record has no valid explanation ({_sanitize_terminal_value(exc)}); "
            "plan it again with the owner's explanation; approval not created"
        ) from None
    # A plan consented by a live grant carries no chat yes but
    # names its consent basis instead.  A human still reads the diff in
    # this terminal before approving it.
    if (
        plan.get("owner_confirmed_in_chat") is not True
        and plan.get("consent_basis") != "grant"
    ):
        raise ApprovalRefused(
            "plan record does not say the owner confirmed in chat; "
            "plan it again; approval not created"
        )
    return explanation, router_digest


def _owner_script_lines(plan_id: str, plan: dict[str, Any]) -> list[str]:
    """The owner-script lines: the script, its hashes and the blind spot.

    The script is read from disk and checked against the digest the
    record binds, so the owner approves the bytes Newton checked.  A
    script that was changed on disk is refused here, before anything
    is shown.
    """
    state = state_dir()
    try:
        apply_sha, restore_sha = owner_records.check_scripts(state, plan)
    except owner_records.RecordError as exc:
        raise ApprovalRefused(f"{exc}; approval not created") from None
    try:
        script = owner_records.read_script(state, plan_id)
    except owner_records.RecordError as exc:
        raise ApprovalRefused(f"{exc}; approval not created") from None
    try:
        text = script.decode("utf-8")
    except UnicodeDecodeError:
        raise ApprovalRefused(
            "the script of this plan is not text; approval not created"
        ) from None
    lines: list[str] = []
    lines.append("What this does:")
    for line in _consequences.describe(str(plan.get("uci_batch", ""))):
        lines.append(f"  - {line}")
    window = plan.get("timeout_s")
    lines.append(
        "If the router reboots or its web service restarts in the next "
        f"{_sanitize_terminal_value(window)} seconds, this change stays."
    )
    lines.append("Script sha256: " + owner_records.grouped_sha(apply_sha))
    lines.append("The script the owner runs, in full:")
    lines.append("")
    lines.extend(text.rstrip("\n").split("\n"))
    lines.append("")
    restore_sid = plan.get("restore_sid")
    if isinstance(restore_sid, str) and restore_sid:
        lines.append(f"Restore plan: {restore_sid}")
    lines.append("Restore script sha256: " + owner_records.grouped_sha(restore_sha))
    not_verified = plan.get("not_verified")
    if isinstance(not_verified, list) and not_verified:
        lines.append("What Newton cannot check:")
        for item in not_verified:
            lines.append(f"  - {_sanitize_terminal_value(item)}")
    return lines


def _print_plan_head(
    plan_id: str,
    plan: dict[str, Any],
    now: datetime | None = None,
) -> datetime | None:
    """Print Newton's own facts about the plan, up to the "Stage expires" line.

    Returns the stage expiry (a tz-aware datetime) or ``None`` when the
    record carries no usable ``staged_at``; the caller decides what an
    expiry that already passed means.  The caller passes the display time
    in so the printed stage window and the expiry check agree.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    profile = plan.get("router_profile")
    leash = plan.get("router_leash")
    sections = plan.get("router_sections")
    reasons = plan.get("reasons")
    probes = plan.get("probes")
    try:
        shown_reasons = (
            [redact.redact_text(str(reason)) for reason in reasons]
            if isinstance(reasons, list) and reasons
            else None
        )
        shown_diff = redact.redact_text(str(plan["diff"]))
        shown_probes = (
            [redact.redact_text(" ".join(str(field) for field in probe)) for probe in probes]
            if isinstance(probes, list)
            else None
        )
    except (RuntimeError, OSError) as exc:
        raise ApprovalRefused(f"cannot mask the plan for display: {exc}") from None
    print(f"Plan: {plan_id}")
    print(f"Device: {_sanitize_terminal_value(plan['device'])}")
    print(f"Host: {_sanitize_terminal_value(plan['host'])}")
    print(f"Profile: {_masked(profile) if isinstance(profile, str) else 'unknown'}")
    # The recipe the plan came from: its title, its id and its version,
    # and the risk sentence the recipe file carries.  Both are owner
    # text (a file of the recipes dir), so they are masked and escaped
    # like every other line of this display.
    recipe = plan.get("recipe")
    if isinstance(recipe, dict):
        recipe_title = recipe.get("title")
        recipe_id = recipe.get("id")
        recipe_version = recipe.get("version")
        if (
            isinstance(recipe_title, str)
            and isinstance(recipe_id, str)
            and isinstance(recipe_version, int)
            and not isinstance(recipe_version, bool)
        ):
            print(
                f"Recipe: {_masked(recipe_title)} "
                f"({_masked(recipe_id)} v{recipe_version})"
            )
        recipe_risk = recipe.get("risk")
        if isinstance(recipe_risk, str):
            print(f"Recipe risk: {_masked(recipe_risk)}")
    # The vendor header: what the undo of this platform is, and who checks
    # the approval.  Both are Newton's own facts, so they never carry the
    # agent marker.
    platform = plan.get("platform")
    if not isinstance(platform, str) or not platform:
        platform = "openwrt"
    if platform == "routeros":
        print(
            "The undo is a reboot into the backup (RouterOS has no soft revert)"
        )
    if platform_can_write(platform):
        print(
            "Note: approval is checked by the Newton host only; the device "
            "does not re-check it"
        )
    if isinstance(leash, str):
        # An owner-script record: one code, not a list of them.
        print(f"Leash: {_masked(leash)}")
    elif not isinstance(leash, list):
        print("Leash codes: unknown")
    elif not leash:
        print("Leash codes: none")
    else:
        print("Leash codes:")
        for code in leash:
            print(f"  - {_masked(code)}")
    if not isinstance(sections, list):
        print("Sections: unknown")
    elif not sections:
        print("Sections: none")
    else:
        print("Sections:")
        for section in sections:
            print(f"  - {_masked(section)}")
    if platform == "openwrt":
        for line in _staged_check_lines(plan.get("staged_check")):
            print(line)
    else:
        # Vendor plans have no fw4; their stage is the candidate diff shown above.
        print("Staged check: the vendor candidate diff above; no fw4 check on this platform")
    print("Approval: required for every change, whatever the risk reasons below say.")
    print("Risk reasons:")
    if shown_reasons is None:
        # the reasons come from a list of known ways to open something, and there are more ways than the list has
        print("  - none found. Newton can miss one, so read the diff (approval is still required for every change)")
    else:
        for reason in shown_reasons:
            print(f"  - {_sanitize_terminal_value(reason)}")
    for line in blast_lines(plan):
        print(line)
    print("Diff:")
    for line in shown_diff.split("\n"):
        print(_sanitize_terminal_value(line))
    if shown_probes is None:
        print("Probes: unknown")
    elif not shown_probes:
        print("Probes: none")
    else:
        print("Probes:")
        # A probe can be sealed more than once (a recipe's probe and the
        # agent's claim of the same line each keep their own line); the
        # screen lists it once and says how many copies are checked.
        counts: dict[str, int] = {}
        for probe in shown_probes:
            counts[probe] = counts.get(probe, 0) + 1
        for probe, count in counts.items():
            copies = f" (sealed {count} times; each copy is checked)" if count > 1 else ""
            print(f"  - {_sanitize_terminal_value(probe)}{copies}")
    if plan.get("mode") == "auto":
        # A no-install auto plan: the owner is told what Newton cannot
        # check, exactly as an owner script is told.
        not_verified = plan.get("not_verified")
        if isinstance(not_verified, list) and not_verified:
            print("What Newton cannot check:")
            for item in not_verified:
                print(f"  - {_sanitize_terminal_value(item)}")
    print(f"Timeout: {_sanitize_terminal_value(plan['timeout_s'])}s")
    recovery = recovery_line(plan)
    if recovery is not None:
        print(recovery)
    reboot = _reboot_line(plan)
    if reboot is not None:
        print(reboot)
    for line in recovery_card_lines(plan):
        print(line)
    # the router's age limit is ``2700 - timeout_s - 60`` seconds
    # after staging.  We always print the line so an operator who aborts
    # can see what the device sees; a missing ``staged_at`` prints
    # ``unknown`` (a stage whose age cannot be computed is not silently
    # treated as fresh AND not refused).
    expiry = stage_expiry(plan, now=now)
    if expiry is None:
        print("Stage expires: unknown")
    else:
        local_expiry = expiry.astimezone()
        remaining_seconds = int((expiry - now).total_seconds())
        if remaining_seconds <= 0:
            when = "already expired"
        else:
            when = f"about {remaining_seconds // 60} min from now"
        print(f"Stage expires: {local_expiry.strftime('%H:%M:%S')} ({when})")
    if owner_records.is_owner_record(plan):
        for line in _owner_script_lines(plan_id, plan):
            print(line)
    return expiry


def _reboot_line(plan: dict[str, Any]) -> str | None:
    """The reboot line of a no-install auto plan, or None.

    The auto plan of a no-install router carries the line in its
    record, and the line is computed here from the plan's own window,
    which the plan hash binds: the owner reads the line the plan was
    made with, not one an edited record could swap.

    An owner script shows its own line, in its own part of the
    display, so it is shown there and not here.  An installed plan
    carries no line at all: its display does not change.
    """
    line = plan.get("reboot_line")
    if not isinstance(line, str) or not line:
        return None
    if owner_records.is_owner_record(plan):
        return None
    window = plan.get("timeout_s")
    if isinstance(window, bool) or not isinstance(window, int):
        return None
    from ..openwrt import owner_flow

    return owner_flow.REBOOT_LINE.format(window)


#: The line of a plan record whose blast-radius block cannot be read.
BLAST_UNREADABLE = "What depends on this change: unknown (the plan record's block cannot be read)."


#: The first line of the recovery card.
CARD_HEAD = "RECOVERY CARD: this change can cut you off from the router."


def blast_lines(plan: Mapping[str, Any]) -> list[str]:
    """The plan's blast-radius block for the owner, masked (1.6.6).

    A record without the key (made before 1.6.6, or a platform that
    does not trace) prints nothing; a key that is not a list of strings
    prints one "unknown" line, never "none".  The lines carry router
    names, so each goes through ``_masked`` like every other
    agent- or router-supplied line of this screen.
    """
    if "blast_radius" not in plan:
        return []
    block = plan["blast_radius"]
    if not isinstance(block, list) or not all(isinstance(line, str) for line in block):
        return [BLAST_UNREADABLE]
    return [_masked(line) for line in block]


def is_lockout_plan(plan: Mapping[str, Any]) -> bool:
    """True when the plan's hashed reasons carry a lockout code.

    The code is the word before the first ``: `` of a reason, as
    ``policy`` writes them.  Reasons that are not a list of strings are
    read as lockout, so an edited record never hides the card (the same
    rule ``critical_from_reasons`` follows).
    """
    reasons = plan.get("reasons")
    if not isinstance(reasons, list):
        return True
    for reason in reasons:
        if not isinstance(reason, str):
            return True
        if reason.split(": ", 1)[0] in _policy.LOCKOUT_REASON_CODES:
            return True
    return False


def _console_note(device: Any) -> str:
    """The owner's console note for the device, read at approval time."""
    try:
        from ..server import load_inventory

        devices = load_inventory()
    except Exception:  # noqa: BLE001 - the card says unknown, never fails the approval
        return "unknown (the inventory could not be read)"
    entry = devices.get(device) if isinstance(device, str) else None
    if entry is None:
        return "unknown (the device is not in the inventory)"
    console = getattr(entry, "console", None)
    if console is None or console == "":
        return "none recorded"
    if not isinstance(console, str):
        return "unknown (the inventory's console note cannot be read)"
    return _masked(console)


def recovery_card_lines(plan: Mapping[str, Any]) -> list[str]:
    """The recovery card of a lockout-class OpenWrt plan, or no lines (1.6.6).

    The owner's rulings 2026-12-07: lockout plans only; the card informs and
    refuses nothing; a fact Newton cannot read prints "unknown".  An
    installed router has a guard that also restores at boot; a
    no-install router (auto plan or owner script) keeps its undo in
    memory, so a reboot during the window keeps the change.
    """
    platform = plan.get("platform")
    if isinstance(platform, str) and platform and platform != "openwrt":
        return []
    if not is_lockout_plan(plan):
        return []
    no_install = _no_install_plan(plan)
    # the backup is hash-bound whenever the record carries the block; the
    # "listed under" line needs a block the owner can actually read
    has_block = isinstance(plan.get("blast_radius"), list)
    readable_block = has_block and blast_lines(plan) != [BLAST_UNREADABLE]
    timeout = plan.get("timeout_s")
    timeout_ok = isinstance(timeout, int) and not isinstance(timeout, bool)
    lines = [CARD_HEAD]
    if readable_block:
        lines.append('  What can be lost: the devices and Wi-Fi networks listed under "What depends on this change".')
    elif has_block:
        lines.append(
            "  What can be lost: unknown (the plan record's list of what depends on it cannot be read); "
            "see the risk reasons above."
        )
    else:
        lines.append(
            "  What can be lost: unknown (this plan carries no list of what depends on it); "
            "see the risk reasons above."
        )
    if timeout_ok:
        lines.append(
            "  Undo deadline: the router puts the old settings back by itself "
            f"{timeout}s after the apply, unless Newton confirms."
        )
    else:
        lines.append("  Undo deadline: unknown (the plan's timeout cannot be read)")
    # the backup path is hash-bound only together with the block (plan.py)
    backup = plan.get("backup_path")
    if has_block and isinstance(backup, str) and backup:
        lines.append(f"  Backup on this machine: {_masked(backup)}")
    else:
        lines.append("  Backup on this machine: none bound to this plan")
    lines.append("  If you cannot reach the router after the deadline:")
    if no_install:
        lines.append("    1. Wait two more minutes.")
        window = f"{timeout}s" if timeout_ok else "undo"
        lines.append(f"    2. Do NOT power the router off during the {window} window: a reboot keeps the change.")
        lines.append("       After the window, a reboot changes nothing.")
    else:
        lines.append("    1. Wait two more minutes. The guard also restores if the first restore fails.")
        lines.append("    2. Power the router off and on. The guard restores the old settings at boot.")
    lines.append(f"    3. Console: {_console_note(plan.get('device'))}.")
    lines.append("       OpenWrt's failsafe mode (a button pressed while the router boots; the button depends on the")
    lines.append("       model) gives a root shell at 192.168.1.1 with the saved settings ignored.")
    lines.append("  This card informs only: Newton refuses nothing because of it.")
    return lines


def _no_install_plan(plan: Mapping[str, Any]) -> bool:
    """True for a no-install auto plan or an owner-script record.

    ``mode`` is not bound by the plan hash, so the hash-bound router
    facts the no-install flow writes (leash ``rpcd``, profile
    ``no-install``) count too: an edited record cannot turn the
    "do not power off" advice into "power-cycle".
    """
    return (
        plan.get("mode") == "auto"
        or plan.get("router_leash") == "rpcd"
        or plan.get("router_profile") == "no-install"
        or owner_records.is_owner_record(plan)
    )


def recovery_line(plan: dict[str, Any]) -> str | None:
    """The approval text's recovery line for a router or vendor plan, or None for an owner script or a platform with no undo.

    The timeout is read before the platform: a plan whose timeout cannot
    be read gets the "unknown" line, whatever its platform.

    The line says what puts the old settings back when Newton loses
    contact in the middle of the apply.  It is a fact of Newton's own, so
    it never carries the agent marker, and it is computed from the plan's
    own window: the owner reads the line the plan was made with.

    A plan whose timeout cannot be read says so in the line itself, and a
    platform Newton knows no undo for has no line at all.  An owner script
    shows its own lines and never this one, the way ``_reboot_line`` does.
    """
    if owner_records.is_owner_record(plan):
        return None
    platform = plan.get("platform")
    if not isinstance(platform, str) or not platform:
        platform = "openwrt"
    timeout = plan.get("timeout_s")
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        return RECOVERY_PREFIX + "unknown (the plan's timeout cannot be read)"
    if platform == "openwrt":
        if _no_install_plan(plan):
            return (
                RECOVERY_PREFIX
                + "the router puts the old settings back by itself "
                + f"{timeout}s after the apply"
            )
        return (
            RECOVERY_PREFIX
            + "the router puts the old settings back by itself "
            + f"{timeout}s after the apply; its guard does it too if that "
            + "fails, and after a reboot"
        )
    if platform in ("vyos", "junos"):
        from ..adapters.vendor_write import minutes_for

        try:
            window = minutes_for(timeout) * 60
        except (TypeError, ValueError):
            return RECOVERY_PREFIX + "unknown (the plan's timeout cannot be read)"
        return (
            RECOVERY_PREFIX
            + "the device's commit-confirm puts the old settings back "
            + f"{window}s after the apply"
        )
    if platform == "routeros":
        from ..adapters.routeros_write import _window_s

        window = _window_s(timeout)
        return (
            RECOVERY_PREFIX
            + "the router REBOOTS into its backup "
            + f"{window}s after the apply; traffic stops during the reboot"
        )
    return None


def _print_plan_tail(
    plan: dict[str, Any],
    explanation: dict[str, Any],
    router_digest: str,
    masked: Callable[[str], str],
) -> None:
    """Print the agent's explanation block, the digest and the plan hash.

    ``masked`` is the redaction+sanitising function the facts above used,
    passed in so the caller decides how a value is masked.
    """
    _print_explanation(explanation, plan, masked)
    print(f"Digest: {_sanitize_terminal_value(router_digest[:12])}")
    print(f"Plan hash: {_sanitize_terminal_value(plan['plan_hash'][:12])}")


def render_plan_text(
    plan_id: str,
    plan: dict[str, Any],
    explanation: dict[str, Any],
    router_digest: str,
    *,
    now: datetime | None = None,
) -> str:
    """The plan display as one string, for the in-client dialog.

    The text is the same bytes the terminal path prints between the
    "Plan:" line and the "Plan hash:" line -- the dialog shows the owner
    what the terminal would have shown.  The prompt is not part of it: the
    dialog asks in its own window.  An expired stage is refused with the
    terminal path's own wording.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        expiry = _print_plan_head(plan_id, plan, now)
        if expiry is not None and expiry <= now:
            expired_local = expiry.astimezone()
            raise ApprovalRefused(
                "the staged change has expired "
                f"(expired {expired_local.strftime('%H:%M:%S')}); "
                "plan it again; approval not created"
            )
        _print_plan_tail(plan, explanation, router_digest, _masked)
    return buffer.getvalue()
