"""The fix of every finding of the Active Directory audit (1.6.2).

The table of ``profiles/ad/fixes.toml`` says where the fix of a finding
goes: Newton writes the change itself (the ``newton`` tier), the owner
runs the audit's own reviewed fix as their own admin (the ``script``
tier), or Newton explains the finding and the owner decides (the
``explain`` tier).  Newton never runs a script.

The table is a file of Newton's own, installed next to the profiles of
the OpenWrt platform, and it is checked when it is loaded: an id the
catalogue does not know, a catalogue id the table does not hold, a key
Newton does not know and a Newton row whose verb or value does not fit
are all refusals.  A table that does not load never plans anything.

The routing of one finding is a pure function: the check id, the
``Affected`` object of the finding and the facts the write-side read
returns for that target.  A Newton row falls to the script tier when the
target is privileged, holds an adminCount of one, is a domain controller
account, is the account Newton writes with, is a key distribution account
or has a name Newton cannot name; AD-A-18's finding about the password
policy of the domain falls to the script tier as well, and AD-A-17's
finding about an account that carries a service principal name falls to
the explain tier.  AD-A-44 is the head of the domain by design and
never falls for having no name.

Every reason is one plain sentence in Newton's own words, and it names no
text of the directory: the name of an account, a distinguished name and
the evidence of a finding are all data that never reaches a message.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .. import probes
from ..adapters.ssh_cli import RunnerRefused
from . import catalogue, queryset, render, replication, runner, transport, wire
from .checks import accounts, domain as domain_checks
from .model import Affected
from .values import (
    FILETIME_EPOCH,
    filetime_to_datetime,
    parse_gentime,
    rid_in_domain,
    sid_from_base64,
)
from .write import inventory, plan, render as write_render, request, store
from .write import transport as write_transport


class FixesError(Exception):
    """The fix of a finding cannot be planned.

    The message never carries a value the caller gave, apart from the
    check id, which is one of Newton's own.
    """


#: The tiers of the table.
TIERS: tuple[str, ...] = ("newton", "script", "explain")

#: The keys of a row of the table.
ROW_KEYS: frozenset[str] = frozenset({"tier", "verb", "value", "note"})

#: The longest note of a row, in characters.
MAX_NOTE = 200

#: The check whose target is the head of the domain.
DOMAIN_HEAD_CHECK = "AD-A-44"

#: The script-tier finding whose answer includes the safe two-round timing.
KRBTGT_CHECK = "AD-A-27"

#: The check whose finding about the head of the domain is the password
#: policy of the domain, not an account.
REVERSIBLE_CHECK = "AD-A-18"

#: The check whose finding about an account that carries a service
#: principal name is a judgement call.
NEVER_EXPIRES_CHECK = "AD-A-17"

#: The marker the check AD-A-17 puts in the evidence of a finding whose
#: account carries a service principal name (accounts.py, the evidence of
#: the finding).  The check reads the servicePrincipalName attribute of
#: the row and writes this sentence into the evidence.
SPN_MARKER = "the account carries a service principal name"

#: The sentence the script tier answers with: Newton never runs the fix
#: of a finding, the owner runs it as their own admin and the audit
#: again is the read-back.
RUN_SENTENCE = (
    "Newton does not run this fix: run the command for your platform as "
    "your own admin on a domain controller, then run the audit again to "
    "see the finding gone."
)

#: The sentence of a finding whose fix holds no command at all: the
#: audit explains the change and the owner does it with the admin tools
#: of the domain.
NO_COMMAND_SENTENCE = (
    "The audit gives no command for this finding: do the change the fix "
    "explains with the admin tools of the domain, as your own admin, then "
    "run the audit again."
)

#: The sentence of a finding whose fix holds a command for one platform
#: only: the owner runs that command there and does the change with the
#: admin tools of the domain on the other platform.
ONE_PLATFORM_SENTENCE = (
    "The audit gives a command for one platform only: run it there as your "
    "own admin on a domain controller; on the other platform, do the change "
    "the fix explains with the admin tools of the domain. Then run the "
    "audit again."
)

#: The bits of msDS-SupportedEncryptionTypes below 64 that are weak: the
#: two DES ciphers and RC4.  The value of an enc-types clears them and
#: sets the two strong ones.
WEAK_ETYPE_BITS = 7

#: The value an enc-types sets: AES128 and AES256, and nothing else.
AES_ETYPES = 24

#: The SID of the head of a domain.  It carries no relative identifier,
#: so the pattern of the request contract does not name it: the
#: findings of AD-A-18 and AD-A-44 are about that object.
DOMAIN_SID_RE = re.compile(r"^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}$")


def _is_sid(text: object) -> bool:
    """True when the text is a SID the tool may be given.

    The pattern of the request contract names the SIDs of the objects of
    a domain, which carry a relative identifier.  The head of the domain
    has none, and two checks are about that object, so the SID of a
    domain head is a SID as well.
    """
    if not isinstance(text, str):
        return False
    return (
        request.SID_RE.fullmatch(text) is not None
        or DOMAIN_SID_RE.fullmatch(text) is not None
    )


# ---- the table -------------------------------------------------------------


@dataclass(frozen=True)
class FixRow:
    """One row of the fixes table."""

    check_id: str
    tier: str
    verb: str | None
    value: str | None
    note: str


def fixes_path() -> Path:
    """The file the fixes table lives in.

    It sits next to the profiles of the OpenWrt platform, the way the
    recipe files of that platform do: the launcher installs it there and
    the installed server finds it there.
    """
    return Path(probes.manifest_path()).parent.parent / "ad" / "fixes.toml"


def _refuse(message: str) -> FixesError:
    """A refusal of the table."""
    return FixesError(message)


def _check_value(verb: str, value: Any) -> str:
    """The value of a Newton row, checked against its verb.

    The value is the value of the contract: the bit a uac-clear clears,
    the encryption types an enc-types sets, the quota a maq sets, or
    nothing at all for a verb that takes no value.
    """
    if not isinstance(value, str) or not value:
        raise _refuse("the value of a Newton row is not text")
    if value == "none":
        if verb not in ("disable", "enable", "unlock"):
            raise _refuse("the value of this verb is not none")
        return value
    if value.startswith("bit:"):
        if verb != "uac-clear":
            raise _refuse("a bit is the value of a uac-clear only")
        digits = value[len("bit:") :]
        if not digits.isdigit():
            raise _refuse("the bit of a Newton row is not a number")
        bit = int(digits)
        if bit not in request.UAC_CLEAR_BITS:
            raise _refuse("the bit of a Newton row is not one of the bits of the table")
        if bit == plan.TRUSTED_FOR_DELEGATION:
            raise _refuse(
                "the trust bit is never cleared by Newton: the directory "
                "lets only a holder of SeEnableDelegationPrivilege change it"
            )
        return value
    if value == "etypes":
        if verb != "enc-types":
            raise _refuse("the encryption types are the value of an enc-types only")
        return value
    if value.startswith("maq:"):
        if verb != "maq":
            raise _refuse("a quota is the value of a maq only")
        digits = value[len("maq:") :]
        if not digits.isdigit() or not 0 <= int(digits) <= 1000:
            raise _refuse("the quota of a Newton row is outside 0 to 1000")
        return value
    raise _refuse("the value of a Newton row is not one of the values of the contract")


def _row(check_id: str, block: Mapping[str, Any]) -> FixRow:
    """One row of the table, checked."""
    unknown = sorted(set(block) - ROW_KEYS)
    if unknown:
        raise _refuse(f"the row of {check_id} holds a key Newton does not know")
    tier = block.get("tier")
    if not isinstance(tier, str) or tier not in TIERS:
        raise _refuse(f"the tier of {check_id} is not one of the tiers")
    note = block.get("note", "")
    if not isinstance(note, str):
        raise _refuse(f"the note of {check_id} is not text")
    if len(note) > MAX_NOTE:
        raise _refuse(f"the note of {check_id} is longer than {MAX_NOTE} characters")
    if any(not character.isprintable() for character in note):
        raise _refuse(f"the note of {check_id} is not printable")
    verb = block.get("verb")
    value = block.get("value")
    if tier == "newton":
        if not isinstance(verb, str) or verb not in request.VERBS:
            raise _refuse(f"the verb of {check_id} is not one of the verbs of the contract")
        if value is None:
            raise _refuse(f"the Newton row of {check_id} holds no value")
        value = _check_value(verb, value)
    else:
        if verb is not None or value is not None:
            raise _refuse(f"the row of {check_id} holds a verb or a value it does not need")
    return FixRow(
        check_id=check_id,
        tier=tier,
        verb=verb if isinstance(verb, str) else None,
        value=value if isinstance(value, str) else None,
        note=note,
    )


def load_fixes(path: Path | None = None) -> dict[str, FixRow]:
    """The fixes table, loaded and checked.

    Every check of the catalogue holds exactly one row, and every row
    holds a tier Newton knows.  A table that breaks any of those rules
    is refused whole: a table that is half right must never plan half
    of a domain.
    """
    where = fixes_path() if path is None else Path(path)
    try:
        raw = where.read_bytes()
    except OSError:
        raise _refuse("the fixes table is not readable") from None
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError, RecursionError):
        raise _refuse("the fixes table is not a valid table") from None
    unknown = sorted(set(data) - {"fixes"})
    if unknown:
        raise _refuse("the fixes table holds a table Newton does not know")
    blocks = data.get("fixes")
    if not isinstance(blocks, dict):
        raise _refuse("the fixes table holds no table of fixes")
    known = {check.id for check in catalogue.CHECKS}
    rows: dict[str, FixRow] = {}
    for check_id, block in blocks.items():
        if check_id not in known:
            raise _refuse(f"the fixes table holds a check the catalogue does not know: {check_id}")
        if not isinstance(block, dict):
            raise _refuse(f"the row of {check_id} is not a table")
        rows[check_id] = _row(check_id, block)
    missing = sorted(known - set(rows))
    if missing:
        raise _refuse(
            "the fixes table holds no row for "
            f"{len(missing)} checks of the catalogue: {', '.join(missing)}"
        )
    return rows


def title_of(check_id: str) -> str:
    """The title of a check of the catalogue."""
    for check in catalogue.CHECKS:
        if check.id == check_id:
            return check.title
    raise _refuse(f"the catalogue holds no check {check_id}")


# ---- the routing of one finding --------------------------------------------


@dataclass(frozen=True)
class Route:
    """Where the fix of one finding goes."""

    tier: str
    reason: str
    row: FixRow


#: The reason of a target that holds a privilege of the domain.
PRIVILEGED_REASON = (
    "The target holds a privilege of this domain, so the owner makes the "
    "change as their own admin."
)

#: The reason of a target with an adminCount of one.
ADMIN_COUNT_REASON = (
    "The target holds an adminCount of one, so the owner makes the change "
    "as their own admin."
)

#: The reason of a domain controller account.
DC_ACCOUNT_REASON = (
    "The target is a domain controller account, so the owner makes the "
    "change as their own admin."
)

#: The reason of the account Newton writes with.
WRITE_ACCOUNT_REASON = (
    "The target is the account Newton writes with, so the owner makes the "
    "change as their own admin."
)

#: The reason of a key distribution account.
KRBTGT_REASON = (
    "The target is a key distribution account, so the owner makes the "
    "change as their own admin."
)

#: The reason of a name Newton cannot name.
NAME_REASON = (
    "The target has a name Newton cannot name, so the owner makes the "
    "change as their own admin."
)

#: The reason of the finding of AD-A-18 about the head of the domain.
DOMAIN_HEAD_REASON = (
    "The finding is about the password policy of the domain, so the owner "
    "makes the change as their own admin."
)

#: The reason of the finding of AD-A-17 about a service account.
SPN_REASON = (
    "The account carries a service principal name, so Newton explains the "
    "finding and plans nothing."
)


def _is_sam(name: str) -> bool:
    """True when the name is one Newton can write."""
    return (
        request.SAM_RE.fullmatch(name) is not None
        or request.COMPUTER_SAM_RE.fullmatch(name) is not None
    )


def carries_an_spn(affected: Affected) -> bool:
    """True when the finding's evidence marks an account with an SPN.

    The check AD-A-17 reads the servicePrincipalName attribute of the row
    and writes its own sentence into the evidence of the finding
    (accounts.py: the evidence of a finding whose account carries one).
    The evidence is the finding's own data, so the routing reads it there
    and needs nothing else.
    """
    evidence = affected.evidence or ""
    return SPN_MARKER in evidence


def route(
    check_id: str,
    affected: Affected,
    facts: Mapping[str, Any],
    *,
    table: Mapping[str, FixRow] | None = None,
) -> Route:
    """Where the fix of one finding goes.

    The facts are the ones the write-side read returned for the target:
    ``privileged``, ``admin_count``, ``dc_account``, ``object_class`` and
    ``pdc``.  An empty mapping means the read answered no fact, and only
    the rules that read the name of the target can then fire.

    The judgement call of AD-A-17 comes first: an account that carries
    a service principal name is explained, whatever the facts and the
    name of the target say.
    """
    rows = load_fixes() if table is None else table
    row = rows.get(check_id)
    if row is None:
        raise _refuse(f"the fixes table holds no row for {check_id}")
    if row.tier != "newton":
        return Route(tier=row.tier, reason=row.note, row=row)
    if check_id == NEVER_EXPIRES_CHECK and carries_an_spn(affected):
        # The judgement call of AD-A-17 comes first: an account that
        # carries a service principal name is a service account, and the
        # owner decides what to do with it, whatever the directory says
        # about the target.
        return Route(tier="explain", reason=SPN_REASON, row=row)
    name = affected.name
    if facts.get("privileged") is True:
        return Route(tier="script", reason=PRIVILEGED_REASON, row=row)
    if facts.get("admin_count") == 1:
        return Route(tier="script", reason=ADMIN_COUNT_REASON, row=row)
    if facts.get("dc_account") is True:
        return Route(tier="script", reason=DC_ACCOUNT_REASON, row=row)
    if isinstance(name, str) and name:
        lowered = name.casefold()
        if lowered == request.WRITE_ACCOUNT_SAM.casefold():
            return Route(tier="script", reason=WRITE_ACCOUNT_REASON, row=row)
        if lowered == request.KRBTGT_SAM or lowered.startswith(request.RODC_KRBTGT_PREFIX):
            return Route(tier="script", reason=KRBTGT_REASON, row=row)
        if not _is_sam(name):
            return Route(tier="script", reason=NAME_REASON, row=row)
    if check_id == REVERSIBLE_CHECK and not name:
        return Route(tier="script", reason=DOMAIN_HEAD_REASON, row=row)
    return Route(tier="newton", reason=row.note, row=row)


# ---- the value of a Newton row ---------------------------------------------


def value_for(row: FixRow, live: Mapping[str, Any] | None) -> int | None:
    """The value the verb of the row needs.

    The encryption types are computed from the value the domain
    controller holds: the weak ciphers are cleared and the two strong
    ones are set, and every other bit of the value is kept.  A value the
    read did not answer counts as zero.
    """
    value = row.value
    if value is None or value == "none":
        return None
    if value.startswith("bit:"):
        return int(value[len("bit:") :])
    if value.startswith("maq:"):
        return int(value[len("maq:") :])
    if value == "etypes":
        before = 0
        if live:
            raw = live.get("etypes")
            if raw != "absent" and isinstance(raw, int) and not isinstance(raw, bool):
                before = raw
        return (before & ~WEAK_ETYPE_BITS) | AES_ETYPES
    raise _refuse(f"the value of {row.check_id} is not one of the values of the contract")


# ---- the fix of one finding -------------------------------------------------


def _audit(device: Any, check_id: str) -> tuple[wire.Document, Any, dict[str, Any]]:
    """The audit of one check on one device: the report and the rendering.

    The path is the one of the audit tool: the collector document is
    fetched, checked against the collector contract and run over by the
    catalogue.  Nothing is cached: the audit runs again on every call,
    so a finding is always one the directory holds now.
    """
    checks = [check for check in catalogue.CHECKS if check.id == check_id]
    if not checks:
        raise _refuse(f"the catalogue holds no check {check_id}")
    try:
        raw = transport.fetch(device)
    except transport.AdTransportError as exc:
        raise FixesError(str(exc)) from None
    try:
        document = wire.parse(raw, queryset.load())
    except wire.WireError as exc:
        raise FixesError(str(exc)) from None
    try:
        report = runner.run(document, device.platform, checks=checks)
    except (runner.PrivilegedKey, runner.CollectorMismatch) as exc:
        raise FixesError(str(exc)) from None
    try:
        rendered = render.render(report)
    except render.RenderError:
        raise FixesError("the report could not be rendered safely") from None
    return document, report, rendered


def _result_of(report: Any, check_id: str) -> Any:
    """The result of one check of the report."""
    for result in report.results:
        if result.check_id == check_id:
            return result
    raise FixesError(f"the audit holds no result for {check_id}")


def _affected_of(result: Any, object_sid: str) -> Affected:
    """The object of the finding that is about that SID.

    A SID is a fact and not a name, so it is compared as it is.
    """
    for finding in result.findings:
        for affected in finding.objects:
            if affected.sid is not None and affected.sid.casefold() == object_sid.casefold():
                return affected
    raise FixesError(
        "the object is not in a current finding of that check; run the "
        "audit again and ask for the fix of a finding it holds"
    )


#: The object_sid of a finding that is about no object with a SID (a
#: DNS zone, a service record, a setting of the collector host): the
#: fix of such a finding is asked for by its check id alone.
NO_SID = ""


def _rendered_findings(rendered: Mapping[str, Any], check_id: str) -> list[Any]:
    """Every rendered finding of one check, in the order of the report."""
    findings: list[Any] = []
    for result in rendered.get("results", []):
        if result.get("id") == check_id:
            findings.extend(result.get("findings", []))
    return findings


def _answer_without_sid(
    row: FixRow, result: Any, rendered: Mapping[str, Any]
) -> dict[str, Any]:
    """The fix answer of a check asked for by its id alone.

    Only an explain- or script-tier row comes here: they write nothing.
    The check must hold a finding now.  An explain row answers every
    rendered finding of the check.  A script row answers the audit's
    own fix only when no object of its findings holds a SID: a command
    names the first object that holds one, and the caller has not said
    which object it asks about.  Findings whose fixes differ are refused
    too, for the same reason: the caller has not said which one.
    """
    check_id = row.check_id
    if not result.findings:
        raise FixesError(
            f"the audit holds no current finding of {check_id}; run the "
            "audit again and ask for the fix of a finding it holds"
        )
    findings = _rendered_findings(rendered, check_id)
    if not findings:
        raise FixesError("the report holds no rendered finding of that check")
    if row.tier == "explain":
        return {"tier": "explain", "reason": row.note, "explanation": findings}
    if any(
        affected.sid for finding in result.findings for affected in finding.objects
    ):
        raise FixesError(
            f"the finding of {check_id} is about an object with a sid, and "
            "the command of its fix names it; ask with the sid of that object"
        )
    fixes_of = [
        finding.get("fix") if isinstance(finding, dict) else None
        for finding in findings
    ]
    if any(other != fixes_of[0] for other in fixes_of[1:]):
        raise FixesError(
            f"the findings of {check_id} carry different fixes, and none "
            "names an object by its sid; fix them with the admin tools of "
            "the domain"
        )
    fix = fixes_of[0]
    if not _has_a_command(fix):
        return {
            "tier": "script",
            "reason": row.note,
            "fix": fix,
            "run": NO_COMMAND_SENTENCE,
        }
    return {
        "tier": "script",
        "reason": row.note,
        "fix": fix,
        "run": ONE_PLATFORM_SENTENCE if _one_platform(fix) else RUN_SENTENCE,
    }


def _rendered_finding(rendered: Mapping[str, Any], check_id: str, object_sid: str) -> Any:
    """The rendered finding that is about that SID.

    The rendering is the one of the audit tool: every string of the
    directory is in the untrusted envelope.
    """
    for result in rendered.get("results", []):
        if result.get("id") != check_id:
            continue
        for finding in result.get("findings", []):
            for affected in finding.get("objects", []):
                sid = affected.get("sid")
                if isinstance(sid, str) and sid.casefold() == object_sid.casefold():
                    return finding
    raise FixesError("the report holds no rendered finding about that object")


def _has_a_command(fix: Any) -> bool:
    """Whether the rendered fix holds a command to run.

    A fix that only explains the change holds no command, and then the
    owner has to do the change with the admin tools of the domain.
    """
    if not isinstance(fix, dict):
        return False
    for step in fix.values():
        if not isinstance(step, dict):
            continue
        commands = step.get("commands")
        if isinstance(commands, (list, tuple)) and commands:
            return True
    return False


def _command_sid(finding: Any) -> str | None:
    """The SID the command of a finding names.

    The rendering fills the placeholder of a command with the SID of the
    first object of the finding that holds one (render: the identifiers
    of a finding), so that SID is the object the command changes.  An
    object that holds no SID names nothing, and a finding whose objects
    hold no SID at all names nothing either.
    """
    if not isinstance(finding, dict):
        return None
    objects = finding.get("objects")
    if not isinstance(objects, list):
        return None
    for affected in objects:
        if not isinstance(affected, dict):
            continue
        sid = affected.get("sid")
        if isinstance(sid, str) and sid:
            return sid
    return None


def _commands_of(fix: Any, platform: str) -> tuple[Any, ...]:
    """The commands a rendered fix holds for one platform.

    A platform whose step is missing, or whose commands are missing,
    holds no command at all.
    """
    if not isinstance(fix, dict):
        return ()
    step = fix.get(platform)
    if not isinstance(step, dict):
        return ()
    commands = step.get("commands")
    if isinstance(commands, (list, tuple)):
        return tuple(commands)
    return ()


def _one_platform(fix: Any) -> bool:
    """Whether the fix holds a command for one platform only.

    A fix that holds a command for Windows and none for Samba, or the
    other way round, is a fix for one platform: the owner runs it there
    and does the change with the admin tools of the domain on the other.
    """
    windows = _commands_of(fix, "windows")
    samba = _commands_of(fix, "samba")
    return bool(windows) != bool(samba)


def _script_answer(
    reason: str,
    rendered: Mapping[str, Any],
    check_id: str,
    object_sid: str,
) -> dict[str, Any]:
    """The answer of the script tier: the audit's own fix of the finding.

    The fix is the one the audit holds: the one-line commands of
    Windows and of Samba with the SID of the object filled in, what the
    change does and how to put it back.  Newton never runs it: the owner
    runs it as their own admin and the audit again is the read-back.

    A finding whose fix holds no command at all keeps that fix: the
    summary of the change, what it changes and how to put it back, and
    the sentence that says that there is no command to run.

    A command of the audit names the first object of the finding that
    holds a SID.  A finding asked about another of its objects would
    carry a command that changes the first one, so Newton hands back
    none of it.

    A fix that holds a command for one platform only says so: the owner
    runs that command there and does the change with the admin tools of
    the domain on the other platform.
    """
    finding = _rendered_finding(rendered, check_id, object_sid)
    fix = finding.get("fix") if isinstance(finding, dict) else None
    if not _has_a_command(fix):
        return {
            "tier": "script",
            "reason": reason,
            "fix": fix,
            "run": NO_COMMAND_SENTENCE,
        }
    command_sid = _command_sid(finding)
    if command_sid is None or command_sid.casefold() != object_sid.casefold():
        raise FixesError(
            "the audit's command for this finding names another of its "
            "objects, so Newton hands back none; ask for the fix of the "
            "first object of the finding, or fix it with the admin tools "
            "of the domain"
        )
    return {
        "tier": "script",
        "reason": reason,
        "fix": fix,
        "run": ONE_PLATFORM_SENTENCE if _one_platform(fix) else RUN_SENTENCE,
    }


def _iso_utc(moment: datetime) -> str:
    """One UTC time in the plain ISO form the script answer uses."""
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


#: What the answer says when the last reset cannot be read.
_RESET_UNREAD = (
    "The password last set time of the key distribution account was not read"
)


#: The shape of a FILETIME as the collectors write it: ASCII digits
#: only.  int() also reads underscores, a sign, spaces and the digits of
#: other scripts, and none of them is a time the directory gave.
_FILETIME_TEXT_RE = re.compile(r"[0-9]{1,19}")


def _krbtgt_last_reset(document: wire.Document) -> tuple[int | None, str]:
    """The password-last-set time of the built-in key distribution account.

    The time is the FILETIME of the directory, in 100-nanosecond ticks
    since 1601, so the answer can round the earliest next round up and
    never down.  The second value says why there is no time, and is
    empty when there is one.  There is none when the users read did not
    complete, when the account cannot be found, when its time is 0 (it
    never recorded one) or cannot be read, and when more than one row
    holds the SID of the account or its row holds more than one time or
    more than one SID: the directory then does not say which value is
    the account's.
    """
    users = document.queries.get("users")
    if users is None or users.status != "ok":
        return None, f"{_RESET_UNREAD}."
    rows = [
        row
        for row in users.rows
        if any(
            _is_krbtgt_sid(document, value) for value in row.a.get("objectSid", ())
        )
    ]
    if not rows:
        return None, f"{_RESET_UNREAD}."
    row = rows[0]
    sids = row.a.get("objectSid", ())
    values = row.a.get("pwdLastSet", ())
    if len(rows) > 1 or len(sids) > 1 or len(values) > 1:
        return None, f"{_RESET_UNREAD}: the directory gave more than one value."
    if not values or not _FILETIME_TEXT_RE.fullmatch(values[0]):
        return None, f"{_RESET_UNREAD}."
    try:
        ticks = int(values[0])
        reset = filetime_to_datetime(ticks)
    except ValueError:
        return None, f"{_RESET_UNREAD}."
    if reset is None:
        return None, f"{_RESET_UNREAD}."
    return ticks, ""


def _is_krbtgt_sid(document: wire.Document, value: str) -> bool:
    """Whether one objectSid value is the SID of the key distribution account."""
    try:
        sid = sid_from_base64(value)
    except ValueError:
        return False
    return rid_in_domain(sid, document.domain.domain_sid) == accounts.RID_KRBTGT


#: The shape of a ticket age: a number of hours of five digits at most.
#: A value of any other shape is not a number of hours, and a value of
#: thousands of digits is not a number at all.
_TICKET_AGE_RE = re.compile(r"[0-9]{1,5}")

#: The key of the ticket age of the Kerberos policy, in the case the
#: answer compares it in: the key of a profile is not case-sensitive on
#: Windows, so the answer reads it in any case.
_TICKET_AGE_KEY = "maxticketage"


@dataclass(frozen=True)
class TicketAges:
    """What the GPO templates of the audited DC say about the ticket age.

    ``read`` holds every distinct ticket age that was read as a number
    of hours, of every GPO, linked or not.  ``complete`` is True only
    when every template was read with nothing skipped or refused, no
    GPO gives the age twice with different values, every value is a
    number of hours and a Kerberos policy was read at all.  ``assumed``
    is the age the earliest time is a condition on: the largest age
    read and never less than the default, and None when the reading is
    not complete or an age of 0 was read.  ``sentence`` says it in
    plain words, with no GPO name and no GUID.
    """

    read: tuple[int, ...]
    complete: bool
    assumed: int | None
    sentence: str


#: What the answer says of every ticket age the templates give.
_AGES_CAVEAT = (
    "Newton reads them from one DC's files and cannot prove it saw every one."
)


def _hours_text(ages: tuple[int, ...]) -> str:
    """A list of ticket ages in plain words."""
    return ", ".join(str(age) for age in ages) + " hours"


def _coverage_gap(document: wire.Document) -> str:
    """Why the GPO templates were not all read, or "" when they were.

    Both collectors count a GPO folder that is not named by a GUID, and
    a GPO folder that could not be opened, in the gpp block only: the
    template walk and the walk of the preferences share those folders,
    so a skip there is a GPO whose template was never read.  A refused
    preference file of the gpp block counts too: the walk of that GPO
    did not finish as it should, and coverage is only ever made
    incomplete by more doubt, never complete.
    """
    head = document.queries.get("domain_head")
    if head is None or head.status != "ok" or len(head.rows) != 1:
        return "The head of the domain was not read in full."
    section = document.files.get("gpttmpl")
    if section is None or section.status != "ok":
        return "The GPO templates of the domain were not read in full."
    if section.parse_refused or section.skipped_special or section.skipped_nonguid:
        return "The collector refused or skipped part of the GPO templates."
    folders = document.files.get("gpp")
    if (
        folders is None
        or folders.status != "ok"
        or folders.skipped_nonguid
        or folders.skipped_special
        or folders.parse_refused
    ):
        return "The collector skipped or did not finish some GPO folders."
    return ""


def _ticket_ages(document: wire.Document) -> TicketAges:
    """The ticket ages the GPO templates of the audited DC give.

    The ages read are facts; the age the answer assumes is a condition,
    never a date Newton vouches for.  The template parser cannot be
    proven complete, so anything skipped, refused or odd leaves the
    coverage incomplete and assumes no age, and the ages read so far
    are still listed.
    """
    gap = _coverage_gap(document)
    section = document.files.get("gpttmpl")
    items = () if section is None else section.items
    policy_seen = False
    by_gpo: dict[str | None, set[str]] = {}
    for item in items:
        if not isinstance(item, wire.GptTmplItem):
            continue
        if item.section.strip().casefold() != "kerberos policy":
            continue
        policy_seen = True
        if item.key.strip().casefold() != _TICKET_AGE_KEY:
            continue
        gpo = domain_checks._guid_text(item.gpo)
        by_gpo.setdefault(gpo, set()).add(item.value.strip())
    texts = [text for values in by_gpo.values() for text in values]
    read = tuple(
        sorted({int(text) for text in texts if _TICKET_AGE_RE.fullmatch(text)})
    )
    if not gap and section is not None and not policy_seen:
        gap = (
            "The GPO templates were read, but no Kerberos policy of the domain "
            "was read in them."
        )
    if not gap and None in by_gpo:
        gap = "A ticket age came from a GPO that is not named by a GUID."
    if not gap and any(len(values) > 1 for values in by_gpo.values()):
        gap = (
            "A GPO of the domain gives the ticket age more than once with "
            "different values."
        )
    if not gap and not all(_TICKET_AGE_RE.fullmatch(text) for text in texts):
        gap = "A ticket age in the GPO templates is not a number of hours."
    if gap:
        sentence = (
            "The ticket age could not be confirmed: the GPO templates on the "
            f"audited DC were not all read. {gap}"
        )
        if read:
            sentence += f" The ticket ages read so far: {_hours_text(read)}."
        return TicketAges(read, False, None, sentence)
    default = domain_checks.MAX_TICKET_AGE_HOURS
    if read:
        sentence = (
            "The GPO templates on the audited DC set these ticket ages: "
            f"{_hours_text(read)}; {_AGES_CAVEAT}"
        )
    else:
        sentence = (
            "The GPO templates on the audited DC set no ticket age, so the "
            f"platform default of {default} hours applies; {_AGES_CAVEAT}"
        )
    if 0 in read:
        return TicketAges(read, True, None, sentence)
    return TicketAges(read, True, max((*read, default)), sentence)


def _krbtgt_replication(document: wire.Document) -> tuple[str, str]:
    """What the inbound replication of the audited DC showed, and the words.

    The first value is ``failures_seen`` when any inbound partner shows
    a failure count or an error, ``no_failures_seen`` when none does,
    and ``not_read`` when the view could not be read.  It is one DC's
    inbound view of untrusted data and no clearance: no failures seen
    is not the same as replication that works.

    The text names the count of the failures and the number of the last
    result, and never a distinguished name and never a GUID: the answer
    is read by a model, and the directory is not for it.
    """
    head = document.queries.get("domain_head")
    if head is None or head.status != "ok":
        return (
            "not_read",
            "The read of the domain head did not complete, so the inbound "
            "replication of the audited DC was not read.",
        )
    try:
        entries = replication.inbound(document)
    except ValueError:
        return (
            "not_read",
            "Inbound replication could not be read: a value of it is not the "
            "measured layout.",
        )
    if not entries:
        return (
            "not_read",
            "Inbound replication was not read: either the collector did not "
            "read the repsFrom attribute, or the domain has one DC (one "
            "domain controller) and so no inbound replication partners; the "
            "owner judges that domain.",
        )
    failed = [
        entry
        for entry in entries
        if entry["failures"] or entry["result"]
    ]
    if failed:
        numbers = ", ".join(_entry_problem(entry) for entry in failed[:3])
        more = len(failed) - 3
        if more > 0:
            numbers += f", and {more} more"
        return (
            "failures_seen",
            "The audited DC saw replication failures in its inbound view: "
            f"{numbers}.",
        )
    return (
        "no_failures_seen",
        "The audited DC saw no replication failures in its inbound view. "
        "That is all it shows: it does not show that replication works.",
    )


def _entry_problem(entry: Mapping[str, Any]) -> str:
    """What is wrong with one inbound partner, in numbers and plain words.

    The text names the count of the failures and the number of the last
    result, and never a distinguished name or a GUID: the answer is read
    by a model, and the directory is not for it.
    """
    parts: list[str] = []
    failures = int(entry["failures"] or 0)
    result = int(entry["result"] or 0)
    if failures:
        parts.append(f"{failures} consecutive failures")
    if result:
        parts.append(f"WERROR {result}")
    return " and ".join(parts)


def _host_clock() -> datetime:
    """The UTC clock of the host Newton runs on.

    The answer measures the wait window against the earlier of this
    clock and the clock of the audited domain controller, so a domain
    controller whose clock runs ahead cannot open the window early.
    """
    return datetime.now(timezone.utc)


def _now_of(document: wire.Document) -> datetime | None:
    """The moment the answer measures against.

    It is the earlier of the audit's own time and the clock of the
    host, so neither a domain controller whose clock runs ahead nor one
    whose clock runs behind can open the wait window early.

    None means the time of the audit cannot be read, and then the wait
    window cannot be judged at all.
    """
    try:
        started = parse_gentime(document.started)
    except ValueError:
        return None
    return min(started, _host_clock())


#: The ticks of a FILETIME in one second: a tick is 100 nanoseconds.
_TICKS_PER_SECOND = 10_000_000

#: The last sentence of the answer of a Windows document, word for word.
_WINDOWS_CLOSING_SENTENCE = (
    "Newton cannot tell whether a round is safe: it sees only the inbound "
    "replication of the audited DC. Before any round, check replication on "
    "every DC from the PDC (repadmin /replsummary) and re-read krbtgt's "
    "pwdLastSet there."
)

#: The last sentence of the answer of a Samba document, word for word.
_SAMBA_CLOSING_SENTENCE = (
    "Newton cannot tell whether a round is safe: it sees only the inbound "
    "replication of the audited DC. Before any round, check replication on "
    "every DC from the PDC (samba-tool drs showrepl) and re-read krbtgt's "
    "pwdLastSet there."
)

#: The last sentence of every krbtgt answer, word for word, per collector.
#: The collector of the document is the platform of the domain, and the
#: replication of a Samba domain is read with the tool of Samba.
KRBTGT_CLOSING_SENTENCE: dict[str, str] = {
    "windows": _WINDOWS_CLOSING_SENTENCE,
    "samba": _SAMBA_CLOSING_SENTENCE,
}

#: What the earliest time of the next round counts from: the reset the
#: audited DC reports, which is only as good as that DC's view.
_COUNTED_FROM = "counted from the last reset the audited DC reports"

#: The rule of the two rounds, said in every krbtgt answer of a Windows
#: document.
_TWO_ROUND_SENTENCE = (
    "A full rotation is two rounds, and the second round is not before one "
    "ticket age after the last reset; a round inside that window takes the "
    "existing tickets with it."
)

#: The rule of the three resets, said in every krbtgt answer of a Samba
#: document.  The Samba KDC accepts a ticket under the key of the current
#: reset and under the two keys before it, so a rotation that retires the
#: old key is three resets and not two rounds.
_THREE_ROUND_SENTENCE = (
    "On Samba a full rotation is three resets, because the Samba KDC still "
    "accepts tickets under the two keys before the current one (measured on "
    "Samba 4.22); each reset is not before one ticket age after the reset "
    "before it, and a reset inside that window takes the existing tickets "
    "with it."
)


def _krbtgt_answer(
    answer: dict[str, Any], document: wire.Document
) -> dict[str, Any]:
    """Add the facts of the reset timing to AD-A-27.

    The answer is still the script tier: Newton runs nothing, and the
    owner runs the resets.  The rule of the rotation is the one of the
    platform of the document: a Windows domain is rotated with two
    rounds and a Samba domain with three resets.  The answer gives the
    last reset, the ticket ages the GPO templates gave and whether they
    were all read, the earliest time of the next round as a condition on
    the ticket age (a lower bound, never a date Newton vouches for),
    whether that time has passed by the clock of the answer, and what the
    inbound replication of the audited DC showed.  It never says
    that a round is safe: Newton sees one DC's inbound view of
    untrusted data and cannot know that.

    A reset that cannot be read, templates that were not all read and
    an age of 0 give no earliest time and no window.
    """
    ticks, reset_text = _krbtgt_last_reset(document)
    reset = None if ticks is None else filetime_to_datetime(ticks)
    ages = _ticket_ages(document)
    age = ages.assumed
    seen, replication_text = _krbtgt_replication(document)
    now = _now_of(document)

    # The collector of the document is the platform of the domain, and
    # wire.py has already checked that it is one Newton knows.
    collector = document.collector
    sentences = [
        _THREE_ROUND_SENTENCE if collector == "samba" else _TWO_ROUND_SENTENCE
    ]
    if reset is None:
        sentences.append(reset_text)
    sentences.append(ages.sentence)
    if 0 in ages.read:
        sentences.append(
            "A GPO of the domain holds a ticket age of 0, and a ticket age of "
            "0 means tickets do not expire, so no wait window ever opens."
        )

    next_round: datetime | None = None
    if ticks is not None and age is not None:
        # The end of the window in ticks, rounded UP to a whole second:
        # the time the answer prints and the time it compares against
        # are one time, and neither is before the true end.
        end_ticks = ticks + age * 3600 * _TICKS_PER_SECOND
        seconds = -(-end_ticks // _TICKS_PER_SECOND)
        try:
            next_round = FILETIME_EPOCH + timedelta(seconds=seconds)
        except OverflowError:
            next_round = None
            sentences.append(
                f"With a ticket age of {age} hours the next round falls "
                "outside the time a computer can hold."
            )

    if next_round is None:
        window = "indeterminate"
        sentences.append("The earliest time of the next round cannot be given.")
    else:
        condition = (
            f"If the effective ticket age is {age} hours, the next round is not "
            f"before {_iso_utc(next_round)}, {_COUNTED_FROM}. That is a "
            "condition, not a date Newton vouches for."
        )
        if now is None:
            window = "indeterminate"
            sentences.append(
                f"{condition} The time of the audit could not be read, so the "
                "window cannot be judged."
            )
        elif now < next_round:
            window = "not_yet"
            sentences.append(f"{condition} That time has not come yet.")
        else:
            window = "elapsed_unchecked"
            sentences.append(
                f"{condition} That time has passed by this clock; it clears "
                "nothing."
            )
    sentences.append(replication_text)
    sentences.append(KRBTGT_CLOSING_SENTENCE[collector])
    return {
        **answer,
        "replication_seen": seen,
        "last_reset": None if reset is None else _iso_utc(reset),
        "ticket_ages_read": list(ages.read),
        "age_coverage": "complete" if ages.complete else "incomplete",
        "assumed_ticket_age_hours": age,
        "next_round_not_before": None if next_round is None else _iso_utc(next_round),
        "window": window,
        "readiness": " ".join(sentences),
    }


def _read_target(
    verb: str,
    sam: str | None,
    guid: str | None,
) -> dict[str, Any]:
    """The target of the write-side read."""
    if sam is not None:
        return {"sam": sam}
    if guid is not None:
        return {"guid": guid}
    raise _refuse("the read of the target needs a name or a guid")


def _read(
    device: Any,
    verb: str,
    target: Mapping[str, Any],
    send: Any,
) -> dict[str, Any]:
    """One write-side read: the facts of the target and its image."""
    body = {
        "v": 1,
        "mode": "read",
        "device": device.name,
        "verb": verb,
        "target": dict(target),
    }
    try:
        answer = send(device, body)
    except write_transport.TransportError as exc:
        raise FixesError(
            f"the domain controller {device.name} did not answer the read "
            f"({exc.message}); nothing was written"
        ) from None
    except RunnerRefused:
        raise FixesError(
            f"the session with the domain controller {device.name} was "
            "refused before it started; nothing was written"
        ) from None
    if not isinstance(answer, dict) or answer.get("code") != "ok":
        raise FixesError(
            f"the domain controller {device.name} did not answer the read; "
            "nothing was written"
        )
    return answer


def _facts_of(answer: Mapping[str, Any]) -> dict[str, Any]:
    """The facts of the target, as the read returned them."""
    facts = answer.get("facts")
    if not isinstance(facts, dict):
        raise FixesError(
            "the domain controller did not answer the facts of the target; "
            "nothing was written"
        )
    target = facts.get("target")
    if not isinstance(target, dict):
        raise FixesError(
            "the domain controller did not answer the facts of the target; "
            "nothing was written"
        )
    return target


def _same_identifier(planned: Mapping[str, Any], affected: Affected) -> bool | None:
    """Whether the planned target is the object of the finding.

    True when they are the same object, False when they are not, and
    None when the two cannot be compared: the read answered no
    identifier the finding holds.
    """
    planned_sid = planned.get("sid")
    planned_guid = planned.get("guid")
    if isinstance(planned_sid, str) and affected.sid:
        return planned_sid.casefold() == affected.sid.casefold()
    if isinstance(planned_guid, str) and affected.guid:
        return planned_guid.casefold() == affected.guid.casefold()
    return None


def _drop_plan(plan_id: str) -> None:
    """Delete the plan file of a plan that must not be applied."""
    try:
        store.plan_path(plan_id).unlink()
    except OSError:
        pass


def plan_fix(
    write_device: Any,
    audit_device: Any,
    check_id: str,
    object_sid: str,
    *,
    devices: Mapping[str, Any] | None = None,
    send: Any = None,
) -> dict[str, Any]:
    """Plan the fix of one finding of the audit.

    The device is the write entry that stands for the domain; the audit
    device is an AD read entry of the same inventory.  The audit runs
    again for that one check, and the finding must be one the audit
    holds now.

    A finding of the script tier answers the audit's own fix of the
    finding and the sentence that the owner runs it as their own admin,
    and writes nothing.

    A finding about no object with a SID (a DNS zone, a service record)
    is asked for with an empty ``object_sid`` (``NO_SID``): an explain-
    or script-tier row then answers by the check id alone, when the
    audit holds a finding of that check now.  A Newton-tier row still
    needs the SID, because it writes one object.  A finding of the explain tier answers the
    explanation of the catalogue and writes nothing.  A finding of the
    Newton tier is planned like any other change, and the plan carries
    the check it fixes.

    The answer of AD-A-27, the reset of the key distribution account,
    also gives what the inbound replication of the audited domain
    controller showed and the earliest time of the next reset round.
    """
    if object_sid != NO_SID and not _is_sid(object_sid):
        raise FixesError("the object of the finding must be a sid")
    table = load_fixes()
    row = table.get(check_id)
    if row is None:
        raise FixesError(f"the fixes table holds no row for {check_id}")
    if object_sid == NO_SID:
        if row.tier not in ("explain", "script"):
            raise FixesError(
                f"Newton writes the fix of {check_id} to one object, so it "
                "needs the sid of the object of the finding"
            )
        document, report, rendered = _audit(audit_device, check_id)
        return _answer_without_sid(row, _result_of(report, check_id), rendered)
    document, report, rendered = _audit(audit_device, check_id)
    result = _result_of(report, check_id)
    affected = _affected_of(result, object_sid)

    if row.tier == "script":
        answer = _script_answer(row.note, rendered, check_id, object_sid)
        if check_id == KRBTGT_CHECK:
            return _krbtgt_answer(answer, document)
        return answer
    if row.tier == "explain":
        return {
            "tier": "explain",
            "reason": row.note,
            "explanation": _rendered_finding(rendered, check_id, object_sid),
        }

    sender = write_transport.send if send is None else send
    inventory_devices = plan.load_devices(devices)
    name = affected.name
    is_head = check_id == DOMAIN_HEAD_CHECK
    sam: str | None = None
    names: list[str] = []
    if not is_head:
        if not isinstance(name, str) or not name or not _is_sam(name):
            # A finding that names no account, or one whose name Newton
            # cannot write, is a finding Newton cannot read either: the
            # rules of the table answer it without a read.
            routed = route(check_id, affected, {}, table=table)
            if routed.tier == "script":
                return _script_answer(
                    routed.reason, rendered, check_id, object_sid
                )
            if routed.tier == "explain":
                return {
                    "tier": "explain",
                    "reason": routed.reason,
                    "explanation": _rendered_finding(rendered, check_id, object_sid),
                }
            raise FixesError(
                "the finding names no account Newton can change, so Newton "
                "plans nothing for it"
            )
        sam = name
        names = [name]

    guid: str | None = None
    if is_head:
        try:
            guid = inventory.domain_guid(inventory_devices, write_device.name)
        except plan.WriteError as exc:
            raise FixesError(str(exc)) from None
    answer = _read(
        write_device,
        row.verb or "",
        _read_target(row.verb or "", sam, guid),
        sender,
    )
    facts = _facts_of(answer)
    routed = route(check_id, affected, facts, table=table)
    if routed.tier == "script":
        return _script_answer(routed.reason, rendered, check_id, object_sid)
    if routed.tier == "explain":
        return {
            "tier": "explain",
            "reason": routed.reason,
            "explanation": _rendered_finding(rendered, check_id, object_sid),
        }

    live = answer.get("live")
    value = value_for(row, live if isinstance(live, dict) else None)
    try:
        planned = plan.plan_change(
            write_device.name,
            row.verb or "",
            names,
            value,
            fix={"check_id": check_id, "title": title_of(check_id)},
            send=sender,
            devices=inventory_devices,
        )
    except plan.WriteError as exc:
        raise FixesError(str(exc)) from None
    same = _same_identifier(planned.get("target", {}), affected)
    if same is not True:
        _drop_plan(str(planned.get("plan_id", "")))
        if same is None:
            raise FixesError(
                "the identifier of the planned target cannot be checked "
                "against the finding; the plan was dropped and nothing was "
                "written"
            )
        raise FixesError(
            "the planned target is not the object of the finding; the plan "
            "was dropped and nothing was written"
        )
    rendered_plan = write_render.plan(planned)
    rendered_plan["tier"] = "newton"
    rendered_plan["reason"] = routed.reason
    return rendered_plan
