"""Parsing what the router's change script prints: the backup path, the
plan lines, the apply result and the held window.

Moved verbatim from server.py (refactor PR 3); server.py re-exports every
name here, so ``server.<name>`` and ``from .server import <name>`` keep
working.
"""

from __future__ import annotations

import re
from typing import Any

from .policy import (
    ANON_SECTION_RE,
    CONFIG_NAME_RE,
    SECTION_NAME_RE,
    SECTION_TYPE_RE,
    parse_section_fact_line,
)
from .read_check import KNOWN_UCI_CONFIGS

_CONFIGHASH_RE = re.compile(
    r"^CONFIGHASH ([0-9a-f]{32}) ([A-Za-z0-9_-]{1,64})$"
)


def parse_section_fact(section_line: str) -> tuple[tuple[str, str], tuple[str | None, str | None]] | None:
    """Parse one router SECTION line (without its ``SECTION `` prefix) into
    the policy's ``section_facts`` entry: ``((config, section), (type, name))``
    with ``-`` mapped to None (the plan exposes the raw lines; this is the
    minimum the host policy needs of them)."""
    return parse_section_fact_line(section_line)


def _remove_config_hashes(stdout: str) -> tuple[str, str]:
    """Return stdout without CONFIGHASH lines and their normalized text."""
    kept: list[str] = []
    hashes: list[str] = []
    for line in stdout.split("\n"):
        match = _CONFIGHASH_RE.fullmatch(line)
        if match is None:
            kept.append(line)
            continue
        hashes.append(f"{match.group(1)} {match.group(2)}\n")
    return "\n".join(kept), "".join(hashes)


# The host's machine line: what the router runs now, for a session the
# guard put back on its own.  The host prints it, because the router's
# status line is cut at 120 characters and the field stands at its end.
def _status_running(stdout: str, session_id: str) -> str | None:
    """The host's RUNNING line for this session, or None.

    The host prints one machine line of its own, `RUNNING session=<sid>
    <value>`, when the router's status line ends in the whole field
    running=match|differs|unproven|boot.  The MCP trusts that line only:
    the router's line is cut on the way and the field can be lost there.
    The value is one of the four the router prints; no other text of any
    line reaches the caller.
    """
    pattern = re.compile(
        rf"^RUNNING session={re.escape(session_id)} (match|differs|unproven|boot)$"
    )
    for raw in (stdout or "").split("\n"):
        line = raw.removesuffix("\r")
        match = pattern.match(line)
        if match is not None:
            return match.group(1)
    return None


def classify_apply(returncode: int, stdout: str, session_id: str) -> str:
    """Classify only unambiguous outcome lines emitted for this apply session."""
    sid = re.escape(session_id)
    # Device text is untrusted.  Python's universal line splitting also treats
    # U+2028/U+2029, NEL and several C0 controls as line boundaries; only the
    # protocol's LF (with an optional CRLF suffix) may create a classifier line.
    lines = [line.removesuffix("\r") for line in stdout.split("\n")]
    final = next((line for line in reversed(lines) if line.strip()), "")
    if returncode == 0 and re.match(rf"^CONFIRMED session={sid}(\s|$)", final):
        return "confirmed"
    if returncode == 0 and re.match(rf"^HELD session={sid} until=[0-9]{{1,12}}(\s|$)", final):
        return "held"
    if returncode == 1 and re.match(rf"^ROLLBACK WINDOW PASSED session={sid}(\s|$)", final):
        return "rolled_back"
    if (re.match(rf"^ALERT session={sid}(\s|$)", final)
            or "OUTCOME UNKNOWN" in final
            # an earlier run applied the session: it may be live or confirmed
            or re.match(rf"^ERROR: apply refused: the router says session {sid} was already applied ", final)
            or any(re.match(rf"^APPLIED session={sid}(\s|$)", line) for line in lines)):
        return "unknown"
    return "error"


def _host_confirm_refusal_re(session_id: str) -> re.Pattern[str]:
    """The wrapper's confirm refusals in which this run confirmed nothing:
    made before any router call, or after its checks found the router had
    already confirmed the session (an earlier confirm whose answer was lost)."""
    sid = re.escape(session_id)
    return re.compile(
        rf"^ERROR: (?:no held apply of session {sid} on this host"
        rf"|session {sid} was already confirmed"
        rf"|the hold record of session {sid} is malformed"
        rf"|the window of session {sid} has closed"
        rf"|session {sid} is already confirmed on the router"
        rf"|the held apply of session {sid} ran a client check; run the confirm "
        rf"with the same OWRT_LOCAL_CHECK as the apply"
        rf"|usage: [^;]*); nothing confirmed"
    )


def held_until_of(stdout: str, session_id: str) -> int | None:
    """The until= time of the wrapper's final HELD line, or None."""
    sid = re.escape(session_id)
    lines = [line.removesuffix("\r") for line in stdout.split("\n")]
    final = next((line for line in reversed(lines) if line.strip()), "")
    match = re.match(rf"^HELD session={sid} until=([0-9]{{1,12}})(\s|$)", final)
    return int(match.group(1)) if match else None


def parse_backup(output: str) -> dict[str, Any] | None:
    match = re.search(r"^BACKUP\s+(\S+)\s+\((\d+) config files\)", output, re.MULTILINE)
    return {"backup_path": match.group(1), "config_files": int(match.group(2))} if match else None


STAGEDCHECK_LINE_RE = re.compile(
    r"^STAGEDCHECK fw4 (?:(pass|skipped-untouched)|(not-checked) ([a-z0-9-]{1,40}))[ \t]*$", re.MULTILINE
)
PROBES_LINE_RE = re.compile(r"^PROBES ([0-9]{1,3}) ([0-9a-f]{64})\s*$", re.MULTILINE)
PROFILE_LINE_RE = re.compile(r"^PROFILE (lab|prod)\s*$", re.MULTILINE)
APPROVAL_LINE_RE = re.compile(r"^APPROVAL (required|not-required)\s*$", re.MULTILINE)
PLANDIGEST_LINE_RE = re.compile(r"^PLANDIGEST ([0-9a-f]{64})\s*$", re.MULTILINE)
SECTION_LINE_RE = re.compile(r"^SECTION (.+)$", re.MULTILINE)
# every line of the head that starts with the word, whatever follows it: each
# one must be exactly the grammar below, or the plan is refused
SECTION_WAS_LINE_RE = re.compile(r"^section-was.*$", re.MULTILINE | re.IGNORECASE)
LEASH_LINE_RE = re.compile(r"^LEASH (.+)$", re.MULTILINE)


# What the router program and the wrapper print for a seal line.  The program
# puts every field through ``rf``: these characters only, 64 at most, ``-``
# for none.  The wrapper cuts what follows the word at 120 bytes, which a
# ``section`` line can reach; a ``leash`` line cannot.
_SEAL_FIELD = r"[A-Za-z0-9_.@:\[\]-]{1,64}"
_SEAL_FIELD_RE = re.compile(_SEAL_FIELD)
_LEASH_GRAMMAR_RE = re.compile(
    rf"LEASH (?:profile-prod -|(?!profile-prod )[a-z0-9-]+ {_SEAL_FIELD})"
)
_SEAL_CUT = 120


def _seal_line_ok(line: str) -> bool:
    """Is a head line that looks like a seal line exactly one?

    Any line that starts with the word, in any case and after any blanks,
    must be what the program prints: a line that was read past would say
    the router has nothing against the change.
    """
    word = line.lstrip().upper()
    if word.startswith("SECTION-WAS"):
        return parse_section_was_line(line) is not None
    if word.startswith("LEASH"):
        return _LEASH_GRAMMAR_RE.fullmatch(line) is not None
    if not word.startswith("SECTION"):
        return True
    if not line.startswith("SECTION "):
        return False
    rest = line[len("SECTION "):]
    fields = rest.split(" ")
    if len(rest) == _SEAL_CUT:
        # cut short by the wrapper: it may end early, or right after a space
        if fields[-1] == "":
            fields.pop()
    elif len(fields) != 4 or len(rest) > _SEAL_CUT:
        return False
    return len(fields) <= 4 and all(_SEAL_FIELD_RE.fullmatch(field) for field in fields)


def parse_section_was_line(line: str) -> tuple[str, str, str] | None:
    """Parse one ``SECTION-WAS <cfg> <section> <committed type>`` plan line.

    Exactly one space between the four tokens and nothing after the last
    one; every field matches the grammar the ``section`` fact lines use, and
    the type is never the program's empty marker ``-``.  None for anything
    else: the caller refuses the plan rather than guess.
    """
    if not line.startswith("SECTION-WAS"):
        return None
    fields = line[len("SECTION-WAS"):].split(" ")
    if len(fields) != 4 or fields[0] != "":
        return None
    _, config, section, committed_type = fields
    if not CONFIG_NAME_RE.fullmatch(config):
        return None
    if not (SECTION_NAME_RE.fullmatch(section) or ANON_SECTION_RE.fullmatch(section)):
        return None
    if committed_type == "-" or not SECTION_TYPE_RE.fullmatch(committed_type):
        return None
    return config, section, committed_type


def parse_plan(output: str) -> dict[str, Any] | None:
    """Parse the plan-branch owrt-change.sh output (design 3.5b/7.1).

    After STAGED the script echoes BASEHASH, PROBES <n> <sha>, PROFILE,
    SECTION lines, SECTION-WAS lines, LEASH lines, APPROVAL
    required|not-required and PLANDIGEST <64hex>, then the masked diff.  A
    missing or malformed line (a digest that is not 64 hex, an APPROVAL
    that is neither word) is an error, not a guess: None comes back and
    plan() refuses.
    """
    backup = parse_backup(output)
    staged = re.search(r"^STAGED\s+session=([0-9a-f]{32})\b", output, re.MULTILINE)
    base_hash = re.search(r"^BASEHASH\s+([0-9a-f]{64})\s*$", output, re.MULTILINE)
    block = re.search(r"^----- diff -----\n(.*?)^----------------\s*$", output, re.MULTILINE | re.DOTALL)
    if not backup or not staged or not base_hash or not block:
        return None
    # the router-fact lines live before the diff block; diff text must not
    # be able to forge them
    head = output[: block.start()]
    probes_line = PROBES_LINE_RE.search(head)
    profile = PROFILE_LINE_RE.search(head)
    approval = APPROVAL_LINE_RE.search(head)
    digest = PLANDIGEST_LINE_RE.search(head)
    if not probes_line or not profile or not approval or not digest:
        return None
    if not all(_seal_line_ok(line) for line in head.split("\n")):
        return None
    # a lab router asks for approval exactly when its leash has a line
    # (newton-router, cmd_seal): asking with none means a line was lost
    if (profile.group(1) == "lab" and approval.group(1) == "required"
            and not LEASH_LINE_RE.search(head)):
        return None
    diff = block.group(1).rstrip("\n")
    configs = sorted({_safe_config_name(m.group(1)) for line in diff.splitlines() if (m := re.match(r"^[-@^+]?([a-z0-9_-]+)\.", line.strip()))})
    # The committed types the router reported for retyped sections.  These lines are
    # sealed output, not hash-bound, so the host validates them itself and refuses
    # anything it cannot read exactly: the router prints one line per section, right
    # after the section line of the same (config, section).
    section_keys = set()
    for match in SECTION_LINE_RE.finditer(head):
        parsed_fact = parse_section_fact_line(match.group(1))
        if parsed_fact is not None:
            section_keys.add(parsed_fact[0])
    sections_was: list[tuple[str, str, str]] = []
    seen_was: set[tuple[str, str]] = set()
    for match in SECTION_WAS_LINE_RE.finditer(head):
        entry = parse_section_was_line(match.group(0))
        if entry is None:
            return None
        key = (entry[0], entry[1])
        if key in seen_was or key not in section_keys:
            return None
        seen_was.add(key)
        sections_was.append(entry)
    # The staged-config check.  Exactly one well-formed line before the diff, else
    # the result is "not-checked": a missing or odd report is never read as a pass.
    reports = list(STAGEDCHECK_LINE_RE.finditer(head))
    if len(reports) == 1 and len(re.findall(r"^STAGEDCHECK\b", head, re.MULTILINE)) == 1:
        hit = reports[0]
        fw4, reason = (hit.group(1), "") if hit.group(1) else (hit.group(2), hit.group(3))
    else:
        fw4, reason = "not-checked", "no-report"
    staged_check = {
        "fw4": fw4,
        "reason": reason,
        # fw4's check covers the firewall config only; every other touched package has no
        # check before the apply (dnsmasq and the rest have no dry run), and a firewall
        # change that was not checked is listed too.
        "not_checked": [c for c in configs if not (c == "firewall" and fw4 == "pass")],
    }
    return {
        "staged_check": staged_check,
        "session_id": staged.group(1),
        "base_hash": base_hash.group(1),
        "diff": diff,
        "backup_path": backup["backup_path"],
        "touched_configs": configs,
        "probes_count": int(probes_line.group(1)),
        "probes_sha": probes_line.group(2),
        "profile": profile.group(1),
        "sections": [m.group(1) for m in SECTION_LINE_RE.finditer(head)],
        # the host's own working value: never in the plan record, the plan hash or a tool result
        "sections_was": sections_was,
        "leash": [m.group(1) for m in LEASH_LINE_RE.finditer(head)],
        "approval_required": approval.group(1) == "required",
        "digest": digest.group(1),
    }


def _safe_config_name(name: str) -> str:
    return name if name in KNOWN_UCI_CONFIGS else "other"
