"""Timeouts, next-step texts and the approval reasons returned to the model.

Moved from server.py unchanged; server.py re-exports these names.
"""

from __future__ import annotations


# The time limit of one owrt-change.sh run that names none: a plan
# is a backup plus a few ssh calls, a status or abort one or two.  The apply
# and the confirm set their own.
SCRIPT_TIMEOUT_S = 180

BACKUP_TIMEOUT_ERROR = (
    "the backup did not finish in time, so no backup was taken; a partial file may be "
    "left in the backups directory. Check that the router answers (newton_read uptime); "
    "if it does, plan once more, and if the backup times out again, ask the owner to "
    "look at the router instead of planning again"
)
PLAN_TIMEOUT_ERROR = (
    "planning did not finish in time, so whether the change was staged on the router is "
    "not known. The router may not be answering: check it with newton_read uptime first, "
    "and if that times out too, ask the owner to look at the router instead of planning "
    "again. Once it answers, plan again (if the router then says it is busy with a "
    "session of this login, abort that session with newton_abort_change, then plan again)"
)
STATUS_TIMEOUT_NEXT_STEP = (
    "The router did not answer in time, so nothing new is known about this change. The "
    "router may not be answering: check it with newton_read uptime before you call "
    "newton_change_status again; unless the change was confirmed, the router rolls it back "
    "when its window ends."
)
# The next step for a status whose running field says the running network does not
# match the settings the guard put back (design 6.5). It is the host's own NOTE
# text, without its `NOTE session=...: ` prefix.
RUNNING_MISMATCH_NEXT_STEP = (
    "the router put the old settings back on its own, but Newton cannot show the running "
    "network matches them; on the router run: reload_config; /etc/init.d/firewall restart; "
    "wifi reload"
)
ABORT_TIMEOUT_NEXT_STEP = (
    "The abort did not finish in time, so whether it rolled the change back is not known "
    "from here. Call newton_change_status to see where it stands; unless the change was "
    "confirmed, the router rolls it back when its window ends."
)
# The refusal of a confirm whose plan record cannot be read: the record of
# this device and session is gone, or it is not the record that was sealed
# (its hash does not match), or its explanation does not parse.  A confirm
# that cannot say which claims the change was sealed with is not made
# without them.
PLAN_RECORD_UNREADABLE = (
    "the plan record of this session cannot be read; the change was not "
    "confirmed and the router puts it back at its deadline"
)


def _timeout_text(value: object) -> str:
    """The partial output a ``subprocess.TimeoutExpired`` carries, as text.

    ``subprocess.run(text=True)`` still raises with BYTES in ``stdout`` and
    ``stderr`` when it times out, so bytes are decoded (bad bytes
    replaced), a str is kept and anything else is empty.
    """
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return ""


def returned_approval_reasons(reasons: list[str], uci_batch: str, diff: str) -> list[str]:
    """Approval reasons safe to return to the model, deduped, order kept.

    The plan record keeps the full reasons; this value must carry no device
    text outside the envelope.  A reason that ends with ``": "`` followed by
    a quoted staged-diff or batch line (cut to 120 characters, with or
    without its leading ``-+@^`` op character, the way ``classify`` quotes
    it) is cut to the text before that line.  Every other reason — the prod
    profile reason, the non-trivial-check reason — keeps its ``": "`` and
    stays whole.
    """
    candidates: list[str] = []
    for source in (diff, uci_batch):
        for raw_line in source.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            candidates.append(": " + line[:120])
            if line[0] in "-+@^":
                candidates.append(": " + line[1:][:120])
    candidates = sorted(dict.fromkeys(candidates), key=len, reverse=True)
    stripped: list[str] = []
    for reason in reasons:
        kept = reason
        for candidate in candidates:
            if reason.endswith(candidate):
                kept = reason[: -len(candidate)]
                break
        stripped.append(kept)
    return list(dict.fromkeys(stripped))


APPLY_TIMEOUT_NEXT_STEP = (
    "The apply did not finish in time, so whether the change was applied or confirmed is not "
    "known from here. Call newton_change_status with this device and session_id to see where "
    "it stands; the router rolls the change back when its window ends unless it was confirmed."
)

HELD_NEXT_STEP = (
    "The change is live and NOT confirmed: the router rolls it back on its own when its window "
    "ends (confirm_by, UNIX seconds). Ask the owner to test it now, from a client if the router "
    "cannot test it. Then call newton_confirm_change with this device and session_id to keep "
    "it, or newton_abort_change to roll it back, before the window ends. The window is the "
    "plan's timeout_s minus 15 s (timeout_s is 90 s by default, 60 to 600), and the verify "
    "rounds already used part of "
    "it; if that is too short for a client test, abort and plan the change again with a longer "
    "timeout_s. A rollback (the window ending unconfirmed, or newton_abort_change) puts back "
    "every /etc/config file as it was before the apply, so it also undoes any other setting "
    "saved during the window (in LuCI or with uci commit): ask the owner not to change other "
    "settings while testing."
)
