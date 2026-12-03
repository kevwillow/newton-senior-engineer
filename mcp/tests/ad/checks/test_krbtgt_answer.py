"""The answer of AD-A-27, the reset of the key distribution account.

The answer gives the owner the facts and the earliest time of the next
reset round: the last reset, the ticket age, and what the inbound
replication of the audited domain controller showed.  It never says that
a round is safe, because Newton sees one domain controller's inbound
view of untrusted data and cannot know that: the owner checks that on
the PDC, just before a round.

The document of the lab is the measured one, and every test changes one
thing in it.  The two domains of the lab are two documents: the Windows
domain is rotated with two rounds and the Samba domain with three
resets, and the answer of each says which one it is.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import struct
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

import pytest

import newton_mcp.server as server
from newton_mcp.ad import fixes
from newton_mcp.ad import transport as ad_transport


#: The measured collector document of the lab domain.
MEASURED = Path(__file__).resolve().parents[1] / "fixtures" / "win-dc-audit-r3.json"

#: The write entry that stands for the domain, and the AD read entry.
DOMAIN = "win-dc1"
AUDIT_DEVICE = "dc1"

#: The domain of the measured document, and its key distribution account.
DOMAIN_SID = "S-1-5-21-2694141092-4246003333-2665853310"
KRBTGT_SID = f"{DOMAIN_SID}-502"

#: The seconds since 1601 of a successful replication: the
#: 2026-11-08T20:00:00Z of the lab, inside the day of the measured audit.
FRESH_SUCCESS = 13438641600

#: The source domain controller of a synthetic inbound value: a real
#: GUID, so the value names a partner and not nobody.
SOURCE_GUID = uuid.UUID("98f6d1c0-b2d2-49c6-8a16-120e917e66ec")

#: The hours the answer reads of the Kerberos policy of the lab: the
#: MaxTicketAge of the Default Domain Policy.
TICKET_AGE_HOURS = 10

#: The epoch of the times of the directory: the 1601 of the FILETIME.
EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

#: The clock of the host Newton runs on, as the answer reads it: the
#: day after the measured audit, so the answer measures against the
#: audit's own time.
HOST_CLOCK = datetime(2026, 11, 9, 0, 0, 0, tzinfo=UTC)

#: The moment the measured audit started: the answer measures the wait
#: window against the earlier of this moment and the clock of the host.
AUDIT_START = datetime(2026, 11, 8, 22, 18, 38, tzinfo=UTC)


def _reps_from(
    failures: int,
    result: int,
    last_success: int = FRESH_SUCCESS,
    last_attempt: int | None = None,
    source: uuid.UUID = SOURCE_GUID,
) -> str:
    """One inbound replication value of the measured layout.

    The last attempt is the last success unless the test says
    otherwise, and the source domain controller is a real GUID unless
    the test plants the GUID of nobody.
    """
    raw = bytearray(192)
    struct.pack_into("<I", raw, 0, 1)
    struct.pack_into("<I", raw, 8, len(raw))
    struct.pack_into("<I", raw, 12, failures)
    struct.pack_into("<Q", raw, 16, last_success)
    struct.pack_into(
        "<Q", raw, 24, last_success if last_attempt is None else last_attempt
    )
    struct.pack_into("<I", raw, 32, result)
    raw[160:176] = source.bytes_le
    return base64.b64encode(raw).decode("ascii")


def _filetime(moment: datetime) -> str:
    """The FILETIME of a moment, the way the collectors write it."""
    seconds = int((moment - EPOCH).total_seconds())
    return str(seconds * 10_000_000)


def _document(edit: Callable[[dict[str, Any]], None] | None = None) -> bytes:
    """The measured collector document, edited by the test."""
    document = json.loads(MEASURED.read_text(encoding="utf-8"))
    if edit is not None:
        edit(document)
    return json.dumps(document).encode("utf-8")


def _row(document: dict[str, Any], query_id: str, sam: str) -> dict[str, Any]:
    """The row of one query that holds that name."""
    for row in document["queries"][query_id]["rows"]:
        if row["a"].get("sAMAccountName", [""])[0] == sam:
            return row
    raise AssertionError(f"the document holds no {sam}")


def _old_krbtgt(document: dict[str, Any]) -> None:
    """Make AD-A-27 a current finding, with a hand-checked reset time."""
    _row(document, "users", "krbtgt")["a"]["pwdLastSet"] = ["134116992000000000"]


def _with_replication(values: list[str]) -> Callable[[dict[str, Any]], None]:
    """An edit that gives the domain head these replication values."""

    def edit(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["queries"]["domain_head"]["rows"][0]["a"]["repsFrom"] = values

    return edit


def _with_ticket_age(value: str) -> Callable[[dict[str, Any]], None]:
    """An edit that sets the MaxTicketAge of the Kerberos policy."""

    def edit(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        for item in document["files"]["gpttmpl"]["items"]:
            if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
                item["value"] = value

    return edit


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The state directory of the test."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))


@pytest.fixture(autouse=True)
def host_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clock of the host Newton runs on, as the answer reads it.

    The audit of the lab started at this very moment, so the answer
    measures the replication against the time of the audit and not
    against the clock of the machine that runs the test.
    """
    monkeypatch.setattr(fixes, "_host_clock", lambda: HOST_CLOCK)


@pytest.fixture
def inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An inventory with the write entry of the domain and an AD read entry."""
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("192.0.2.10 ssh-ed25519 synthetic\n", encoding="utf-8")
    key = tmp_path / "id_ed25519"
    key.write_text("synthetic\n", encoding="utf-8")
    key.chmod(0o600)
    path = tmp_path / "devices.toml"
    path.write_text(
        "[devices.win-dc1]\n"
        'platform = "ad-windows-write"\n'
        'host = "192.0.2.10"\n'
        'user = "newton-ops@win.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n'
        'ad_domain = "win-dc1"\n'
        'ad_domain_guid = "af9619ff-8b86-d011-b42d-00c04fc964ff"\n'
        'domain = "win.newton.test"\n'
        "[devices.dc1]\n"
        'platform = "ad-windows"\n'
        'host = "192.0.2.11"\n'
        'user = "newton-audit@win.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n',
        encoding="utf-8",
    )
    path.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))


@pytest.fixture
def audit(monkeypatch: pytest.MonkeyPatch) -> Callable[[bytes], None]:
    """The collector document the audit reads, and the write path guard."""
    fetched: list[object] = []

    def use(raw: bytes) -> None:
        def fetch(device: object) -> bytes:
            fetched.append(device)
            return raw

        monkeypatch.setattr(ad_transport, "fetch", fetch)

    def guard(target: Any, request: dict[str, Any]) -> dict[str, Any]:
        raise AssertionError("the write path was asked to change the domain")

    monkeypatch.setattr("newton_mcp.ad.write.transport.send", guard)
    use(_document())
    return use


def _fix() -> dict[str, Any]:
    """The answer of the fix of AD-A-27."""
    return server.newton_ad_plan_fix(DOMAIN, AUDIT_DEVICE, "AD-A-27", KRBTGT_SID)


# ---- the facts the answer gives -----------------------------------------------

#: The sentence every answer ends its readiness with, word for word.
CLOSING = (
    "Newton cannot tell whether a round is safe: it sees only the inbound "
    "replication of the audited DC. Before any round, check replication on "
    "every DC from the PDC (repadmin /replsummary) and re-read krbtgt's "
    "pwdLastSet there."
)


def _krbtgt_edit(**changes: list[str]) -> Callable[[dict[str, Any]], None]:
    """An edit that sets these attributes of the krbtgt row."""

    def edit(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        _row(document, "users", "krbtgt")["a"].update(changes)

    return edit


def _two_ticket_ages(first: str, second: str) -> Callable[[dict[str, Any]], None]:
    """An edit that gives the policy the age twice: MaxTicketAge, then another case."""

    def edit(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        items = document["files"]["gpttmpl"]["items"]
        for item in items:
            if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
                item["value"] = first
        items.append(
            {
                "gpo": "{31B2F340-016D-11D2-945F-00C04FB984F9}",
                "section": "Kerberos Policy",
                "key": "maxticketage",
                "value": second,
            }
        )

    return edit


def _denied_gpttmpl(document: dict[str, Any]) -> None:
    """A GPO template section that was refused."""
    _old_krbtgt(document)
    document["files"]["gpttmpl"]["status"] = "denied"
    document["files"]["gpttmpl"]["error_code"] = "access_denied"


def _dc_clock_ahead(document: dict[str, Any]) -> None:
    """A reset an hour before the clock of the host, and an audit a year after it."""
    _row(document, "users", "krbtgt")["a"]["pwdLastSet"] = [
        _filetime(datetime(2026, 5, 31, 23, 0, tzinfo=UTC))
    ]
    document["started"] = "20270601T000000Z"


def _skipped(document: dict[str, Any], block: str, counter: str) -> None:
    """A SYSVOL read that skipped or refused one entry of one block."""
    _old_krbtgt(document)
    document["files"][block][counter] = 1


def _seconds(moment: datetime) -> int:
    """Seconds since 1601 of a moment, the unit of a replication value."""
    return int((moment - EPOCH).total_seconds())


#: Every kind of document this module builds, the hostile and odd ones
#: among them: the name, the edit, and the clock of the host (None keeps
#: the clock of the lab).
DOCUMENTS: dict[str, tuple[Callable[[dict[str, Any]], None], datetime | None]] = {
    "unread": (_old_krbtgt, None),
    "clean": (_with_replication([_reps_from(0, 0)]), None),
    "no failures, never succeeded": (
        _with_replication([_reps_from(0, 0, last_success=0)]),
        None,
    ),
    "time of 1601": (_with_replication([_reps_from(0, 0, last_success=1)]), None),
    "time in the future": (
        _with_replication(
            [_reps_from(0, 0, last_success=_seconds(AUDIT_START + timedelta(hours=1)))]
        ),
        None,
    ),
    "attempt after success": (
        _with_replication([_reps_from(0, 0, last_attempt=FRESH_SUCCESS + 3600)]),
        None,
    ),
    "stale": (
        _with_replication([_reps_from(0, 0, last_success=FRESH_SUCCESS - 25 * 3600)]),
        None,
    ),
    "zero source guid": (
        _with_replication([_reps_from(0, 0, source=uuid.UUID(int=0))]),
        None,
    ),
    "not a value": (_with_replication(["not a binary value"]), None),
    "werror": (_with_replication([_reps_from(0, 1232)]), None),
    "five failures": (
        _with_replication([_reps_from(n, 100 + n) for n in range(1, 6)]),
        None,
    ),
    "several pwdLastSet": (
        _krbtgt_edit(pwdLastSet=["134000000000000000", "134116992000000000"]),
        None,
    ),
    "never reset": (_krbtgt_edit(pwdLastSet=["0"]), None),
    "age zero": (_with_ticket_age("0"), None),
    "age zero in another case": (_two_ticket_ages("0", "0"), None),
    "age not a number": (_with_ticket_age("²³¹"), None),
    "age of 5000 digits": (_with_ticket_age("9" * 5000), None),
    "conflicting ages": (_two_ticket_ages("48", "12"), None),
    "refused gpttmpl": (_denied_gpttmpl, None),
    "dc clock ahead": (_dc_clock_ahead, datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC)),
    "age below the default": (_with_ticket_age("4"), None),
    "gpo folder skipped": (
        lambda document: _skipped(document, "gpp", "skipped_nonguid"),
        None,
    ),
    "template refused": (
        lambda document: _skipped(document, "gpttmpl", "parse_refused"),
        None,
    ),
}


@pytest.mark.parametrize("name", sorted(DOCUMENTS))
def test_no_answer_says_a_round_is_safe(
    inventory: None,
    audit: Callable[[bytes], None],
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    """Whatever the directory holds, the answer gives facts and no clearance.

    There is no safe_now key, the window is one of three words, the
    readiness ends with the sentence that Newton cannot tell, and no
    text of the answer calls anything healthy.  A DN and the GUID of a
    partner do not reach the answer either.
    """
    edit, host = DOCUMENTS[name]
    if host is not None:
        monkeypatch.setattr(fixes, "_host_clock", lambda: host)
    audit(_document(edit))

    result = _fix()

    assert "safe_now" not in result
    assert result["window"] in ("not_yet", "elapsed_unchecked", "indeterminate")
    assert result["replication_seen"] in (
        "failures_seen",
        "no_failures_seen",
        "not_read",
    )
    assert result["readiness"].endswith(CLOSING)
    assert result["age_coverage"] in ("complete", "incomplete")
    if result["age_coverage"] == "incomplete":
        assert result["assumed_ticket_age_hours"] is None
        assert result["next_round_not_before"] is None
    assert all(isinstance(age, int) for age in result["ticket_ages_read"])
    text = json.dumps(result)
    assert "healthy" not in text.casefold()
    assert "CN=" not in text
    assert str(SOURCE_GUID) not in text
    assert "31B2F340" not in text.upper()


# ---- the replication that was seen ------------------------------------------


def test_the_answer_says_a_one_dc_domain_has_no_partners(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A document with no replication value reads as not read.

    Both collectors drop an attribute that holds no value, so the
    document of a domain with one domain controller holds no value at
    all: the answer says that the attribute was not read and that the
    domain may have one domain controller, and the owner judges it.
    """
    audit(_document(_old_krbtgt))

    result = _fix()

    assert result["tier"] == "script"
    assert result["replication_seen"] == "not_read"
    assert "not read" in result["readiness"]
    assert "one DC" in result["readiness"]
    assert "one domain controller" in result["readiness"]
    assert "no inbound replication partners" in result["readiness"]
    assert "the owner judges" in result["readiness"]


def test_the_answer_names_a_werror_and_the_failures(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A partner with failures and an error is named by two numbers."""
    audit(_document(_with_replication([_reps_from(4701, 1232)])))

    result = _fix()

    assert result["replication_seen"] == "failures_seen"
    assert "4701" in result["readiness"]
    assert "1232" in result["readiness"]


def test_the_answer_of_an_incomplete_domain_head_is_not_read(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A domain head that was not read in full holds no replication view."""
    def truncated(document: dict[str, Any]) -> None:
        _with_replication([_reps_from(0, 0)])(document)
        document["queries"]["domain_head"]["status"] = "truncated"
        document["queries"]["domain_head"]["error_code"] = "size_limit"

    audit(_document(truncated))

    result = _fix()

    assert result["replication_seen"] == "not_read"
    assert "did not complete" in result["readiness"]


def test_the_answer_of_an_unparsable_value_is_not_read(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A value the parser refuses is not read, and is no clean view."""
    audit(_document(_with_replication(["not a binary value"])))

    result = _fix()

    assert result["replication_seen"] == "not_read"
    assert "could not be read" in result["readiness"]


def test_the_answer_names_three_failures_and_counts_the_rest(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """The text names three failing partners and counts the others."""
    values = [_reps_from(failures, 100 + failures) for failures in range(1, 6)]
    audit(_document(_with_replication(values)))

    result = _fix()

    assert result["replication_seen"] == "failures_seen"
    assert "1 consecutive failures" in result["readiness"]
    assert "3 consecutive failures" in result["readiness"]
    assert "4 consecutive failures" not in result["readiness"]
    assert "and 2 more" in result["readiness"]


def test_the_answer_of_a_clean_view_says_what_it_does_not_show(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """No failures seen is a fact about one view, and the answer says so."""
    audit(_document(_with_replication([_reps_from(0, 0)])))

    result = _fix()

    assert result["replication_seen"] == "no_failures_seen"
    assert "no replication failures" in result["readiness"]


# ---- the last reset ---------------------------------------------------------


def test_several_pwdlastset_values_leave_the_last_reset_unread(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A row that holds the time twice does not say which one is the reset."""
    audit(
        _document(
            _krbtgt_edit(pwdLastSet=["134000000000000000", "134116992000000000"])
        )
    )

    result = _fix()

    assert result["last_reset"] is None
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "more than one value" in result["readiness"]


def test_two_object_sids_leave_the_last_reset_unread(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A krbtgt row with two SIDs is not one account."""
    def twice(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        row = _row(document, "users", "krbtgt")["a"]
        row["objectSid"] = [*row["objectSid"], *row["objectSid"]]

    audit(_document(twice))

    result = _fix()

    assert result["last_reset"] is None
    assert result["window"] == "indeterminate"
    assert "more than one value" in result["readiness"]


def test_a_reset_time_of_zero_is_not_a_last_reset(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A time that was never recorded is no time."""
    audit(_document(_krbtgt_edit(pwdLastSet=["0"])))

    result = _fix()

    assert result["last_reset"] is None
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "was not read" in result["readiness"]


# ---- the ticket age of the wait window --------------------------------------


@pytest.mark.parametrize(
    "value",
    (
        "0",
        "70000000",
        "²³¹",
        "9" * 5000,
    ),
)
def test_an_unreadable_ticket_age_gives_no_earliest_time(
    inventory: None, audit: Callable[[bytes], None], value: str
) -> None:
    """A ticket age that is no number of hours leaves the age unknown.

    The answer says so and gives no time, and it does not crash on the
    value.
    """
    audit(_document(_with_ticket_age(value)))

    result = _fix()

    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"


def test_a_ticket_age_of_zero_says_that_tickets_do_not_expire(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A ticket age of zero means the tickets never expire."""
    audit(_document(_with_ticket_age("0")))

    result = _fix()

    assert "a ticket age of 0 means tickets do not expire" in result["readiness"]


def test_a_ticket_age_of_zero_in_any_case_says_the_same(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A ticket age written in another case is the ticket age of the policy."""
    audit(_document(_two_ticket_ages("0", "0")))

    result = _fix()

    assert result["next_round_not_before"] is None
    assert "a ticket age of 0 means tickets do not expire" in result["readiness"]


def test_a_refused_gpttmpl_leaves_the_ticket_age_unknown(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A GPO template section that was not read in full leaves the age unknown."""
    audit(_document(_denied_gpttmpl))

    result = _fix()

    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "not read in full" in result["readiness"]


def test_two_different_ticket_ages_leave_the_age_unknown(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """MaxTicketAge=48 and maxticketage=12 do not say which one is the age."""
    audit(_document(_two_ticket_ages("48", "12")))

    result = _fix()

    assert result["last_reset"] == "2026-01-01T00:00:00Z"
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "different values" in result["readiness"]


def test_the_same_ticket_age_twice_is_the_age(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A key that is written twice with one value is read."""
    audit(_document(_two_ticket_ages("12", "12")))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-01T12:00:00Z"


def test_a_policy_without_a_ticket_age_gives_the_default_and_says_so(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """The default of ten hours applies to a policy read in full with no age."""
    def without_age(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        items = document["files"]["gpttmpl"]["items"]
        items[:] = [
            item
            for item in items
            if not (
                item["section"] == "Kerberos Policy"
                and item["key"] == "MaxTicketAge"
            )
        ]

    audit(_document(without_age))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-01T10:00:00Z"
    assert "default" in result["readiness"]


# ---- the window -------------------------------------------------------------


def test_a_window_that_has_passed_is_elapsed_and_unchecked(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """The earliest time is a lower bound, and a passed one clears nothing."""
    audit(_document(_with_replication([_reps_from(0, 0)])))

    result = _fix()

    assert result["last_reset"] == "2026-01-01T00:00:00Z"
    assert result["next_round_not_before"] == "2026-01-01T10:00:00Z"
    assert result["window"] == "elapsed_unchecked"
    assert result["replication_seen"] == "no_failures_seen"
    assert "not before 2026-01-01T10:00:00Z" in result["readiness"]
    assert "two rounds" in result["readiness"]


def test_a_window_that_has_not_passed_gives_the_time(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A round before the earliest time is not yet, and the answer says when."""
    audit(_document(_with_ticket_age("8000")))

    result = _fix()

    assert result["window"] == "not_yet"
    assert result["next_round_not_before"] == "2026-11-30T08:00:00Z"
    assert "2026-11-30T08:00:00Z" in result["readiness"]


def test_a_domain_controller_clock_ahead_does_not_open_the_window(
    inventory: None, audit: Callable[[bytes], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A domain controller whose clock runs ahead does not open the window.

    The answer measures the window against the earlier of the two
    clocks, so the clock of the audited domain controller cannot say
    that the window has passed when it has not.
    """
    host = datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC)
    monkeypatch.setattr(fixes, "_host_clock", lambda: host)

    audit(_document(_dc_clock_ahead))

    result = _fix()

    assert result["window"] == "not_yet"
    assert result["next_round_not_before"] == "2026-06-01T09:00:00Z"


def test_an_unreadable_audit_time_leaves_the_window_indeterminate(
    inventory: None, audit: Callable[[bytes], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no time to measure against, the answer gives the time and no window."""
    monkeypatch.setattr(fixes, "_now_of", lambda document: None)
    audit(_document(_old_krbtgt))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-01T10:00:00Z"
    assert result["window"] == "indeterminate"


# ---- the ticket age key in any case -----------------------------------------


def test_the_ticket_age_key_is_read_in_any_case(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A key in another case is the age of the policy."""
    def lower(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        for item in document["files"]["gpttmpl"]["items"]:
            if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
                item["key"] = "MAXTICKETAGE"
                item["value"] = "12"

    audit(_document(lower))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-01T12:00:00Z"


# ---- the earliest next round is never early ---------------------------------
#
# More or odder data in the directory may make the earliest time later or
# unknown, never earlier: the ticket age is the largest any GPO template of
# the domain sets, never below the default, and a second krbtgt row or a
# second head of the domain leaves the facts unread.

#: The GUID of the Default Domain Policy of the lab, the one the head links.
DEFAULT_POLICY = "{31B2F340-016D-11D2-945F-00C04FB984F9}"

#: The GUID of a second GPO of the domain, one the head does not link.
OTHER_POLICY = "{6AC1786C-016F-11D2-945F-00C04FB984F9}"


def _kerberos_item(gpo: str, key: str, value: str) -> dict[str, str]:
    """One setting of the Kerberos policy of one GPO template."""
    return {"gpo": gpo, "section": "Kerberos Policy", "key": key, "value": value}


def _ticket_ages(
    default: str | None, *others: str
) -> Callable[[dict[str, Any]], None]:
    """An edit that sets the age of the linked GPO and adds a second GPO.

    ``default`` is the MaxTicketAge of the linked Default Domain Policy
    (None removes it), and every value of ``others`` is a MaxTicketAge
    of the second GPO, which the head of the domain does not link.
    """

    def edit(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        items = document["files"]["gpttmpl"]["items"]
        kept = []
        for item in items:
            if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
                if default is None:
                    continue
                item["value"] = default
            kept.append(item)
        kept.extend(_kerberos_item(OTHER_POLICY, "MaxTicketAge", v) for v in others)
        items[:] = kept

    return edit


def test_a_second_gpo_with_a_longer_age_sets_the_age(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A GPO the head does not link still counts: its 48 hours is the age."""
    audit(_document(_ticket_ages(None, "48")))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-03T00:00:00Z"
    assert "set these ticket ages: 48 hours" in result["readiness"]


def test_a_head_without_a_gplink_reads_the_age_of_the_templates(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """With no GPO link on the head, the templates still give the age."""
    def unlinked(document: dict[str, Any]) -> None:
        _with_ticket_age("48")(document)
        del document["queries"]["domain_head"]["rows"][0]["a"]["gPLink"]

    audit(_document(unlinked))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-03T00:00:00Z"


def test_an_age_below_the_default_gives_the_default(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A GPO that sets 4 hours never brings the earliest time below 10 hours."""
    audit(_document(_with_ticket_age("4")))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-01T10:00:00Z"
    assert result["ticket_ages_read"] == [4]
    assert result["assumed_ticket_age_hours"] == 10


def test_the_largest_age_of_two_gpos_is_the_age(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """The linked GPO says 12 and another says 48: the age is 48."""
    audit(_document(_ticket_ages("12", "48")))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-03T00:00:00Z"


def test_one_gpo_with_two_ages_leaves_the_age_unknown(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A GPO the head does not link that says 12 and 48 gives no age."""
    audit(_document(_ticket_ages("10", "12", "48")))

    result = _fix()

    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "different values" in result["readiness"]


def test_no_kerberos_policy_at_all_leaves_the_age_unknown(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """Templates with no Kerberos policy do not say the default applies."""
    def without_policy(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        items = document["files"]["gpttmpl"]["items"]
        items[:] = [
            item
            for item in items
            if item["section"].strip().casefold() != "kerberos policy"
        ]

    audit(_document(without_policy))

    result = _fix()

    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "no Kerberos policy of the domain was read" in result["readiness"]


def _parsed(edit: Callable[[dict[str, Any]], None]) -> Any:
    """The measured document, edited and read the way the audit reads it."""
    return fixes.wire.parse(_document(edit), fixes.queryset.load())


def _with_rows(document: Any, query_id: str, rows: tuple[Any, ...]) -> Any:
    """The document with these rows in one query.

    The collector contract refuses a second principal with one SID and
    a domain head of more than one row, so a document that holds either
    is built after the read: the answer must not rely on the contract
    alone to say that the directory gave one value.
    """
    result = dataclasses.replace(document.queries[query_id], rows=rows)
    return dataclasses.replace(
        document, queries={**document.queries, query_id: result}
    )


def test_two_krbtgt_rows_leave_the_last_reset_unread() -> None:
    """Two rows with the SID of krbtgt do not say which reset is the account's."""
    document = _parsed(_old_krbtgt)
    rows = document.queries["users"].rows
    krbtgt = next(
        row for row in rows if row.a.get("sAMAccountName") == ("krbtgt",)
    )
    older = dataclasses.replace(
        krbtgt, a={**krbtgt.a, "pwdLastSet": ("133000000000000000",)}
    )
    document = _with_rows(document, "users", (older, *rows))

    reset, text = fixes._krbtgt_last_reset(document)

    assert reset is None
    assert "more than one value" in text


def test_a_users_read_that_did_not_complete_gives_no_last_reset() -> None:
    """A users read that was not read in full gives no reset time."""
    raw = json.loads(_document(_old_krbtgt))
    raw["queries"]["users"]["status"] = "truncated"
    raw["queries"]["users"]["error_code"] = "size_limit"
    document = fixes.wire.parse(
        json.dumps(raw).encode("utf-8"), fixes.queryset.load()
    )

    reset, text = fixes._krbtgt_last_reset(document)

    assert reset is None
    assert "not read" in text


def test_two_domain_heads_leave_replication_and_age_unread() -> None:
    """Two rows for the head of the domain do not say which one is the head."""
    document = _parsed(_with_replication([_reps_from(0, 0)]))
    (head,) = document.queries["domain_head"].rows
    document = _with_rows(document, "domain_head", (head, head))

    seen, _ = fixes._krbtgt_replication(document)
    ages = fixes._ticket_ages(document)

    assert seen == "not_read"
    assert ages.complete is False
    assert ages.assumed is None
    with pytest.raises(ValueError):
        fixes.replication.inbound(document)


#: A reset a quarter second after a whole second: the FILETIME holds the
#: fraction, so the true earliest time is 10:00:00.25 and the printed one
#: is rounded up to 10:00:01.
_FRACTION_TICKS = 2_500_000


def test_a_fractional_reset_rounds_the_earliest_time_up(
    inventory: None, audit: Callable[[bytes], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The printed time is never before the true one, and the window agrees.

    Half a second after the true earliest time and before the printed
    one, the window is not yet: the answer compares against the same
    time it prints.
    """
    true_reset = 134116992000000000 + _FRACTION_TICKS
    true_round = EPOCH + timedelta(
        microseconds=(true_reset + 10 * 3600 * 10_000_000) // 10
    )
    monkeypatch.setattr(
        fixes, "_host_clock", lambda: true_round + timedelta(milliseconds=500)
    )
    audit(_document(_krbtgt_edit(pwdLastSet=[str(true_reset)])))

    result = _fix()

    assert result["next_round_not_before"] == "2026-01-01T10:00:01Z"
    printed = datetime.fromisoformat(result["next_round_not_before"])
    assert printed >= true_round
    assert result["window"] == "not_yet"


# ---- a reset time that is a decimal number ----------------------------------


@pytest.mark.parametrize(
    "value",
    (
        "134_116_992_000_000_000",
        "١٢٣",
        " 134116992000000000",
        "+134116992000000000",
    ),
)
def test_a_reset_time_that_is_not_ascii_digits_is_not_read(
    inventory: None, audit: Callable[[bytes], None], value: str
) -> None:
    """A reset time that is not ASCII digits is no time.

    int() reads underscores, a sign, spaces and the digits of other
    scripts, and none of them is a FILETIME a collector writes.
    """
    audit(_document(_krbtgt_edit(pwdLastSet=[value])))

    result = _fix()

    assert result["last_reset"] is None
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "was not read" in result["readiness"]


# ---- the time counts from the reported reset --------------------------------

#: What every sentence that gives the earliest time says it counts from.
COUNTED_FROM = "counted from the last reset the audited DC reports"


def test_a_passed_time_says_it_counts_from_the_reported_reset(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """The earliest time is only as good as the reset the DC reports."""
    audit(_document(_with_replication([_reps_from(0, 0)])))

    result = _fix()

    assert result["window"] == "elapsed_unchecked"
    assert (
        f"the next round is not before 2026-01-01T10:00:00Z, {COUNTED_FROM}."
        in result["readiness"]
    )


def test_a_time_not_yet_come_says_it_counts_from_the_reported_reset(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A time that has not come yet says what it counts from too."""
    audit(_document(_with_ticket_age("8000")))

    result = _fix()

    assert result["window"] == "not_yet"
    assert (
        f"the next round is not before 2026-11-30T08:00:00Z, {COUNTED_FROM}."
        in result["readiness"]
    )


def test_a_time_with_no_window_says_it_counts_from_the_reported_reset(
    inventory: None, audit: Callable[[bytes], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A time whose window cannot be judged says what it counts from too."""
    monkeypatch.setattr(fixes, "_now_of", lambda document: None)
    audit(_document(_old_krbtgt))

    result = _fix()

    assert result["window"] == "indeterminate"
    assert (
        f"the next round is not before 2026-01-01T10:00:00Z, {COUNTED_FROM}."
        in result["readiness"]
    )


# ---- the ticket ages read, and the time as a condition ----------------------


def test_complete_coverage_lists_the_ages_and_assumes_the_largest(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """Every age read is listed, and the time is a condition on the largest."""
    audit(_document(_ticket_ages("12", "48")))

    result = _fix()

    assert result["ticket_ages_read"] == [12, 48]
    assert result["age_coverage"] == "complete"
    assert result["assumed_ticket_age_hours"] == 48
    assert result["next_round_not_before"] == "2026-01-03T00:00:00Z"
    assert "set these ticket ages: 12, 48 hours" in result["readiness"]
    assert (
        "If the effective ticket age is 48 hours, the next round is not before "
        "2026-01-03T00:00:00Z, counted from the last reset the audited DC reports. "
        "That is a condition, not a date Newton vouches for."
    ) in result["readiness"]
    assert "cannot prove it saw every one" in result["readiness"]


@pytest.mark.parametrize(
    ("block", "counter"),
    (
        ("gpp", "skipped_nonguid"),
        ("gpttmpl", "skipped_nonguid"),
        ("gpttmpl", "parse_refused"),
        ("gpttmpl", "skipped_special"),
        ("gpp", "skipped_special"),
        ("gpp", "parse_refused"),
    ),
)
def test_a_skipped_or_refused_entry_leaves_the_age_unconfirmed(
    inventory: None, audit: Callable[[bytes], None], block: str, counter: str
) -> None:
    """A SYSVOL read that skipped anything gives the ages read and no time.

    The collectors count a GPO folder that is not named by a GUID in the
    gpp block only, and a GPO folder that could not be opened there too,
    so a skip in either block leaves the ticket age unconfirmed.
    """
    def edit(document: dict[str, Any]) -> None:
        _ticket_ages("12", "48")(document)
        document["files"][block][counter] = 1

    audit(_document(edit))

    result = _fix()

    assert result["age_coverage"] == "incomplete"
    assert result["ticket_ages_read"] == [12, 48]
    assert result["assumed_ticket_age_hours"] is None
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "could not be confirmed" in result["readiness"]
    assert "12, 48 hours" in result["readiness"]


def test_a_gpp_block_not_read_in_full_leaves_the_age_unconfirmed(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """The GPO folders the template walk shares with the preferences count."""
    def edit(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["files"]["gpp"]["status"] = "truncated"
        document["files"]["gpp"]["error_code"] = "byte_limit"

    audit(_document(edit))

    result = _fix()

    assert result["age_coverage"] == "incomplete"
    assert result["next_round_not_before"] is None


def test_kerberos_items_without_an_age_assume_the_platform_default(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A Kerberos policy read in full with no ticket age gives the default."""
    audit(_document(_ticket_ages(None)))

    result = _fix()

    assert result["ticket_ages_read"] == []
    assert result["age_coverage"] == "complete"
    assert result["assumed_ticket_age_hours"] == 10
    assert result["next_round_not_before"] == "2026-01-01T10:00:00Z"
    assert "platform default of 10 hours" in result["readiness"]


def test_an_age_of_zero_is_listed_and_assumes_nothing(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """An age of 0 is a fact read, and no time follows from it."""
    audit(_document(_with_ticket_age("0")))

    result = _fix()

    assert result["ticket_ages_read"] == [0]
    assert result["assumed_ticket_age_hours"] is None
    assert result["next_round_not_before"] is None
    assert "a ticket age of 0 means tickets do not expire" in result["readiness"]


def test_an_overflowing_round_is_worded_as_a_condition_on_the_age() -> None:
    """A round past the last time a computer can hold names the age it assumed.

    AD-A-27 does not report an account reset in the year 9999, so the
    answer is built straight from the document.
    """
    def edit(document: dict[str, Any]) -> None:
        _ticket_ages("48")(document)
        _row(document, "users", "krbtgt")["a"]["pwdLastSet"] = [
            "2650466016000000000"
        ]

    result = fixes._krbtgt_answer({}, _parsed(edit))

    assert result["assumed_ticket_age_hours"] == 48
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert (
        "With a ticket age of 48 hours the next round falls outside the time a "
        "computer can hold."
    ) in result["readiness"]
    assert "The earliest time of the next round cannot be given." in result["readiness"]
    assert "cannot be scheduled" not in result["readiness"]


# ---- the answer of a Samba document -----------------------------------------
#
# The Samba domain of the lab is a domain of its own: its collector writes
# a document of its own, and the answer of a finding of that document is
# the answer of a Samba domain.  The Samba KDC still accepts tickets under
# the two keys before the current one, so a rotation of a Samba domain is
# three resets and not the two rounds of a Windows domain.

#: The measured collector document of the lab Samba domain.
SAMBA_MEASURED = (
    Path(__file__).resolve().parents[1] / "fixtures" / "samba-dc-audit-r1.json"
)

#: The write entry that stands for the Samba domain, and its AD read entry.
SAMBA_DOMAIN = "samba-dc1"
SAMBA_AUDIT_DEVICE = "samba-dc1-audit"

#: The domain of the measured Samba document, and its key distribution account.
SAMBA_DOMAIN_SID = "S-1-5-21-2033245146-16091941-4256508003"
SAMBA_KRBTGT_SID = f"{SAMBA_DOMAIN_SID}-502"

#: The rule of the two rounds of a Windows domain, word for word.
TWO_ROUND = (
    "A full rotation is two rounds, and the second round is not before one "
    "ticket age after the last reset; a round inside that window takes the "
    "existing tickets with it."
)

#: The rule of the three resets of a Samba domain, word for word.
THREE_ROUND = (
    "On Samba a full rotation is three resets, because the Samba KDC still "
    "accepts tickets under the two keys before the current one (measured on "
    "Samba 4.22); each reset is not before one ticket age after the reset "
    "before it, and a reset inside that window takes the existing tickets "
    "with it."
)

#: The closing sentence of the answer of a Samba document, word for word.
SAMBA_CLOSING = (
    "Newton cannot tell whether a round is safe: it sees only the inbound "
    "replication of the audited DC. Before any round, check replication on "
    "every DC from the PDC (samba-tool drs showrepl) and re-read krbtgt's "
    "pwdLastSet there."
)

#: The one sentence of an answer that holds the word "safe".
CLEARANCE = "cannot tell whether a round is safe"

#: The commit of the maintained reset script the Windows step names.
SCRIPT_COMMIT = "a8a4fe0eacf2c3e0ea8821a903368a3cdc4e497c"

#: The sha256 of the file of that commit.
SCRIPT_SHA256 = "67d6c29a253d783477ff2206b50bcd3c36d68544ff885fa18e83b1552b9b59db"

#: The one-line call of Samba that resets the key distribution account.
SAMBA_CALL = (
    "python3 -c \"from samba.samdb import SamDB; from samba.auth import "
    "system_session; from samba.param import LoadParm; from samba."
    "upgradehelpers import update_krbtgt_account_password as u; lp=LoadParm(); "
    "lp.load_default(); u(SamDB(url='/var/lib/samba/private/sam.ldb', "
    "session_info=system_session(), lp=lp))\""
)


def _samba_document(edit: Callable[[dict[str, Any]], None] | None = None) -> bytes:
    """The measured Samba collector document, edited by the test."""
    document = json.loads(SAMBA_MEASURED.read_text(encoding="utf-8"))
    if edit is not None:
        edit(document)
    return json.dumps(document).encode("utf-8")


def _old_samba_krbtgt(document: dict[str, Any]) -> None:
    """Make AD-A-27 a current finding of the Samba document."""
    _row(document, "users", "krbtgt")["a"]["pwdLastSet"] = ["134116992000000000"]


@pytest.fixture
def samba_inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An inventory with the write entry of the Samba domain and a read entry."""
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("192.0.2.20 ssh-ed25519 synthetic\n", encoding="utf-8")
    key = tmp_path / "id_ed25519"
    key.write_text("synthetic\n", encoding="utf-8")
    key.chmod(0o600)
    path = tmp_path / "devices.toml"
    path.write_text(
        "[devices.samba-dc1]\n"
        'platform = "ad-samba-write"\n'
        'host = "192.0.2.20"\n'
        'user = "newton-ops@samba.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n'
        'ad_domain = "samba-dc1"\n'
        'ad_domain_guid = "af9619ff-8b86-d011-b42d-00c04fc964ff"\n'
        'domain = "lab.newton.test"\n'
        "[devices.samba-dc1-audit]\n"
        'platform = "ad-samba"\n'
        'host = "192.0.2.21"\n'
        'user = "newton-audit@samba.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n',
        encoding="utf-8",
    )
    path.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))


def _samba_fix() -> dict[str, Any]:
    """The answer of the fix of AD-A-27 in the Samba domain of the lab."""
    return server.newton_ad_plan_fix(
        SAMBA_DOMAIN, SAMBA_AUDIT_DEVICE, "AD-A-27", SAMBA_KRBTGT_SID
    )


def _no_round_is_safe(answer: dict[str, Any]) -> None:
    """The word "safe" is in the one sentence that says Newton cannot tell.

    The answer is read by a model, and a model that reads "safe" anywhere
    else in it may act on it.  Newton sees one domain controller's inbound
    view of untrusted data and cannot tell whether a round is safe.
    """
    text = json.dumps(answer)
    assert CLEARANCE in text
    assert "safe" not in text.replace(CLEARANCE, "")


def test_the_answer_of_a_windows_document_names_two_rounds(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A Windows domain is rotated with two rounds, and the answer says so.

    The answer of a Windows document holds the two-round sentence and the
    Windows closing sentence, and it ends with that closing sentence.  The
    fix it carries names the maintained reset script of Windows, pinned by
    its commit and its sha256, with the scope of the read-write domain
    controllers.  Nowhere in it calls a round safe.
    """
    audit(_document(_old_krbtgt))

    result = _fix()

    assert result["tier"] == "script"
    assert TWO_ROUND in result["readiness"]
    assert THREE_ROUND not in result["readiness"]
    assert CLOSING in result["readiness"]
    assert result["readiness"].endswith(CLOSING)
    step = result["fix"]["windows"]
    text = f"{step['summary']} {step['changes']} {step['revert']}"
    assert SCRIPT_COMMIT in text
    assert SCRIPT_SHA256 in text
    assert "allRWDCs" in text
    assert "allRWDCsAndRODCs" not in text
    assert not step["commands"]
    _no_round_is_safe(result)


def test_the_answer_of_a_samba_document_names_three_resets(
    samba_inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A Samba domain is rotated with three resets, and the answer says so.

    The answer of a Samba document holds the three-reset sentence and the
    Samba closing sentence, and it ends with that closing sentence.  The
    fix it carries names the three resets and the one-line call of Samba
    that does one of them.  Nowhere in it calls a round safe.
    """
    audit(_samba_document(_old_samba_krbtgt))

    result = _samba_fix()

    assert result["tier"] == "script"
    assert THREE_ROUND in result["readiness"]
    assert TWO_ROUND not in result["readiness"]
    assert SAMBA_CLOSING in result["readiness"]
    assert result["readiness"].endswith(SAMBA_CLOSING)
    step = result["fix"]["samba"]
    text = f"{step['summary']} {step['changes']} {step['revert']}"
    assert "three resets" in text
    assert SAMBA_CALL in text
    assert not step["commands"]
    _no_round_is_safe(result)
