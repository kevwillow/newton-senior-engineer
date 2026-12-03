"""The fix of one finding of the Active Directory audit (1.6.2).

The tool runs the audit again for that one check, routes the finding and
plans the fix of the Newton tier.  The two ends are the measured
collector document of the lab domain, which says what the audit finds,
and the fake helper of the write path, which says what the domain
controller holds.

A finding of the script tier and a finding of the explain tier write
nothing at all: the first answers the audit's own fix of the finding and
the sentence that the owner runs it as their own admin, and the second
the explanation of the catalogue.
"""

from __future__ import annotations

import base64
import json
import struct
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

import harness
import pytest

import newton_mcp.server as server
from newton_mcp import approve
from newton_mcp.ad import catalogue, fixes, queryset, render, runner, wire
from newton_mcp.ad import transport as ad_transport
from newton_mcp.ad.write import store


#: The measured collector document of the lab domain.
MEASURED = Path(__file__).resolve().parents[1] / "fixtures" / "win-dc-audit-r3.json"

#: The write entry that stands for the domain, and the AD read entry.
DOMAIN = "win-dc1"
AUDIT_DEVICE = "dc1"

#: The account of the measured document that does without pre-authentication.
NOPREAUTH_SID = "S-1-5-21-2694141092-4246003333-2665853310-1106"
NOPREAUTH_SAM = "seed-nopreauth"
#: The account whose password never expires.
NOEXPIRE_SID = "S-1-5-21-2694141092-4246003333-2665853310-1108"
NOEXPIRE_SAM = "seed-noexpire"
#: The account that stores its password with reversible encryption.
REVENC_SID = "S-1-5-21-2694141092-4246003333-2665853310-1109"
REVENC_SAM = "seed-revenc"
#: The account that must change password at next logon.
NEVERLOGON_SID = "S-1-5-21-2694141092-4246003333-2665853310-1111"
NEVERLOGON_SAM = "seed-neverlogon"
#: The account that offers only weak encryption types.
LEGACYENC_SID = "S-1-5-21-2694141092-4246003333-2665853310-1110"
LEGACYENC_SAM = "seed-legacyenc"
#: The computer that is trusted for unconstrained delegation.
UNC_SID = "S-1-5-21-2694141092-4246003333-2665853310-1116"
UNC_SAM = "seed-pc-unc$"
#: The account that holds an adminCount without a protected group.
ADMINCOUNT_SID = "S-1-5-21-2694141092-4246003333-2665853310-1115"
ADMINCOUNT_SAM = "seed-admincount"
#: The domain of the measured document.
DOMAIN_SID = "S-1-5-21-2694141092-4246003333-2665853310"
#: The built-in administrator of the domain, the account AD-A-01 finds.
ADMIN_SID = f"{DOMAIN_SID}-500"
#: The nested account of the seeds, the account AD-A-04 finds when its
#: primary group is a privileged one.
NESTED_SID = f"{DOMAIN_SID}-1114"
NESTED_SAM = "seed-nested"
#: The privileged group of the domain, the group AD-A-03 finds.
DOMAIN_ADMINS_SID = f"{DOMAIN_SID}-512"
#: A second object of a finding, for the findings that name more than one.
SECOND_SID = f"{DOMAIN_SID}-1105"


#: The seconds since 1601 of a replication that succeeded: the
#: 2026-11-08T20:00:00Z of the lab, inside the day of the measured audit.
LAST_SUCCESS = 13438641600

#: The source domain controller of a synthetic inbound value: a real
#: GUID, so the value names a partner and not nobody.
SOURCE_GUID = uuid.UUID("98f6d1c0-b2d2-49c6-8a16-120e917e66ec")

#: The clock of the host Newton runs on, as the tests read it: the
#: moment the measured audit started.
HOST_CLOCK = datetime(2026, 11, 8, 22, 18, 38, tzinfo=UTC)


def _reps_from(failures: int, result: int, last_success: int = LAST_SUCCESS) -> str:
    """One synthetic, fixed-layout inbound replication value.

    The value names a source domain controller and holds a last success.
    """
    raw = bytearray(192)
    struct.pack_into("<I", raw, 0, 1)
    struct.pack_into("<I", raw, 8, len(raw))
    struct.pack_into("<I", raw, 12, failures)
    struct.pack_into("<Q", raw, 16, last_success)
    struct.pack_into("<Q", raw, 24, last_success)
    struct.pack_into("<I", raw, 32, result)
    raw[160:176] = SOURCE_GUID.bytes_le
    return base64.b64encode(raw).decode("ascii")


def _krbtgt_row(document: dict[str, Any]) -> dict[str, Any]:
    """The built-in key distribution account in a fixture document."""
    return _row(document, "users", "krbtgt")


def _old_krbtgt(document: dict[str, Any]) -> None:
    """Make AD-A-27 a current finding, with a hand-checked reset time."""
    _krbtgt_row(document)["a"]["pwdLastSet"] = ["134116992000000000"]


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


@pytest.fixture
def host_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clock of the host Newton runs on, as the answer reads it."""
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
        f'ad_domain_guid = "{harness.DOMAIN_GUID}"\n'
        'domain = "win.newton.test"\n'
        "[devices.dc1]\n"
        'platform = "ad-windows"\n'
        'host = "192.0.2.11"\n'
        'user = "newton-audit@win.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n'
    )
    path.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))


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


@pytest.fixture
def audit(monkeypatch: pytest.MonkeyPatch) -> Callable[[bytes], None]:
    """The collector document the audit reads."""
    fetched: list[object] = []

    def use(raw: bytes) -> None:
        def fetch(device: object) -> bytes:
            fetched.append(device)
            return raw

        monkeypatch.setattr(ad_transport, "fetch", fetch)

    use(_document())
    return use


@pytest.fixture
def helper(monkeypatch: pytest.MonkeyPatch) -> harness.Lab:
    """The fake helper of the write path, wired to its transport."""
    lab = harness.Lab()
    sent: list[dict[str, Any]] = []
    answer = lab.send

    def send(target: Any, request: dict[str, Any]) -> dict[str, Any]:
        sent.append({"device": target.name, **request})
        return answer(target, request)

    monkeypatch.setattr("newton_mcp.ad.write.transport.send", send)
    lab.sent = sent  # type: ignore[attr-defined]
    return lab


def _plan_files() -> list[Path]:
    """The plan files the test wrote."""
    directory = store.plans_dir()
    return sorted(directory.glob("*.json")) if directory.is_dir() else []


def _fix(check_id: str, object_sid: str) -> dict[str, Any]:
    """Plan the fix of one finding through the tool."""
    return server.newton_ad_plan_fix(DOMAIN, AUDIT_DEVICE, check_id, object_sid)


def _rendered_fix(check_id: str, object_sid: str) -> dict[str, Any]:
    """The fix of the rendered finding about that object.

    The answer of the script tier is the fix of the audit, so the test
    reads it the way the audit tool renders it: the commands of the
    catalogue with the SID of the object filled in.
    """
    document = wire.parse(_document(), queryset.load())
    checks = [check for check in catalogue.CHECKS if check.id == check_id]
    report = runner.run(document, "ad-windows", checks=checks)
    rendered = render.render(report)
    for result in rendered["results"]:
        for finding in result["findings"]:
            for affected in finding["objects"]:
                if affected["sid"] == object_sid:
                    return finding["fix"]
    raise AssertionError(
        f"the rendered report of {check_id} holds no finding about {object_sid}"
    )


# ---- the Newton tier --------------------------------------------------------


def test_newton_row_plans_through_plan_change(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A Newton row is planned through the planner of the write path."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam=NOPREAUTH_SAM,
        uac=4194816,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["result"] == "ok"
    assert result["tier"] == "newton"
    assert result["verb"] == "uac-clear"
    assert result["target"]["sam"]["text"] == NOPREAUTH_SAM
    assert result["target"]["bit"] == 4194304
    assert result["before"]["uac"] == 4194816
    assert result["after"]["uac"] == 4194816 & ~4194304
    assert result["risk"] == "MED"
    record = store.read_json(store.plan_path(result["plan_id"]))
    assert record["verb"] == "uac-clear"
    assert record["target"]["sam"] == NOPREAUTH_SAM


# ---- the fallbacks of a Newton row ------------------------------------------


def test_a_privileged_target_falls_to_the_script_tier(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A target that holds a privilege of the domain is not changed."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam=NOPREAUTH_SAM,
        uac=4194816,
        privileged=True,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    assert result["fix"] == _rendered_fix("AD-A-08", NOPREAUTH_SID)
    assert result["run"] == fixes.RUN_SENTENCE
    assert "privilege" in result["reason"]
    assert _plan_files() == []


def test_an_admin_count_of_one_falls_to_the_script_tier(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A target with an adminCount of one is not changed."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam=NOPREAUTH_SAM,
        uac=4194816,
        admin_count=1,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    assert "adminCount" in result["reason"]
    assert _plan_files() == []


def test_a_dc_account_falls_to_the_script_tier(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A domain controller account is not changed."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam=NOPREAUTH_SAM,
        uac=4194816,
        dc_account=True,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    assert "domain controller" in result["reason"]
    assert _plan_files() == []


def test_the_write_account_falls_to_the_script_tier(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
) -> None:
    """The account Newton writes with is never a target."""
    def rename(document: dict[str, Any]) -> None:
        _row(document, "users", NOPREAUTH_SAM)["a"]["sAMAccountName"] = ["newton-ops"]

    audit(_document(rename))
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam="newton-ops",
        uac=4194816,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    assert "account Newton writes with" in result["reason"]
    assert _plan_files() == []


def test_a_krbtgt_account_falls_to_the_script_tier(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
) -> None:
    """A key distribution account is never a target."""
    def rename(document: dict[str, Any]) -> None:
        _row(document, "users", NOPREAUTH_SAM)["a"]["sAMAccountName"] = ["krbtgt"]

    audit(_document(rename))
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam="krbtgt",
        uac=4194816,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    assert "key distribution" in result["reason"]
    assert _plan_files() == []


def test_a_name_newton_cannot_write_falls_to_the_script_tier(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
) -> None:
    """A name with a space is a name Newton cannot name."""
    def rename(document: dict[str, Any]) -> None:
        _row(document, "users", NOPREAUTH_SAM)["a"]["sAMAccountName"] = ["Seed Asrep"]

    audit(_document(rename))

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    assert "cannot name" in result["reason"]
    assert _plan_files() == []
    # the name cannot be read either, so the helper was never asked.
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_domain_head_finding_of_ad_a_18_falls_to_the_script_tier(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
) -> None:
    """The finding of AD-A-18 about the head of the domain is a script.

    The finding names no account: it is about the password policy of the
    domain, and the password policy of the domain is not a change Newton
    makes.
    """
    def reversible(document: dict[str, Any]) -> None:
        head = document["queries"]["domain_head"]["rows"][0]
        head["a"]["pwdProperties"] = ["16"]

    audit(_document(reversible))

    result = _fix("AD-A-18", DOMAIN_SID)

    assert result["tier"] == "script"
    assert "password policy of the domain" in result["reason"]
    assert _plan_files() == []


def test_an_account_with_a_service_principal_name_falls_to_the_explain_tier(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
) -> None:
    """A service account of AD-A-17 is explained, not changed."""
    def with_spn(document: dict[str, Any]) -> None:
        _row(document, "users", NOEXPIRE_SAM)["a"]["servicePrincipalName"] = [
            "HTTP/seed-app.win.newton.test"
        ]

    audit(_document(with_spn))
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOEXPIRE_SID,
        sam=NOEXPIRE_SAM,
        uac=66048,
    )

    result = _fix("AD-A-17", NOEXPIRE_SID)

    assert result["tier"] == "explain"
    assert "service principal name" in result["reason"]
    assert _plan_files() == []


def test_ad_a_17_spn_account_with_a_privilege_is_explained(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """An SPN account of AD-A-17 is explained, privilege or not.

    The judgement call of the service principal name comes first: the
    account is a service account and the owner decides what to do with
    it, so Newton hands back no command of the expiry.
    """
    def with_spn(document: dict[str, Any]) -> None:
        _row(document, "users", NOEXPIRE_SAM)["a"]["servicePrincipalName"] = [
            "HTTP/seed-app.win.newton.test"
        ]

    audit(_document(with_spn))
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOEXPIRE_SID,
        sam=NOEXPIRE_SAM,
        uac=66048,
        privileged=True,
    )

    result = _fix("AD-A-17", NOEXPIRE_SID)

    assert result["tier"] == "explain"
    assert result["reason"] == fixes.SPN_REASON
    assert "fix" not in result
    assert "run" not in result
    assert _plan_files() == []


def test_ad_a_17_spn_account_with_an_unwritable_name_is_explained(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """An SPN account whose name Newton cannot write is explained too.

    The name cannot be read either, so the rules of the table answer
    the finding without a read, and the SPN rule answers it before the
    name rule does.
    """
    def with_spn(document: dict[str, Any]) -> None:
        row = _row(document, "users", NOEXPIRE_SAM)
        row["a"]["servicePrincipalName"] = ["HTTP/seed-app.win.newton.test"]
        row["a"]["sAMAccountName"] = ["Seed Noexpire"]

    audit(_document(with_spn))

    result = _fix("AD-A-17", NOEXPIRE_SID)

    assert result["tier"] == "explain"
    assert result["reason"] == fixes.SPN_REASON
    assert _plan_files() == []
    # the name cannot be read either, so the helper was never asked.
    assert helper.sent == []  # type: ignore[attr-defined]


def test_no_reason_constant_names_a_reviewed_owner_script() -> None:
    """No reason of the routing names a reviewed owner script.

    The reason says who runs the change: the owner, as their own admin.
    """
    reasons = (
        fixes.PRIVILEGED_REASON,
        fixes.ADMIN_COUNT_REASON,
        fixes.DC_ACCOUNT_REASON,
        fixes.WRITE_ACCOUNT_REASON,
        fixes.KRBTGT_REASON,
        fixes.NAME_REASON,
        fixes.DOMAIN_HEAD_REASON,
    )

    for reason in reasons:
        assert "reviewed owner script" not in reason
        assert reason.endswith(
            "so the owner makes the change as their own admin."
        )


# ---- the head of the domain ---------------------------------------------------


def test_the_head_of_the_domain_never_falls_for_having_no_name() -> None:
    """The row of AD-A-44 is the head of the domain, and it stays Newton.

    The head of the domain has no name, and that is what it is: a name
    Newton cannot write is a name of an account, and the head of the
    domain is none.
    """
    from newton_mcp.ad.model import Affected

    table = fixes.load_fixes(
        Path(__file__).resolve().parents[4] / "profiles" / "ad" / "fixes.toml"
    )
    head = Affected(sid=DOMAIN_SID, name=None, evidence="the machine account quota")

    routed = fixes.route("AD-A-44", head, {}, table=table)

    assert routed.tier == "newton"
    assert routed.row.verb == "maq"
    assert routed.row.value == "maq:0"


def test_the_spn_rule_of_ad_a_17_runs_before_the_privilege_rule() -> None:
    """The SPN rule of AD-A-17 comes before every other rule.

    The account of the finding is a service account: the owner decides
    what to do with it, and a privilege of the domain does not turn the
    judgement call into a command.
    """
    from newton_mcp.ad.model import Affected

    table = fixes.load_fixes(
        Path(__file__).resolve().parents[4] / "profiles" / "ad" / "fixes.toml"
    )
    account = Affected(
        sid=NOEXPIRE_SID,
        name=NOEXPIRE_SAM,
        evidence=f"userAccountControl=66048; {fixes.SPN_MARKER}",
    )

    routed = fixes.route("AD-A-17", account, {"privileged": True}, table=table)

    assert routed.tier == "explain"
    assert routed.reason == fixes.SPN_REASON


def test_ad_a_44_is_refused_because_the_two_ids_cannot_be_compared(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """The plan of the head of the domain is dropped: the ids do not meet.

    The finding of AD-A-44 names the SID of the head of the domain and
    the plan of a maq names its GUID, so the two cannot be compared and
    Newton does not guess.
    """
    helper.add_domain_head()

    result = _fix("AD-A-44", DOMAIN_SID)

    assert "error" in result
    assert "cannot be checked against the finding" in result["error"]
    assert _plan_files() == []


# ---- the tiers of the table -------------------------------------------------


def test_the_krbtgt_answer_gives_the_earliest_round_and_what_was_seen(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
    host_clock: None,
) -> None:
    """AD-A-27 gives the facts and the earliest time, and no clearance."""
    def clean(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["queries"]["domain_head"]["rows"][0]["a"]["repsFrom"] = [
            _reps_from(0, 0)
        ]

    audit(_document(clean))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["tier"] == "script"
    assert result["replication_seen"] == "no_failures_seen"
    assert result["last_reset"] == "2026-01-01T00:00:00Z"
    assert result["next_round_not_before"] == "2026-01-01T10:00:00Z"
    assert result["window"] == "elapsed_unchecked"
    assert "safe_now" not in result
    assert "two rounds" in result["readiness"]
    assert result["readiness"].endswith("(repadmin /replsummary) and re-read krbtgt's pwdLastSet there.")
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_names_the_maintained_script_and_the_three_resets(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
) -> None:
    """The note of AD-A-27 names the script of Windows and the resets of Samba.

    The note is the one line of the table the owner reads with the
    finding, so it says what the owner runs: the maintained reset
    script on Windows, three resets on Samba, and nothing that Newton
    does.
    """
    audit(_document(_old_krbtgt))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["reason"] == (
        "The password of the key distribution account is reset by the owner "
        "with the maintained reset script on Windows or three resets on "
        "Samba; Newton only reads it."
    )
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_names_replication_failures_without_a_dn(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A failed inbound value is reported by its two numbers and no name."""
    def failing(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["queries"]["domain_head"]["rows"][0]["a"]["repsFrom"] = [
            _reps_from(4701, 1232)
        ]

    audit(_document(failing))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["replication_seen"] == "failures_seen"
    assert "4701" in result["readiness"]
    assert "1232" in result["readiness"]
    assert "CN=" not in result["readiness"]
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_of_unread_replication_says_not_read(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """An old or unread collector document is not a clean view."""
    def unread(document: dict[str, Any]) -> None:
        _old_krbtgt(document)

    audit(_document(unread))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["replication_seen"] == "not_read"
    assert "not read" in result["readiness"]
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_of_a_domain_without_partners_is_not_read(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A domain with one DC shows no partner, and the owner judges it.

    Both collectors drop an attribute that holds no value, so the
    document of a domain with one domain controller holds no value at
    all: the answer says that the attribute was not read and that the
    domain may have one domain controller and so no replication
    partners, and the owner judges that domain.
    """
    def no_partner(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["queries"]["domain_head"]["rows"][0]["a"].pop("repsFrom", None)

    audit(_document(no_partner))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["replication_seen"] == "not_read"
    assert "not read" in result["readiness"]
    assert "one DC" in result["readiness"]
    assert "no inbound replication partners" in result["readiness"]
    assert "the owner judges" in result["readiness"]
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_reads_the_replication_of_an_unread_reset_time(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A reset time that was never recorded does not hide the replication."""
    def never_reset(document: dict[str, Any]) -> None:
        _krbtgt_row(document)["a"]["pwdLastSet"] = ["0"]
        document["queries"]["domain_head"]["rows"][0]["a"]["repsFrom"] = [
            _reps_from(0, 0)
        ]

    audit(_document(never_reset))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["replication_seen"] == "no_failures_seen"
    assert result["last_reset"] is None
    assert result["next_round_not_before"] is None
    assert result["window"] == "indeterminate"
    assert "was not read" in result["readiness"]
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_of_an_unreadable_replication_value_is_not_read(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A value the parser refuses is not read."""
    def unreadable(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["queries"]["domain_head"]["rows"][0]["a"]["repsFrom"] = [
            "not a binary value"
        ]

    audit(_document(unreadable))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["replication_seen"] == "not_read"
    assert "could not be read" in result["readiness"]
    assert helper.sent == []  # type: ignore[attr-defined]


def test_the_krbtgt_answer_waits_for_the_ad_a_34_ticket_age(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
    host_clock: None,
) -> None:
    """The read ticket lifetime, rather than the fallback, sets the next round."""
    def short_window(document: dict[str, Any]) -> None:
        _old_krbtgt(document)
        document["queries"]["domain_head"]["rows"][0]["a"]["repsFrom"] = [
            _reps_from(0, 0)
        ]
        for item in document["files"]["gpttmpl"]["items"]:
            if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
                item["value"] = "8000"

    audit(_document(short_window))

    result = _fix("AD-A-27", f"{DOMAIN_SID}-502")

    assert result["next_round_not_before"] == "2026-11-30T08:00:00Z"
    assert result["window"] == "not_yet"
    assert "2026-11-30T08:00:00Z" in result["readiness"]
    assert helper.sent == []  # type: ignore[attr-defined]


def test_ad_a_11_is_script(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A finding of the script tier answers the audit's own fix and nothing."""
    result = _fix("AD-A-11", UNC_SID)

    assert result["tier"] == "script"
    assert result["fix"] == _rendered_fix("AD-A-11", UNC_SID)
    assert result["run"] == fixes.RUN_SENTENCE
    assert isinstance(result["reason"], str)
    assert result["reason"]
    assert _plan_files() == []
    assert helper.sent == []  # type: ignore[attr-defined]


def test_explain_writes_nothing(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A finding of the explain tier answers the explanation and writes nothing."""
    result = _fix("AD-A-05", ADMINCOUNT_SID)

    assert result["tier"] == "explain"
    explanation = result["explanation"]
    assert explanation["id"] == "AD-A-05"
    assert explanation["objects"][0]["sid"] == ADMINCOUNT_SID
    assert _plan_files() == []
    assert helper.sent == []  # type: ignore[attr-defined]


def test_script_tier_writes_nothing(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """The script tier writes no plan and no file of any kind."""
    result = _fix("AD-A-01", ADMIN_SID)

    assert result["tier"] == "script"
    assert result["fix"] == _rendered_fix("AD-A-01", ADMIN_SID)
    assert result["run"] == fixes.RUN_SENTENCE
    assert _plan_files() == []
    assert helper.sent == []  # type: ignore[attr-defined]


# ---- the fix of the script tier ----------------------------------------------


def test_ad_a_01_answers_the_catalogue_command(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """The answer of AD-A-01 holds the commands of the catalogue.

    The Windows command names the account by its SID, and so does the
    Samba one: no name of the directory goes inside a command.
    """
    result = _fix("AD-A-01", ADMIN_SID)

    assert result["tier"] == "script"
    fix = result["fix"]
    assert list(fix["windows"]["commands"]) == [
        f"Disable-ADAccount -Identity '{ADMIN_SID}'"
    ]
    assert f"<SID={ADMIN_SID}>" in fix["samba"]["commands"][0]
    assert result["run"] == fixes.RUN_SENTENCE


def test_script_fix_holds_no_directory_text(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """No command of the answer holds the name of the account.

    The fix of the audit names its object by the SID only, so a name of
    the directory never reaches a command.
    """
    name = "Zq Distinctive Account"

    def rename(document: dict[str, Any]) -> None:
        _row(document, "users", NOPREAUTH_SAM)["a"]["sAMAccountName"] = [name]

    audit(_document(rename))

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert result["tier"] == "script"
    fix = result["fix"]
    assert fix is not None
    commands = list(fix["windows"]["commands"]) + list(fix["samba"]["commands"])
    assert commands
    for command in commands:
        assert name not in command
        assert "Zq" not in command


def test_script_tier_without_a_command_says_so(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A finding whose fix holds no command says that the audit gives none.

    The fix of AD-A-03 explains the change and runs no command at all,
    so there is nothing for the owner to run, but the fix itself says
    what the change is and how to put a member back.
    """
    result = _fix("AD-A-03", DOMAIN_ADMINS_SID)

    assert result["tier"] == "script"
    fix = result["fix"]
    assert fix == _rendered_fix("AD-A-03", DOMAIN_ADMINS_SID)
    assert fix is not None
    assert list(fix["windows"]["commands"]) == []
    assert list(fix["samba"]["commands"]) == []
    assert fix["windows"]["changes"]
    assert result["run"] == fixes.NO_COMMAND_SENTENCE
    assert result["run"] != fixes.RUN_SENTENCE
    assert _plan_files() == []
    assert helper.sent == []  # type: ignore[attr-defined]


def test_ad_a_04_the_fix_says_the_account_stays_privileged(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """The fix of AD-A-04 says that the old primary group stays.

    The primary group does not go away: the account becomes an explicit
    member of it and stays privileged until that membership is removed.
    The fix does not promise that the next audit names it, because
    AD-A-03 covers only some of the privileged groups, so the fix tells
    the owner to check the members of the old group instead.
    """
    def privileged(document: dict[str, Any]) -> None:
        _row(document, "users", NESTED_SAM)["a"]["primaryGroupID"] = ["512"]

    audit(_document(privileged))

    result = _fix("AD-A-04", NESTED_SID)

    assert result["tier"] == "script"
    fix = result["fix"]
    assert fix["windows"]["changes"] == (
        "the primary group of the account named by the SID becomes the "
        "ordinary domain group with the relative identifier 513; pick "
        "another ordinary group of the domain when that group does not "
        "exist. The old primary group may not go away: on Samba "
        "(measured) the account becomes an explicit member of it and "
        "stays privileged, so after the change check the members of the "
        "old group with the admin tools of the domain and take the "
        "account out of it"
    )
    for changes in (fix["windows"]["changes"], fix["samba"]["changes"]):
        assert "stays privileged" in changes
        assert "members of the old group" in changes
        assert "AD-A-03" not in changes


def _step(commands: list[str]) -> dict[str, Any]:
    """One rendered step of a fix."""
    return {
        "summary": "take the member out of the group",
        "commands": list(commands),
        "changes": "the member is no longer in the group",
        "revert": "put the member back in the group",
    }


def _fix_of(windows: list[str], samba: list[str]) -> dict[str, Any]:
    """A rendered fix, with a step per platform."""
    return {"windows": _step(windows), "samba": _step(samba)}


def _rendered_of(
    objects: list[dict[str, Any]], fix: dict[str, Any]
) -> dict[str, Any]:
    """A rendered report that holds one finding about those objects.

    The finding is the one of AD-A-30: it holds the group and the member
    of the group, and the command of the audit names the group.
    """
    return {
        "results": [
            {
                "id": "AD-A-30",
                "findings": [
                    {
                        "id": "AD-A-30",
                        "objects": list(objects),
                        "fix": fix,
                    }
                ],
            }
        ]
    }


def test_the_command_of_the_finding_names_its_first_object() -> None:
    """A command that names the first object of the finding is handed back.

    The rendering fills the placeholder of a command with the SID of the
    first object of the finding, so a finding that holds the group and
    the member of the group carries a command that changes the group, and
    the owner who asks for the fix of the group gets that command.
    """
    fix = _fix_of(
        [f"Set-ADGroupMember -Identity '{DOMAIN_ADMINS_SID}'"],
        [f"printf 'dn: <SID={DOMAIN_ADMINS_SID}>' | ldbmodify"],
    )
    rendered = _rendered_of(
        [{"sid": DOMAIN_ADMINS_SID}, {"sid": SECOND_SID}], fix
    )

    answer = fixes._script_answer(
        fixes.PRIVILEGED_REASON, rendered, "AD-A-30", DOMAIN_ADMINS_SID
    )

    assert answer["tier"] == "script"
    assert answer["fix"] == fix
    assert answer["run"] == fixes.RUN_SENTENCE


def test_script_answer_refuses_a_command_naming_another_object() -> None:
    """A command that names another object of the finding is not handed back.

    The command of the audit changes the first object of the finding, so
    the owner who asks for the fix of the member would run a command that
    changes the group: Newton hands back none of it.
    """
    fix = _fix_of(
        [f"Set-ADGroupMember -Identity '{DOMAIN_ADMINS_SID}'"],
        [f"printf 'dn: <SID={DOMAIN_ADMINS_SID}>' | ldbmodify"],
    )
    rendered = _rendered_of(
        [{"sid": DOMAIN_ADMINS_SID}, {"sid": SECOND_SID}], fix
    )

    with pytest.raises(fixes.FixesError) as caught:
        fixes._script_answer(
            fixes.PRIVILEGED_REASON, rendered, "AD-A-30", SECOND_SID
        )

    assert "names another of its objects" in str(caught.value)


def test_the_command_names_the_first_object_that_holds_a_sid() -> None:
    """The first object of a finding that holds a SID is the one named.

    An object without a SID names nothing, so the command of the audit
    names the first object that holds one.
    """
    fix = _fix_of(
        [f"Set-ADGroupMember -Identity '{SECOND_SID}'"],
        [f"printf 'dn: <SID={SECOND_SID}>' | ldbmodify"],
    )
    rendered = _rendered_of([{"sid": None}, {"sid": SECOND_SID}], fix)

    answer = fixes._script_answer(
        fixes.PRIVILEGED_REASON, rendered, "AD-A-30", SECOND_SID
    )

    assert answer["tier"] == "script"
    assert answer["fix"] == fix


def test_a_fix_with_a_command_for_one_platform_says_so() -> None:
    """A fix that holds a command for one platform only says so.

    The audit gives a Samba command and no Windows one, so the owner runs
    the command on Samba and does the change with the admin tools of the
    domain on Windows.
    """
    fix = _fix_of([], [f"printf 'dn: <SID={DOMAIN_ADMINS_SID}>' | ldbmodify"])
    rendered = _rendered_of([{"sid": DOMAIN_ADMINS_SID}], fix)

    answer = fixes._script_answer(
        fixes.PRIVILEGED_REASON, rendered, "AD-A-30", DOMAIN_ADMINS_SID
    )

    assert answer["tier"] == "script"
    assert answer["fix"] == fix
    assert answer["run"] == fixes.ONE_PLATFORM_SENTENCE
    assert answer["run"] != fixes.RUN_SENTENCE


# ---- the refusals ------------------------------------------------------------


def test_object_not_in_current_finding_refused(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A sid that is in no finding of that check is refused."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam=NOPREAUTH_SAM,
        uac=4194816,
    )

    result = _fix("AD-A-08", "S-1-5-21-2694141092-4246003333-2665853310-9999")

    assert "error" in result
    assert "not in a current finding" in result["error"]
    assert _plan_files() == []


def test_sid_mismatch_deletes_plan(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """A plan whose target is another object is dropped, not left behind."""
    # the helper holds another object under the name of the finding: the
    # plan would change that one, not the object of the finding.
    helper.add_user(
        guid=harness.SEED_GUID,
        sid="S-1-5-21-1-2-3-1105",
        sam=NOPREAUTH_SAM,
        uac=4194816,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    assert "error" in result
    assert "not the object of the finding" in result["error"]
    assert _plan_files() == []


def test_bad_sid_refused_before_audit(
    inventory: None,
    helper: harness.Lab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A sid that is not a sid is refused before the collector is asked."""
    fetched: list[object] = []

    def fetch(device: object) -> bytes:
        fetched.append(device)
        return _document()

    monkeypatch.setattr(ad_transport, "fetch", fetch)

    result = _fix("AD-A-08", "not-a-sid")

    assert "error" in result
    assert "sid" in result["error"]
    assert fetched == []
    assert helper.sent == []  # type: ignore[attr-defined]


# ---- the value of an enc-types ----------------------------------------------


def test_enc_types_value_from_absent_and_from_int() -> None:
    """The encryption types clear the weak ciphers and set the strong ones."""
    row = fixes.load_fixes(
        Path(__file__).resolve().parents[4] / "profiles" / "ad" / "fixes.toml"
    )["AD-A-14"]

    assert fixes.value_for(row, {"etypes": "absent"}) == 24
    assert fixes.value_for(row, {"etypes": 0x1F}) == 0x18
    assert fixes.value_for(row, {"etypes": 0x10027}) == 0x10038
    # every other bit of the value is kept: 0x20 and 0x10000 survive.
    assert fixes.value_for(row, {"etypes": 0x10027}) & 0x20 == 0x20
    assert fixes.value_for(row, {"etypes": 0x10027}) & 0x10000 == 0x10000


def test_enc_types_plans_the_value_the_domain_controller_holds(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """The planned encryption types keep every bit but the weak ciphers."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=LEGACYENC_SID,
        sam=LEGACYENC_SAM,
        uac=512,
        etypes=0x10027,
    )

    result = _fix("AD-A-14", LEGACYENC_SID)

    assert result["result"] == "ok"
    assert result["verb"] == "enc-types"
    assert result["before"]["etypes"] == 0x10027
    assert result["after"]["etypes"] == 0x10038


# ---- the record and the screen ----------------------------------------------


def test_record_carries_fix_and_screen_prints_it(
    inventory: None,
    helper: harness.Lab,
    audit: Callable[[bytes], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The record names the finding the change fixes, and the screen does."""
    helper.add_user(
        guid=harness.SEED_GUID,
        sid=NOPREAUTH_SID,
        sam=NOPREAUTH_SAM,
        uac=4194816,
    )

    result = _fix("AD-A-08", NOPREAUTH_SID)

    record = store.read_json(store.plan_path(result["plan_id"]))
    title = next(
        check.title for check in catalogue.CHECKS if check.id == "AD-A-08"
    )
    assert record["fix"] == {"check_id": "AD-A-08", "title": title}

    approve._print_ad_plan(record)
    printed = capsys.readouterr().out
    assert f"Fix of AD-A-08: {title}" in printed


# ---- the tool itself ---------------------------------------------------------


def test_tool_is_write_platform_only(
    inventory: None, helper: harness.Lab, audit: Callable[[bytes], None]
) -> None:
    """The tool belongs to the write platforms and to no other."""
    from newton_mcp.adapters import base, registry

    assert "newton_ad_plan_fix" in base.AD_WRITE_TOOLS
    assert "newton_ad_plan_fix" not in base.AD_READ_ONLY_TOOLS
    for platform in registry.AD_PLATFORMS:
        assert "newton_ad_plan_fix" not in registry.capabilities(platform).tools
    for platform in registry.AD_WRITE_PLATFORMS:
        assert "newton_ad_plan_fix" in registry.capabilities(platform).tools

    # a read entry is not a domain to write in.
    result = server.newton_ad_plan_fix(
        AUDIT_DEVICE, AUDIT_DEVICE, "AD-A-08", NOPREAUTH_SID
    )

    assert "error" in result
    assert "not available for platform ad-windows" in result["error"]


# ---- a finding with no object SID -------------------------------------------
#
# The DNS checks find zones and service records, which hold no SID.  An
# explain- or script-tier row answers them by the check id alone: the
# caller passes an empty object_sid.  A Newton-tier row still needs the
# SID, because it writes one object.

#: The container of the DNS zones of the lab domain.
DNS_CONTAINER = "CN=MicrosoftDNS,DC=DomainDnsZones,DC=win,DC=newton,DC=test"


def _zone_property(prop_id: int, value: int) -> str:
    """One dNSProperty value, MS-DNSP 2.3.2.1, base64 as a row carries it."""
    data = struct.pack("<I", value)
    raw = struct.pack("<IIIII", len(data), 1, 0, 1, prop_id) + data + b"\x00"
    return base64.b64encode(raw).decode("ascii")


def _zone(name: str, allow_update: int) -> dict[str, Any]:
    """A primary zone (type 1) with that update setting and aging on."""
    dn = f"DC={name},{DNS_CONTAINER}"
    return {
        "dn": dn,
        "a": {
            "distinguishedName": [dn],
            "dNSProperty": [
                _zone_property(0x01, 1),
                _zone_property(0x02, allow_update),
                _zone_property(0x40, 1),
            ],
        },
    }


def _with_zones(*zones: dict[str, Any]) -> Callable[[dict[str, Any]], None]:
    """An edit that gives the audit a read of these DNS zones."""

    def edit(document: dict[str, Any]) -> None:
        document["queries"]["dns_zones"] = {
            "status": "ok",
            "error_code": "",
            "rows": list(zones),
        }

    return edit


def test_a_dns_finding_without_a_sid_gets_the_explain_answer(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """AD-A-68a finds a zone, which has no SID: the check id is enough."""
    audit(_document(_with_zones(_zone("win.newton.test", 2), _zone("legacy.test", 1))))

    result = _fix("AD-A-68a", "")

    assert "error" not in result, result
    assert result["tier"] == "explain"
    assert result["reason"] == fixes.load_fixes()["AD-A-68a"].note
    assert len(result["explanation"]) == 1
    assert "dynamic updates" in json.dumps(result["explanation"])
    assert _plan_files() == []


def test_a_check_without_a_current_finding_is_refused_without_a_sid(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """With no SID, the check must hold a finding now."""
    audit(_document(_with_zones(_zone("win.newton.test", 2))))

    result = _fix("AD-A-68a", "")

    assert result["error"] == (
        "the audit holds no current finding of AD-A-68a; run the audit "
        "again and ask for the fix of a finding it holds"
    )


def test_a_newton_tier_check_without_a_sid_is_refused(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A fix that Newton writes changes one object, and it needs the SID."""
    result = _fix("AD-A-08", "")

    assert result["error"] == (
        "Newton writes the fix of AD-A-08 to one object, so it needs the "
        "sid of the object of the finding"
    )
    assert _plan_files() == []


def test_a_script_tier_finding_about_a_sid_is_refused_without_one(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A script whose command names an object needs that object's SID."""
    result = _fix("AD-A-01", "")

    assert result["error"] == (
        "the finding of AD-A-01 is about an object with a sid, and the "
        "command of its fix names it; ask with the sid of that object"
    )


def test_an_unknown_check_without_a_sid_is_refused(
    inventory: None, audit: Callable[[bytes], None]
) -> None:
    """A check the fixes table does not hold has no fix answer."""
    result = _fix("AD-A-99", "")

    assert result["error"] == "the fixes table holds no row for AD-A-99"
