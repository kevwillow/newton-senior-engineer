"""An easy grant approves only what the router's own seal has nothing against.

``grant_rows.py`` holds every change a grant covers and the lines the router
prints for it; ``FAULTS`` holds the changes that turn an existing section into
another kind, which a grant must never cover.
"""

from __future__ import annotations

import json
import subprocess

import pytest

import newton_mcp.change_classes as change_classes
import newton_mcp.server as server
from grant_rows import FAULTS, LEASHES, ROWS, diff_of
from newton_mcp import grants
from newton_mcp.plan import compute_plan_hash
from newton_mcp.service.plan import OWNER_CONFIRMATION_HELP
from exhelp import make_explanation
from test_approve import plan_record
from test_elicit_approval import DEVICE, SID, _approval_path, _plan, _write_plan, clock  # noqa: F401
from test_grants_dialog import _dialog_ready, _open_grant, _ResponseContext, _run
from test_plan_consent import BASE, DIGEST, K_HEX


ALL_CLASSES = list(change_classes.GRANTABLE_CLASSES)
PROD = ["profile-prod -"]


def _row_cases():
    return [pytest.param(row, profile, id=f"{row.name}-{profile}") for row in ROWS for profile in sorted(LEASHES)]


def _sealed(batch, leash, sections, sections_was):
    return change_classes.classify_sealed(batch, leash, sections, sections_was)


# ---- the rule ------------------------------------------------------------------


@pytest.mark.parametrize("row, profile", _row_cases())
def test_every_covered_row_stays_covered(row, profile):
    today = change_classes.classify(row.batch)
    assert today.grantable and today.classes == {row.grant_class}

    assert _sealed(row.batch, LEASHES[profile], row.sections, []) == today


@pytest.mark.parametrize("fault", FAULTS, ids=[fault.name for fault in FAULTS])
def test_a_change_of_kind_is_not_grantable(fault):
    assert change_classes.classify(fault.batch).grantable, "the fault is that the batch alone looks covered"
    was = [tuple(line.split()) for line in fault.sections_was]

    assert not _sealed(fault.batch, fault.leash, fault.sections, was).grantable


BATCH = "set dhcp.nas=host\nset dhcp.nas.ip='192.0.2.20'"
GOOD = {"leash": [], "sections": ["dhcp nas host -"], "sections_was": []}


def test_the_rule_passes_the_good_seal():
    assert _sealed(BATCH, **GOOD).grantable


@pytest.mark.parametrize("argument", ["leash", "sections", "sections_was"])
@pytest.mark.parametrize("value", ["", None, (), {}], ids=["str", "none", "tuple", "dict"])
def test_an_argument_that_is_not_a_list_takes_the_grant_away(argument, value):
    assert not _sealed(BATCH, **{**GOOD, argument: value}).grantable


@pytest.mark.parametrize("line", [
    "section-unidentified dhcp.nas", "path-option dhcp.nas.ip", "profile-prodx -", "", "  ", None, 7,
])
def test_a_leash_line_other_than_the_prod_profile_takes_the_grant_away(line):
    assert not _sealed(BATCH, **{**GOOD, "leash": [*PROD, line]}).grantable


def test_a_retyped_section_takes_the_grant_away():
    assert not _sealed(BATCH, **{**GOOD, "sections_was": [("dhcp", "nas", "dhcp")]}).grantable


@pytest.mark.parametrize("line", ["dhcp nas", "dhcp nas host - extra", "", None])
def test_a_section_line_that_does_not_parse_takes_the_grant_away(line):
    assert not _sealed(BATCH, **{**GOOD, "sections": [*GOOD["sections"], line]}).grantable


def test_a_router_type_that_disagrees_with_the_batch_takes_the_grant_away():
    assert change_classes.classify("set dhcp.lan=host").grantable

    assert not _sealed("set dhcp.lan=host", [], ["dhcp lan dhcp -"], []).grantable


@pytest.mark.parametrize("batch, line", [
    ("set wireless.default_radio0.ssid='newton-test'", "wireless default_radio0 wifi-iface -"),
    ("set dhcp.nas.ip='x'", "dhcp nas host -"),
    ("set dhcp.cfg01411c.server='x'", "dhcp cfg01411c dnsmasq -"),
])
def test_the_routers_types_never_widen_a_grant(batch, line):
    assert not change_classes.classify(batch).grantable

    assert not _sealed(batch, [], [line], []).grantable


# ---- the chat waiver -------------------------------------------------------------


INVENTORY = '[devices.quasar]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'


def _plan_output(diff, leash, sections, sections_was):
    return (
        "BACKUP /tmp/fake.tar.gz (2 config files)\n"
        f"STAGED session={SID}\n"
        f"BASEHASH {BASE}\n"
        f"PROBES 0 {'a' * 64}\n"
        # what the router can print together: prod has its own leash line, and
        # a lab router asks for approval exactly when it prints a leash line
        f"PROFILE {'prod' if PROD[0] in leash else 'lab'}\n"
        + "".join(f"SECTION {line}\n" for line in sections)
        + "".join(f"SECTION-WAS {line}\n" for line in sections_was)
        + "".join(f"LEASH {line}\n" for line in leash)
        + f"APPROVAL {'required' if leash else 'not-required'}\n"
        f"PLANDIGEST {DIGEST}\n"
        "----- diff -----\n"
        f"{diff}\n"
        "----------------\n"
    )


@pytest.fixture
def router(tmp_path, monkeypatch):
    """The plan script, faked: ``router(output)`` sets what it prints; returns the calls."""
    inventory = tmp_path / "devices.toml"
    inventory.write_text(INVENTORY)
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))

    def answer(output):
        calls = []

        def fake(self, device, *args, **kwargs):
            calls.append(args[0])
            return subprocess.CompletedProcess(args, 0, output, "")

        monkeypatch.setattr(server.NewtonService, "run_script", fake)
        return calls

    grants.open_grant(DEVICE, ALL_CLASSES, 4, K_HEX, SID)
    return answer


def _chat_plan(batch):
    return server.newton_plan_change(DEVICE, batch, explanation=make_explanation(batch))


def _record_path():
    return _approval_path().parent.parent / "plans" / f"{SID}.json"


@pytest.mark.parametrize("row, profile", _row_cases())
def test_the_chat_waiver_still_covers_every_row(router, row, profile):
    router(_plan_output(diff_of(row), LEASHES[profile], row.sections, []))

    result = _chat_plan(row.batch)

    assert "error" not in result, result
    assert result["consent_basis"] == "grant"
    assert json.loads(_record_path().read_text())["grant_eligible"] is True


#: the diff names the section by its cfg id, as a real router may: the host's
#: own policy then has nothing to go on, and the router's seal is what refuses
FAULT_DIFFS = {"dnsmasq-made-a-domain": "dhcp.cfg01411c='domain'", "pool-made-a-reservation": "dhcp.lan='host'"}


@pytest.mark.parametrize("fault", FAULTS, ids=[fault.name for fault in FAULTS])
def test_the_chat_waiver_refuses_a_change_of_kind(router, fault):
    calls = router(_plan_output(FAULT_DIFFS[fault.name], fault.leash, fault.sections, fault.sections_was))

    result = _chat_plan(fault.batch)

    assert "owner_confirmed_in_chat must be true" in result.get("error", ""), result
    assert not _record_path().exists()
    assert "abort" in calls, calls


FLAGGED = "The easy grant doesn't cover this change, because the router's own check flagged it."
CRITICAL = "The easy grant doesn't cover this change, because Newton's policy calls it critical."


@pytest.mark.parametrize("leash, sections_was", [
    (["path-option dhcp.nas.marker-from-router"], []),
    ([], ["dhcp nas marker-from-router"]),
], ids=["leash", "section-was"])
def test_a_waiver_refused_for_the_seal_says_why_and_quotes_nothing(router, leash, sections_was):
    router(_plan_output("dhcp.nas='host'", leash, GOOD["sections"], sections_was))

    result = _chat_plan(BATCH)

    # the whole answer: no value from the router can be in it
    assert result["error"] == f"{FLAGGED} {OWNER_CONFIRMATION_HELP}"


@pytest.mark.parametrize("leash", [[], ["wan-zone firewall.marker-from-router"]], ids=["policy-only", "both"])
def test_a_waiver_refused_for_a_critical_plan_says_that(router, leash):
    router(_plan_output("firewall.@zone[1].input='ACCEPT'", leash, GOOD["sections"], []))

    result = _chat_plan(BATCH)

    assert result["error"] == f"{CRITICAL} {OWNER_CONFIRMATION_HELP}"


def test_a_plan_the_owner_confirmed_records_that_no_grant_may_approve_it(router):
    fault = FAULTS[1]
    router(_plan_output(FAULT_DIFFS[fault.name], fault.leash, fault.sections, fault.sections_was))

    result = server.newton_plan_change(
        DEVICE, fault.batch, explanation=make_explanation(fault.batch), owner_confirmed_in_chat=True,
    )

    assert "error" not in result, result
    assert json.loads(_record_path().read_text())["grant_eligible"] is False


# ---- the dialog ----------------------------------------------------------------


def _stored(batch, *, leash, sections, eligible, diff=None):
    record = _plan(uci_batch=batch)
    record["diff"] = batch if diff is None else diff
    record["router_leash"] = leash
    record["router_sections"] = sections
    if eligible is not None:
        record["grant_eligible"] = eligible
    record["plan_hash"] = compute_plan_hash(record)
    _write_plan(record)
    return record


def _ask(clock):
    """One approval call from a client that can show no dialog: only a grant approves."""
    return _run(_ResponseContext(clock, [], capability=None))


@pytest.mark.parametrize("row, profile", _row_cases())
def test_the_dialog_still_covers_every_row(configured_newton, clock, row, profile):
    _stored(row.batch, leash=LEASHES[profile], sections=row.sections, eligible=True, diff=diff_of(row))
    _open_grant(classes=ALL_CLASSES)

    outcome = _ask(clock)

    assert outcome.status == "approved", outcome
    assert outcome.grant_used is True


@pytest.mark.parametrize("fault", FAULTS, ids=[fault.name for fault in FAULTS])
def test_the_dialog_asks_for_a_change_of_kind(router, configured_newton, clock, fault):
    """Planned through the real planner, so the record is what it stores."""
    router(_plan_output(FAULT_DIFFS[fault.name], fault.leash, fault.sections, fault.sections_was))
    result = server.newton_plan_change(
        DEVICE, fault.batch, explanation=make_explanation(fault.batch), owner_confirmed_in_chat=True,
    )
    assert "error" not in result, result

    outcome = _ask(clock)

    assert outcome.status != "approved", outcome
    assert not _approval_path().exists()


@pytest.mark.parametrize("eligible", [None, False, "true", 1], ids=["no-key", "false", "text", "one"])
def test_a_record_that_does_not_say_eligible_gets_no_grant(configured_newton, clock, eligible):
    _stored(BATCH, leash=[], sections=GOOD["sections"], eligible=eligible)
    _open_grant()

    assert _ask(clock).status != "approved"
    assert not _approval_path().exists()


@pytest.mark.parametrize("leash, sections", [
    (["section-unidentified dhcp.nas"], GOOD["sections"]),
    ([], ["dhcp nas dhcp -"]),
    ("vendor", []),
])
def test_eligible_written_on_disk_does_not_outrun_the_seal(configured_newton, clock, leash, sections):
    """A recomputed hash: the fresh look at the leash and sections still refuses."""
    _stored(BATCH, leash=leash, sections=sections, eligible=True)
    _open_grant()

    assert _ask(clock).status != "approved"
    assert not _approval_path().exists()


def test_eligible_edited_on_disk_breaks_the_hash(configured_newton, clock):
    record = _stored(BATCH, leash=[], sections=GOOD["sections"], eligible=False)
    record["grant_eligible"] = True
    assert compute_plan_hash(record) != record["plan_hash"]
    _write_plan(record)
    _open_grant()

    assert _ask(clock).status != "approved"
    assert not _approval_path().exists()


def test_the_hash_of_a_record_without_the_key_does_not_change():
    record = plan_record(staged_at="2026-10-07T12:00:00+00:00")
    with_key = {**record, "grant_eligible": True}

    assert "grant_eligible" not in record
    assert compute_plan_hash(with_key) != compute_plan_hash(record)


@pytest.mark.parametrize("eligible, offered", [(True, True), (False, False)])
def test_the_dialog_offers_grant_hours_only_for_an_eligible_plan(configured_newton, clock, eligible, offered):
    _dialog_ready()
    _stored(BATCH, leash=[], sections=GOOD["sections"], eligible=eligible)
    ctx = _ResponseContext(clock, [{}])

    assert _run(ctx).status == "approved"
    assert ("grant_hours" in ctx.schemas[0].model_fields) is offered
