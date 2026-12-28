"""The router's LEASH and SECTION lines are read exactly, or the plan is refused.

An easy grant rests on these lines: one that is dropped because it is oddly
written would read as "the router has nothing against this change".
"""

from __future__ import annotations

import pytest

from newton_mcp.router_output import parse_plan
from test_grant_sealed import (  # noqa: F401  (router is a fixture)
    BATCH,
    CRITICAL,
    GOOD,
    OWNER_CONFIRMATION_HELP,
    _ask,
    _chat_plan,
    _plan_output,
    _record_path,
    clock,
    router,
)
from test_elicit_approval import DEVICE, _approval_path
from exhelp import make_explanation
import newton_mcp.change_classes as change_classes
import newton_mcp.server as server


DIFF = "dhcp.nas='host'"


def _with_line(line, *, leash=()):
    """A good plan output with one more line in its head."""
    out = _plan_output(DIFF, list(leash), GOOD["sections"], [])
    return out.replace("APPROVAL ", line + "\nAPPROVAL ", 1)


#: a line the program and the wrapper never print: the plan is refused
ODD_LINES = [
    "LEASH",
    "LEASH ",
    "LEASH\tpath-option dhcp.nas.ip",
    " LEASH path-option dhcp.nas.ip",
    "\tLEASH path-option dhcp.nas.ip",
    "leash path-option dhcp.nas.ip",
    "Leash path-option dhcp.nas.ip",
    "LEASHpath-option dhcp.nas.ip",
    "LEASH  path-option dhcp.nas.ip",
    "LEASH path-option",
    "LEASH path-option dhcp.nas.ip more",
    "LEASH path-option dhcp.nas.ip ",
    "LEASH profile-prod",
    "LEASH profile-prod dhcp.nas",
    "LEASH profile-prod path-option dhcp.nas.ip",
    "LEASH profile-prod\xa0path-option",
    " SECTION-WAS dhcp nas dhcp",
    "\tSECTION-WAS dhcp nas dhcp",
    "\xa0SECTION-WAS dhcp nas dhcp",
    "SECTION_WAS dhcp nas dhcp",
    "SECTION-WA dhcp nas dhcp",
    "section dhcp nas host -",
    " SECTION dhcp nas host -",
    "SECTION",
    "SECTION dhcp nas",
    "SECTION dhcp nas host",
    "SECTION dhcp nas host - more",
    "SECTION dhcp nas ho!st -",
    "SECTION dhcp  nas host -",
    f"SECTION dhcp nas {'h' * 65} -",
]


@pytest.mark.parametrize("line", ODD_LINES, ids=repr)
def test_an_oddly_written_line_refuses_the_plan(line):
    assert parse_plan(_with_line(line)) is None


@pytest.mark.parametrize("line", ODD_LINES[:6], ids=repr)
def test_an_oddly_written_line_is_never_waived(router, line):
    router(_with_line(line))

    result = _chat_plan(BATCH)

    assert "error" in result, result
    assert not _record_path().exists()


def test_the_good_output_parses():
    parsed = parse_plan(_plan_output(DIFF, ["profile-prod -"], GOOD["sections"], []))

    assert parsed["leash"] == ["profile-prod -"] and parsed["sections"] == GOOD["sections"]


@pytest.mark.parametrize("fields", [
    # the wrapper cuts each line's fields at 120 bytes
    f"dhcp {'s' * 64} host {'n' * 64}",
    f"dhcp {'s' * 64} {'t' * 64}",
    f"dhcp {'s' * 64} {'t' * 49} x",
], ids=["cut-name", "cut-type", "cut-before-the-name"])
def test_a_line_the_wrapper_cut_still_parses_and_gets_no_wider_grant(fields):
    cut = fields[:120]
    assert len(cut) == 120

    assert parse_plan(_with_line(f"SECTION {cut}")) is not None


@pytest.mark.parametrize("line", [
    "dhcp.nas.name='LEASH path-option x'",
    "LEASH",
    " leash path-option x",
    "SECTION-WAS dhcp nas dhcp",
    " section dhcp",
])
def test_a_line_like_that_in_the_diff_refuses_nothing(line):
    parsed = parse_plan(_plan_output(f"{DIFF}\n{line}", [], GOOD["sections"], []))

    assert parsed is not None and parsed["leash"] == [] and parsed["sections_was"] == []


def test_a_lab_router_that_asks_with_no_leash_line_lost_one():
    out = _plan_output(DIFF, [], GOOD["sections"], []).replace("APPROVAL not-required", "APPROVAL required")
    assert "PROFILE lab" in out and "APPROVAL required" in out

    assert parse_plan(out) is None


def test_a_prod_router_asks_with_its_own_leash_line():
    assert parse_plan(_plan_output(DIFF, ["profile-prod -"], GOOD["sections"], [])) is not None


#: lines the program can print, which still say nothing a grant may rest on
UNSURE_SECTIONS = [
    ["dhcp nas - -"],
    ["dhcp nas ho.st -"],
    ["dhcp nas dhcp -", "dhcp nas host -"],
    ["dhcp nas host -", "dhcp nas dhcp -"],
]


@pytest.mark.parametrize("sections", UNSURE_SECTIONS, ids=["no-type", "unreadable", "old-then-new", "new-then-old"])
def test_a_section_with_no_single_readable_type_gets_no_grant(router, configured_newton, clock, sections):
    assert parse_plan(_plan_output(DIFF, [], sections, [])) is not None
    assert not change_classes.classify_sealed(BATCH, [], sections, []).grantable
    router(_plan_output(DIFF, [], sections, []))

    assert "owner_confirmed_in_chat must be true" in _chat_plan(BATCH)["error"]
    assert "error" not in server.newton_plan_change(
        DEVICE, BATCH, explanation=make_explanation(BATCH), owner_confirmed_in_chat=True
    )
    assert _ask(clock).status != "approved"
    assert not _approval_path().exists()


def test_the_same_section_twice_with_one_type_is_covered():
    assert change_classes.classify_sealed(BATCH, [], GOOD["sections"] * 2, []).grantable


# ---- a list removal beside a covered line ----------------------------------------

RIDER = "set system.@system[0].hostname='R2'\ndel_list dhcp.@dnsmasq[0].notinterface='wan'"
RIDER_DIFF = "system.@system[0].hostname='R2'\n-dhcp.@dnsmasq[0].notinterface='wan'"
RIDER_SECTIONS = ["system @system[0] system -", "dhcp @dnsmasq[0] dnsmasq -"]


def test_the_policy_calls_a_list_removal_beside_a_covered_line_critical(router):
    # the class of the batch alone sees no line in the del_list: the policy is what stops it
    assert change_classes.classify_sealed(RIDER, [], RIDER_SECTIONS, []).grantable
    router(_plan_output(RIDER_DIFF, [], RIDER_SECTIONS, []))

    result = server.newton_plan_change(
        DEVICE, RIDER, explanation=make_explanation(RIDER), owner_confirmed_in_chat=True
    )

    assert result["risk"] == "critical", result


def test_no_grant_waives_a_list_removal_beside_a_covered_line(router):
    router(_plan_output(RIDER_DIFF, [], RIDER_SECTIONS, []))

    result = _chat_plan(RIDER)

    assert result["error"] == f"{CRITICAL} {OWNER_CONFIRMATION_HELP}"


def test_no_grant_approves_a_list_removal_beside_a_covered_line(router, configured_newton, clock):
    router(_plan_output(RIDER_DIFF, [], RIDER_SECTIONS, []))
    server.newton_plan_change(
        DEVICE, RIDER, explanation=make_explanation(RIDER), owner_confirmed_in_chat=True
    )

    assert _ask(clock).status != "approved"
    assert not _approval_path().exists()
