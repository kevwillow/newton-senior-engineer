"""The risk check reads a word as loosely as the router does.

fw4 takes any beginning of a word, in any case: ``target 'acc'`` is ACCEPT
(``parse_enum`` in fw4.uc).  A word it does not know makes it leave the whole
section out, so a block rule with a typo no longer blocks.  Switches are read
as 1, on, true or yes.  Only what surely blocks, or is surely off, passes
without a reason.
"""

from __future__ import annotations

import pytest

from newton_mcp import change_classes, consequences
from newton_mcp.policy import classify
from newton_mcp.server import Device

DEV = Device("quasar", "openwrt", "192.0.2.1", "root", profile="lab", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",))
OPENS = ["ACCEPT", "accept", "acc", "A", "open", "REJ", "MARK"]
BLOCKS = ["DROP", "REJECT", "drop", "Reject"]
ON = ["1", "on", "true", "yes", "enabled"]
OFF = ["0", "off", "false", "no", "disabled"]


def codes(diff: str, facts=None) -> set[str]:
    result = classify(DEV, "", diff, section_facts=facts)
    assert result["requires_approval"] is bool(result["reasons"])
    return {reason.split(":", 1)[0] for reason in result["reasons"]}


def wan_rule(target: str) -> str:
    return "\n".join((
        "firewall.x=rule", "firewall.x.name='x'", "firewall.x.src='wan'", "firewall.x.proto='tcp'",
        "firewall.x.dest_port='22'", f"firewall.x.target='{target}'",
    ))


def guest_zone(option: str, value: str) -> str:
    other = {"input": "forward", "forward": "input"}[option]
    return "\n".join((
        "firewall.g=zone", "firewall.g.name='guest'", f"firewall.g.{option}='{value}'",
        f"firewall.g.{other}='REJECT'",
    ))


@pytest.mark.parametrize("target", OPENS)
def test_a_new_wan_rule_that_may_let_traffic_in_needs_approval(target) -> None:
    assert codes(wan_rule(target)) == {"wan-rule"}


@pytest.mark.parametrize("target", BLOCKS)
def test_a_new_wan_rule_that_blocks_needs_none(target) -> None:
    assert codes(wan_rule(target)) == set()


@pytest.mark.parametrize("option", ["input", "forward"])
@pytest.mark.parametrize("value", OPENS)
def test_an_open_default_or_zone_needs_approval(option, value) -> None:
    defaults = {("firewall", "@defaults[0]"): ("defaults", None)}
    guest = {("firewall", "@zone[2]"): ("zone", "guest")}
    assert codes(f"firewall.@defaults[0].{option}='{value}'", defaults) == {"defaults-accept"}
    assert codes(f"firewall.@zone[2].{option}='{value}'", guest) == {"zone-exposure"}
    assert codes(guest_zone(option, value)) == {"zone-exposure"}


@pytest.mark.parametrize("option", ["input", "forward"])
@pytest.mark.parametrize("value", BLOCKS)
def test_a_blocking_default_or_zone_needs_none(option, value) -> None:
    defaults = {("firewall", "@defaults[0]"): ("defaults", None)}
    guest = {("firewall", "@zone[2]"): ("zone", "guest")}
    assert codes(f"firewall.@defaults[0].{option}='{value}'", defaults) == set()
    assert codes(f"firewall.@zone[2].{option}='{value}'", guest) == set()
    assert codes(guest_zone(option, value)) == set()


@pytest.mark.parametrize("value", ["0", "off", "false", "no", "2", "disabled", "enabled"])
def test_a_wan_block_rule_switched_off_needs_approval(value) -> None:
    """fw4 knows neither "disabled" nor "enabled": it leaves the rule out."""
    assert codes(wan_rule("DROP") + f"\nfirewall.x.enabled='{value}'") == {"wan-rule"}


@pytest.mark.parametrize("value", ["1", "on", "true", "yes"])
def test_a_wan_block_rule_left_on_needs_none(value) -> None:
    assert codes(wan_rule("DROP") + f"\nfirewall.x.enabled='{value}'") == set()


@pytest.mark.parametrize("option", ["enabled", "enable_upnp", "enable_natpmp"])
@pytest.mark.parametrize("value", [*ON, "2"])
def test_upnp_switched_on_by_any_word_needs_approval(option, value) -> None:
    assert codes(f"upnpd.config.{option}='{value}'", {("upnpd", "config"): ("upnpd", None)}) == {"upnp-on"}


@pytest.mark.parametrize("option", ["enabled", "enable_upnp", "enable_natpmp"])
@pytest.mark.parametrize("value", OFF)
def test_upnp_switched_off_by_any_word_needs_none(option, value) -> None:
    assert codes(f"upnpd.config.{option}='{value}'", {("upnpd", "config"): ("upnpd", None)}) == set()


@pytest.mark.parametrize("value,expected", [(v, {"ntp-server-open"}) for v in [*ON, "2"]] + [(v, set()) for v in OFF])
def test_the_time_server_opened_by_any_word_needs_approval(value, expected) -> None:
    assert codes(f"system.ntp.enable_server='{value}'", {("system", "ntp"): ("timeserver", None)}) == expected


# ---- the words on the approval screen and the easy grants -------------------


def _batch(diff: str) -> str:
    return "\n".join("set " + line for line in diff.splitlines())


@pytest.mark.parametrize("target", ["ACCEPT", "accept", "acc", "A"])
def test_the_screen_says_a_wan_rule_lets_the_internet_in(target) -> None:
    assert "Lets the internet connect to the router or to devices on your network." in consequences.describe(
        _batch(wan_rule(target))
    )


@pytest.mark.parametrize("value", ["ACCEPT", "accept", "acc", "A"])
def test_the_screen_says_the_wan_zone_lets_the_internet_in(value) -> None:
    batch = f"set firewall.w=zone\nset firewall.w.name='wan'\nset firewall.w.input='{value}'"
    assert "Makes the internet side of the router accept incoming connections." in consequences.describe(batch)


@pytest.mark.parametrize("target", BLOCKS)
def test_the_screen_does_not_say_it_of_a_block_rule(target) -> None:
    assert "Lets the internet connect to the router or to devices on your network." not in consequences.describe(
        _batch(wan_rule(target))
    )


@pytest.mark.parametrize("value", OPENS)
@pytest.mark.parametrize("line", ["set firewall.x.target", "set firewall.x.input", "set firewall.x.forward"])
def test_an_easy_grant_never_covers_an_opening(line, value) -> None:
    found = change_classes.classify(f"{line}='{value}'\n")
    assert change_classes.REASON_INTERNET_EXPOSURE in found.high_reasons, found
