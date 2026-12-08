"""Host policy: a retyped section is judged by its COMMITTED type too.

``classify`` reads the section's staged type (the diff's ``config.name=type`` line),
the router fact's type (the seal's ``section`` line) and -- new -- the committed type
the router reported in its ``section-was`` line (``committed_types``).  Every type is
judged by the rules that already exist, so a section retyped away from a layer-2 or
management type still fires the reasons of the type it had.

With no ``committed_types`` (an older router program prints no such line) the verdict
is exactly what it was before.
"""

from __future__ import annotations

import pytest

from newton_mcp.policy import classify
from newton_mcp.server import Device


def dev(profile="lab", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",)):
    return Device("quasar", "openwrt", "192.0.2.1", "root",
                  profile=profile, mgmt_interface=mgmt_interface, mgmt_zone=mgmt_zone,
                  wan_zones=wan_zones)


def decide(diff, batch="", device=None, section_facts=None, **kwargs):
    return classify(device if device is not None else dev(), batch, diff,
                    section_facts=section_facts, **kwargs)


FREE = {"requires_approval": False, "risk": "low", "reasons": []}


def codes(result):
    return [reason.split(":", 1)[0] for reason in result["reasons"]]


# a bridge device retyped to an interface: the committed type is what makes it layer-2.
def test_a_bridge_device_retyped_to_interface_is_judged_as_layer_2():
    diff = "network.br_lan='interface'"
    facts = {("network", "br_lan"): ("interface", None)}
    result = decide(diff, section_facts=facts, committed_types={("network", "br_lan"): "device"})
    assert result["requires_approval"] is True, result
    assert result["risk"] == "critical", result
    assert "bridge-member" in codes(result), result["reasons"]
    assert "mgmt-interface" in codes(result), result["reasons"]
    # without the committed type the staged type alone was free: the new input is the cause
    assert decide(diff, section_facts=facts) == FREE


# a retyped bridge-vlan is judged by the type it had.
def test_a_retyped_bridge_vlan_is_judged_as_layer_2():
    diff = "network.vlan10='interface'"
    facts = {("network", "vlan10"): ("interface", None)}
    result = decide(diff, section_facts=facts, committed_types={("network", "vlan10"): "bridge-vlan"})
    assert "bridge-member" in codes(result), result["reasons"]
    assert "mgmt-interface" in codes(result), result["reasons"]
    assert decide(diff, section_facts=facts) == FREE


# every switch section type is layer-2, so a retype away from one is judged as layer-2.
@pytest.mark.parametrize("committed", ["switch", "switch_vlan", "switch_port"])
def test_a_retyped_switch_section_is_judged_as_layer_2(committed):
    diff = "network.sw0='interface'"
    facts = {("network", "sw0"): ("interface", None)}
    result = decide(diff, section_facts=facts, committed_types={("network", "sw0"): committed})
    assert "bridge-member" in codes(result), result["reasons"]
    assert "mgmt-interface" in codes(result), result["reasons"]
    assert decide(diff, section_facts=facts) == FREE


# the management interface retyped to something else is still the management interface.
def test_the_management_interface_retyped_away_is_still_judged():
    diff = "network.lan='foo'"
    result = decide(diff, committed_types={("network", "lan"): "interface"})
    assert result["requires_approval"] is True, result
    assert "mgmt-interface" in codes(result), result["reasons"]
    assert decide(diff) == FREE


# a firewall zone retyped away keeps the zone reasons.
def test_a_firewall_zone_retyped_away_is_judged_as_a_zone():
    diff = "firewall.lanzone='foo'"
    facts = {("firewall", "lanzone"): ("foo", "lan")}
    result = decide(diff, section_facts=facts, committed_types={("firewall", "lanzone"): "zone"})
    assert result["requires_approval"] is True, result
    assert "mgmt-zone" in codes(result), result["reasons"]
    assert "mgmt-zone" not in codes(decide(diff, section_facts=facts))


# a committed type equal to the type already judged adds nothing and repeats nothing.
def test_a_committed_type_equal_to_the_shown_type_adds_nothing():
    diff = "network.br_lan='device'"
    facts = {("network", "br_lan"): ("device", None)}
    without = decide(diff, section_facts=facts)
    with_same = decide(diff, section_facts=facts, committed_types={("network", "br_lan"): "device"})
    assert with_same == without
    assert len(with_same["reasons"]) == len(set(with_same["reasons"])), with_same["reasons"]


# no committed types at all: the verdict is byte for byte the one before.
@pytest.mark.parametrize("diff", [
    "dhcp.lan.start='50'",
    "network.lan.ipaddr='10.9.9.1'",
    "network.@device[0].name='br-guest'",
    "firewall.z=zone\nfirewall.z.name='lan'\nfirewall.z.input='REJECT'",
    "firewall.allow_web=rule\nfirewall.allow_web.src='wan'\nfirewall.allow_web.target='ACCEPT'",
])
def test_no_committed_types_classifies_as_before(diff):
    base = decide(diff)
    assert decide(diff, committed_types=None) == base
    assert decide(diff, committed_types={}) == base


# the argument is validated like the other two mappings: a list is an error, not a guess.
def test_committed_types_must_be_a_mapping():
    with pytest.raises(ValueError, match="committed_types must be a mapping"):
        decide("network.br_lan='interface'", committed_types=[("network", "br_lan", "device")])


# the lookup is by (config, section): an entry for one section never touches another.
def test_an_unrelated_committed_type_is_not_applied_to_another_section():
    diff = "network.guest.ipaddr='192.0.2.9'"
    assert decide(diff) == FREE
    assert decide(diff, committed_types={("network", "br_lan"): "device"}) == FREE


# an ordinary section retyped from one free type to another stays free: no over-blocking.
def test_a_section_retyped_to_a_free_type_from_a_free_type_stays_free():
    diff = "network.foo='bar'"
    assert decide(diff, committed_types={("network", "foo"): "alias"}) == FREE


def test_a_renamed_section_is_judged_by_a_committed_type_keyed_by_its_new_name():
    """A renamed section is judged by a committed type the router printed under its NEW name.

    A rename groups its diff lines under the OLD name, so a ``committed_types``
    entry keyed by the name the section is renamed to has to be looked up there
    as well: a section renamed while its committed type was a layer-2 one still
    fires the reasons of the type it had.
    """
    diff = "@network.br_lan=br_lan2"
    result = decide(diff, committed_types={("network", "br_lan2"): "device"})
    assert result["requires_approval"] is True, result
    assert "bridge-member" in codes(result), result["reasons"]
    assert "mgmt-interface" in codes(result), result["reasons"]
    # the same rename with nothing committed to judge it by: nothing fires
    assert decide(diff, committed_types={}) == FREE
