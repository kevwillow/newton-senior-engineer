"""A type line on an ``@TYPE[N]`` selector, and the zone rules' name change."""

from __future__ import annotations

import itertools
from types import SimpleNamespace

import pytest

from newton_mcp import policy


DEVICE = SimpleNamespace(profile="lab", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",))


def _unidentified(diff, facts=None):
    decision = policy.classify(DEVICE, "set a.b=c", diff, facts)
    found = [reason for reason in decision["reasons"] if reason.startswith("section-unidentified:")]
    if found:
        assert decision["risk"] == "critical" and decision["requires_approval"]
    return found


@pytest.mark.parametrize("diff", [
    "dhcp.@dnsmasq[0]='domain'",
    "system.@system[0]='timeserver'",
    "wireless.@wifi-iface[0]='wifi-device'",
    "https-dns-proxy.@main[0]='https-dns-proxy'",
    "network.@interface[0]='device'",
    "network.@interface[0]='interface'",
    "firewall.@rule[0]='redirect'",
    "firewall.@zone[0]='rule'",
])
def test_a_type_line_on_a_selector_is_unidentified_once(diff):
    assert len(_unidentified(diff)) == 1


@pytest.mark.parametrize("diff", [
    "dhcp.lan='host'",
    "dhcp.@dnsmasq[0].server='192.0.2.53'",
    "dhcp.cfg01411c='domain'",
    "system.@system[0].hostname='R2'",
])
def test_other_lines_get_no_such_reason(diff):
    assert _unidentified(diff) == []


# ---- the zone rules ------------------------------------------------------------

ZONE_NAMES = (None, "lan", "wan", "guest")
NETWORKS = ((), ("lan",), ("wan",), ("guest",), ("lan", "wan"))
OPTIONS = ((), ("input", "ACCEPT"), ("input", "DROP"), ("masq", "1"), ("output", "ACCEPT"))


def zone_inputs():
    """Every input of ``_zone_reasons``: name set or not, new or not, zone names, networks."""
    for set_name, is_new, fact_name, network, option in itertools.product(
        ZONE_NAMES, (False, True), ZONE_NAMES, NETWORKS, OPTIONS
    ):
        changes = []
        if set_name is not None:
            changes.append(policy.Change("", "firewall", "z", "name", set_name, f"firewall.z.name='{set_name}'"))
        if network:
            value = " ".join(network)
            changes.append(policy.Change("", "firewall", "z", "network", value, f"firewall.z.network='{value}'"))
        if option:
            changes.append(policy.Change("", "firewall", "z", option[0], option[1], f"firewall.z.{option[0]}='{option[1]}'"))
        if not changes:
            changes.append(policy.Change("-", "firewall", "z", None, None, "firewall.z"))
        fact = None if fact_name is None else ("zone", fact_name)
        yield policy.SectionGroup("firewall", "z", changes=changes, is_new=is_new, fact=fact)


def test_a_name_change_on_an_existing_zone_is_only_ever_a_mgmt_zone_reason():
    """``name_changed`` returns as the mgmt zone before the wan rules are reached."""
    seen = 0
    for group in zone_inputs():
        name_set = any(change.option == "name" for change in group.changes)
        if group.is_new or not name_set:
            continue
        seen += 1
        reasons = policy._zone_reasons(group, "lan", "lan", ("wan",))
        assert len(reasons) == 1 and reasons[0].startswith("mgmt-zone:"), (group, reasons)
    assert seen > 100
