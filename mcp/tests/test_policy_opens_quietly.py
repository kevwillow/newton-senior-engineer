"""Changes that open the router or the LAN without the word ACCEPT in them.

Each of these was measured with OpenWrt's own fw4 and real packets (2026-12-26,
look 14), except the ones marked "read only".  The router program judges the
same changes with the whole config in view; the host only has the change, so
it also speaks up where the change does not show the answer.
"""

from __future__ import annotations

import pytest

from newton_mcp.policy import classify
from newton_mcp.server import Device

DEV = Device("quasar", "openwrt", "192.0.2.1", "root", profile="lab", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",))
ZONE = {("firewall", "g"): ("zone", "guest")}
RULE = {("firewall", "x"): ("rule", None)}
IFACE = {("network", "guest"): ("interface", "guest")}


def codes(diff: str, facts=None) -> set[str]:
    return {reason.split(":", 1)[0] for reason in classify(DEV, "", diff, section_facts=facts)["reasons"]}


def rule(**options: str) -> str:
    return "\n".join(["firewall.x=rule", *(f"firewall.x.{name}='{value}'" for name, value in options.items())])


@pytest.mark.parametrize("line", [
    "firewall.g.enabled='1'", "firewall.g.enabled='0'", "firewall.g.enabled='off'", "firewall.g.enabled+='1'",
])
def test_a_zone_that_is_switched(line) -> None:
    assert codes(line, ZONE) == {"zone-exposure"}


def test_a_zone_that_moves() -> None:
    """The first zone that lists an interface decides about it: an open zone moved above wan opens the internet port."""
    assert codes("^firewall.g='0'", ZONE) == {"zone-exposure"}


def test_a_new_zone_may_say_that_it_is_on() -> None:
    zone = "firewall.g=zone\nfirewall.g.name='guest'\nfirewall.g.input='REJECT'\nfirewall.g.forward='DROP'"
    assert codes(zone + "\nfirewall.g.enabled='1'") == set()


@pytest.mark.parametrize("line,facts,code", [
    ("firewall.g.input+='REJECT'", ZONE, "zone-exposure"),
    ("firewall.g.forward+='DROP'", ZONE, "zone-exposure"),
    ("firewall.@defaults[0].input+='REJECT'", None, "defaults-accept"),
    ("firewall.x.src='wan'\nfirewall.x.target='REJECT'\nfirewall.x.enabled+='1'", RULE, "wan-rule"),
])
def test_a_list_where_fw4_wants_one_word(line, facts, code) -> None:
    """fw4 leaves the whole section out, so what it blocked is open."""
    assert codes(line, facts) == {code}


@pytest.mark.parametrize("line", ["firewall.g.network='!lan'", "firewall.g.network+='!guest'"])
def test_a_zone_that_takes_every_network_but_one(line) -> None:
    assert codes(line, ZONE) == {"zone-exposure"}


@pytest.mark.parametrize("dest,found", [("*", {"forwarding-mgmt"}), ("lan", {"forwarding-mgmt"}), ("wan", set())])
def test_a_forwarding_to_every_zone_goes_to_the_lan_too(dest, found) -> None:
    assert codes(f"firewall.f=forwarding\nfirewall.f.src='guest'\nfirewall.f.dest='{dest}'") == found


@pytest.mark.parametrize("options", [
    dict(src="guest", dest="lan", proto="all", target="ACCEPT"),
    dict(src="guest", dest="*", proto="all", target="acc"),
    dict(src="guest", dest="lan", target="REJCT"),
    dict(src="guest", target="ACCEPT"),
    dict(src="guest", proto="tcp", dest_port="22", target="ACCEPT"),
    dict(src="guest", proto="tcp", dest_port="53 22", target="ACCEPT"),
    dict(src="guest", proto="tcp", dest_port="53-65535", target="ACCEPT"),
    dict(src="guest", proto="tcp", dest_port="", target="ACCEPT"),
])
def test_a_rule_that_lets_another_zone_in(options) -> None:
    assert codes(rule(**options)) == {"zone-exposure"}


@pytest.mark.parametrize("options", [
    dict(src="guest", dest="wan", proto="all", target="ACCEPT"),
    dict(src="guest", dest="lan", proto="all", target="REJECT"),
    dict(src="guest", dest="lan", proto="all", target="ACCEPT", enabled="0"),
    dict(src="guest", proto="tcp udp", dest_port="53", target="ACCEPT"),
    dict(src="guest", proto="udp", dest_port="67 547", target="ACCEPT"),
    dict(src="lan", proto="tcp", dest_port="8080", target="ACCEPT"),
    dict(dest="lan", proto="tcp", dest_port="25", target="ACCEPT"),
])
def test_a_rule_that_lets_nobody_new_in_stays_quiet(options) -> None:
    assert codes(rule(**options)) == set()


@pytest.mark.parametrize("line", [
    "firewall.x.stop_date='2001-01-01'", "firewall.x.dest_port='1'", "firewall.x.src_ip='203.0.113.9'", "firewall.x.src='guest'",
])
def test_a_block_rule_that_may_not_block_any_more(line) -> None:
    assert codes(line + "\nfirewall.x.target='REJECT'", RULE) == {"wan-rule"}


@pytest.mark.parametrize("option,value", [("name", "block"), ("log", "1"), ("log_limit", "5/minute"), ("enabled", "1")])
def test_a_block_rule_that_blocks_the_same_stays_quiet(option, value) -> None:
    assert codes(f"firewall.x.{option}='{value}'\nfirewall.x.target='REJECT'", RULE) == set()


@pytest.mark.parametrize("value,found", [
    ("@wan", {"zone-exposure"}), ("@wan6", {"zone-exposure"}), ("@lan", {"zone-exposure"}), ("@iot", set()), ("br-guest", set()),
])
def test_another_network_on_the_device_of_wan_or_lan(value, found) -> None:
    """Only the "@name" form shows it in the change; the router knows the rest."""
    assert codes(f"network.guest.device='{value}'", IFACE) == found


def test_wan6_follows_wan_on_every_stock_router() -> None:
    assert codes("network.wan6.device='@wan'", {("network", "wan6"): ("interface", "wan6")}) == set()


@pytest.mark.parametrize("line", [
    r"dhcp.@dnsmasq[0].extraconftext='conf-script=\0057tmp\0057x'", "dhcp.@dnsmasq[0].extraconftext='address=#192.0.2.9'",
])
def test_text_that_goes_straight_into_dnsmasqs_config(line) -> None:
    assert "exec-option" in codes(line)


# ---- look 15: the internet port by another name, and rules that only look like DNS ----

@pytest.mark.parametrize("line", ["network.guest.ifname='@wan'", "network.wan.zone='lan'", "network.wan6.zone_dslite='lan'", "-network.wan.zone"])
def test_an_interface_that_joins_another_zone(line) -> None:
    section = line.lstrip("-").split(".")[1]
    expect = {"zone-exposure", "path-option"} if line.startswith("-") else {"zone-exposure"}
    assert codes(line, {("network", section): ("interface", section)}) == expect
    if "zone" in line:
        assert codes(line) == expect, "without the router's facts"


def test_an_interface_that_gets_another_name() -> None:
    """fw4 finds an interface by its name, so another zone may get its port."""
    assert codes("@network.wan='inet'", {("network", "wan"): ("interface", "wan")}) == {"zone-exposure"}


@pytest.mark.parametrize("line", ["-firewall.g.device", "-firewall.g.subnet", "-firewall.g.family"])
def test_a_zone_that_no_longer_says_what_it_captures(line) -> None:
    """Without its subnet or family it takes in more; without its device, that device follows the defaults."""
    assert codes(line, ZONE) == {"zone-exposure", "path-option"}


@pytest.mark.parametrize("options,quiet", [
    ({"proto": "udp", "dest_port": "53"}, True),
    ({"proto": "tcp udp", "dest_port": "53"}, True),
    ({"proto": "tcpudp", "dest_port": "53 67-68"}, True),
    ({"dest_port": "53"}, True),
    ({"proto": "icmp"}, True),
    ({"proto": "icmp ipv6-icmp"}, True),
    ({"proto": "icmp udp"}, False),
    ({"proto": "all", "dest_port": "53"}, False),   # fw4 looks at the ports only for tcp and udp
    ({"proto": "udp all", "dest_port": "53"}, False),
    ({"proto": "gre", "dest_port": "53"}, False),
    ({"proto": "udp", "dest_port": "53 22"}, False),
    ({"proto": "udp"}, False),
])
def test_what_every_own_network_needs_of_the_router(options, quiet) -> None:
    expect = set() if quiet else {"zone-exposure"}
    assert codes(rule(src="guest", target="ACCEPT", **options)) == expect
    listed = [f"firewall.x.proto+='{word}'" for word in options.get("proto", "").split()]
    rest = {name: value for name, value in options.items() if name != "proto"}
    assert codes("\n".join([rule(src="guest", target="ACCEPT", **rest), *listed])) == expect, "protocols as a list"


def redirect(**options: str) -> str:
    return rule(**options).replace("firewall.x=rule", "firewall.x=redirect")


@pytest.mark.parametrize("options,quiet", [
    ({"src": "guest", "dest": "lan", "dest_ip": "192.168.1.10", "src_dport": "80"}, False),
    ({"src": "guest", "dest": "guest", "dest_ip": "192.168.1.10", "src_dport": "53"}, False),
    ({"src": "guest", "src_dport": "2222", "dest_port": "22", "proto": "tcp"}, False),
    ({"src": "guest", "src_dport": "53", "dest_port": "22", "proto": "tcp"}, False),
    ({"src": "guest", "src_dport": "53", "dest_port": "53", "proto": "tcp udp", "target": "DNAT"}, True),
    ({"src": "guest", "src_dport": "53", "proto": "udp"}, True),
    ({"src": "guest", "dest_ip": "192.168.1.10", "src_dport": "80", "enabled": "0"}, True),
    ({"src": "guest", "dest": "wan", "src_dip": "10.0.0.2", "target": "SNAT"}, True),
    ({"src": "lan", "dest": "guest", "dest_ip": "192.168.5.9", "src_dport": "80"}, True),
])
def test_a_port_forward_from_an_inner_zone(options, quiet) -> None:
    assert codes(redirect(**options)) == (set() if quiet else {"zone-exposure"})


def test_an_existing_port_forward_that_gets_an_inner_zone() -> None:
    assert codes("firewall.x.src='guest'", {("firewall", "x"): ("redirect", None)}) == {"wan-redirect"}
