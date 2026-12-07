"""The pure rule that refuses a static route which would cut a router off."""

from __future__ import annotations

import ipaddress
import socket

import pytest

from newton_mcp import route_guard
from newton_mcp.route_guard import RouteGuardError, RouteSection

HELLO = (
    "hello 0123456789abcdef api=1 version=1.3.4 mode=key prog=aa helper=bb "
    "guard=cc init=dd device=lab-r1 profile=lab approval-key=present "
    "guard-state=idle busy=0 caller=newton role=agent door=ssh tty=0 agent=0 "
    "from={from_addr}\n"
)

DUMP = {
    "interface": [
        {
            "interface": "lan",
            "ipv4-address": [{"address": "10.109.0.11", "mask": 24}],
            "ipv6-address": [{"address": "fd00:1::1", "mask": 64}],
            "ipv6-prefix-assignment": [
                {
                    "address": "fd36:f531:d0df::",
                    "mask": 60,
                    "local-address": {"address": "fd36:f531:d0df::1", "mask": 60},
                }
            ],
        },
        {"interface": "wan", "ipv4-address": [{"address": "203.0.113.2", "mask": 24}]},
        {"interface": "junk", "ipv4-address": [{"address": "nope", "mask": 24}, 5, {"mask": 8}]},
    ]
}


def _nets(*texts):
    return [ipaddress.ip_network(t) for t in texts]


def _ip(text):
    return ipaddress.ip_address(text)


def _route(target, netmask=None, kind="route", section="m0"):
    return RouteSection(section, kind, target, netmask)


def _refused(routes, connected, controller):
    with pytest.raises(RouteGuardError) as raised:
        route_guard.check(routes, connected, _ip(controller))
    return str(raised.value)


# ---- connected_networks ----------------------------------------------------


def test_connected_networks_reads_every_address_kind_and_skips_junk():
    found = set(route_guard.connected_networks(DUMP))
    assert found == set(
        _nets(
            "10.109.0.0/24",
            "fd00:1::/64",
            "fd36:f531:d0df::/60",
            "203.0.113.0/24",
        )
    )


@pytest.mark.parametrize("dump", [None, [], "x", {}, {"interface": "lan"}, {"interface": {}}])
def test_connected_networks_refuses_a_dump_with_no_interface_list(dump):
    with pytest.raises(RouteGuardError) as raised:
        route_guard.connected_networks(dump)
    assert str(raised.value) == route_guard.ROUTE_CONNECTED_UNREADABLE


# ---- target_network --------------------------------------------------------


@pytest.mark.parametrize(
    "rs, want",
    [
        (_route("10.109.0.0", "255.255.255.0"), "10.109.0.0/24"),
        (_route("10.109.0.0/24"), "10.109.0.0/24"),
        (_route("10.109.0.5"), "10.109.0.5/32"),
        (_route("10.109.0.11/24"), "10.109.0.0/24"),
        (_route("0.0.0.0", "0.0.0.0"), "0.0.0.0/0"),
        (_route("fd00:1::/64", kind="route6"), "fd00:1::/64"),
        (_route("fd00:1::5", kind="route6"), "fd00:1::5/128"),
    ],
)
def test_target_network_reads_the_forms_netifd_reads(rs, want):
    assert str(route_guard.target_network(rs)) == want


@pytest.mark.parametrize(
    "rs",
    [
        _route("fd00:1::/64"),
        _route("10.0.0.0/8", kind="route6"),
        _route("garbage"),
        _route(""),
        _route(None),
        _route("10.0.0.0", "255.0.255.0"),
        _route("10.0.0.0", "0.0.0.255"),
        _route("10.0.0.0/8", "255.0.0.0"),
        _route("10.0.0.0/33"),
        _route("fe80::1%eth0", kind="route6"),
    ],
)
def test_target_network_refuses_what_it_cannot_read(rs):
    with pytest.raises(RouteGuardError) as raised:
        route_guard.target_network(rs)
    assert "has no target Newton can read" in str(raised.value)


# ---- check -----------------------------------------------------------------


CONNECTED = _nets("10.109.0.0/24", "fd36:f531:d0df::/60")


def test_a_target_equal_to_a_connected_network_is_refused():
    text = _refused([_route("10.109.0.0/24")], CONNECTED, "198.51.100.7")
    assert text == route_guard.ROUTE_CONNECTED.format(
        section="m0", target="10.109.0.0/24", connected="10.109.0.0/24"
    )


@pytest.mark.parametrize("target", ["10.109.0.5/32", "10.109.0.0/25", "10.109.0.200"])
def test_a_target_inside_a_connected_network_is_refused(target):
    # the same text names the connected network
    assert "10.109.0.0/24" in _refused([_route(target)], CONNECTED, "198.51.100.7")


@pytest.mark.parametrize("target", ["10.109.0.0/16", "10.0.0.0/8", "0.0.0.0/0"])
def test_a_supernet_of_a_connected_network_is_allowed(target):
    route_guard.check([_route(target)], CONNECTED, _ip("198.51.100.7"))


def test_a_route6_inside_a_connected_prefix_is_refused():
    text = _refused([_route("fd36:f531:d0df::/60", kind="route6")], CONNECTED, "198.51.100.7")
    assert "fd36:f531:d0df::/60" in text


def test_a_route6_in_link_local_is_refused():
    text = _refused([_route("fe80::/64", kind="route6")], [], "198.51.100.7")
    assert text == route_guard.ROUTE_LINK_LOCAL.format(section="m0", target="fe80::/64")


def test_a_target_holding_the_controller_is_refused():
    text = _refused([_route("198.51.100.0/24")], CONNECTED, "198.51.100.7")
    assert text == route_guard.ROUTE_CONTROLLER.format(
        section="m0", target="198.51.100.0/24", controller="198.51.100.7"
    )


def test_a_supernet_a_more_specific_connected_network_still_carries_the_controller_through_is_allowed():
    route_guard.check([_route("10.0.0.0/8")], _nets("10.109.0.0/24"), _ip("10.109.0.5"))


def test_a_target_holding_a_controller_on_no_connected_network_is_still_refused():
    text = _refused([_route("198.51.0.0/16")], _nets("10.109.0.0/24"), "198.51.100.7")
    assert text == route_guard.ROUTE_CONTROLLER.format(
        section="m0", target="198.51.0.0/16", controller="198.51.100.7"
    )


def test_a_target_inside_a_connected_network_holding_the_controller_is_still_refused():
    text = _refused([_route("10.109.0.0/25")], _nets("10.109.0.0/24"), "10.109.0.5")
    assert text == route_guard.ROUTE_CONNECTED.format(
        section="m0", target="10.109.0.0/25", connected="10.109.0.0/24"
    )


def test_a_target_inside_a_connected_supernet_holding_the_controller_is_refused_as_connected():
    text = _refused([_route("10.109.0.0/16")], _nets("10.0.0.0/8"), "10.109.0.5")
    assert text == route_guard.ROUTE_CONNECTED.format(
        section="m0", target="10.109.0.0/16", connected="10.0.0.0/8"
    )


def test_an_ipv6_supernet_a_more_specific_connected_network_still_carries_the_controller_through_is_allowed():
    route_guard.check(
        [_route("fd00::/8", kind="route6")],
        _nets("fd36:f531:d0df::/60"),
        _ip("fd36:f531:d0df::5"),
    )


def test_a_default_route_is_not_a_route_over_the_controller():
    route_guard.check([_route("0.0.0.0/0")], CONNECTED, _ip("198.51.100.7"))
    route_guard.check([_route("::/0", kind="route6")], CONNECTED, _ip("198.51.100.7"))


def test_an_ipv4_route_does_not_hold_an_ipv6_controller():
    route_guard.check([_route("198.51.100.0/24")], CONNECTED, _ip("2001:db8::7"))
    route_guard.check([_route("2001:db8::/32", kind="route6")], CONNECTED, _ip("198.51.100.7"))


def test_an_unrelated_route_is_allowed():
    route_guard.check([_route("172.16.5.0/24")], CONNECTED, _ip("198.51.100.7"))


def test_the_first_unreadable_route_refuses():
    text = _refused([_route(None)], CONNECTED, "198.51.100.7")
    assert text == route_guard.ROUTE_TARGET_UNREADABLE.format(section="m0", family="IPv4")


def test_every_fixed_text_ends_with_nothing_planned():
    for name in (
        "ROUTE_CONNECTED",
        "ROUTE_LINK_LOCAL",
        "ROUTE_CONTROLLER",
        "ROUTE_TARGET_UNREADABLE",
        "ROUTE_CONNECTED_UNREADABLE",
        "ROUTE_CONTROLLER_UNREADABLE",
    ):
        assert getattr(route_guard, name).endswith("; nothing planned")


# ---- controller_from_hello ---------------------------------------------------


def test_the_controller_is_the_from_field_of_the_hello_line():
    assert route_guard.controller_from_hello(HELLO.format(from_addr="198.51.100.7")) == _ip("198.51.100.7")
    assert route_guard.controller_from_hello(HELLO.format(from_addr="2001:db8::7")) == _ip("2001:db8::7")


def test_an_ipv4_mapped_controller_is_unwrapped():
    assert route_guard.controller_from_hello(HELLO.format(from_addr="::ffff:192.0.2.5")) == _ip("192.0.2.5")


@pytest.mark.parametrize(
    "text",
    [
        HELLO.format(from_addr="-"),
        HELLO.format(from_addr="not-an-address"),
        HELLO.format(from_addr="").replace("from=", ""),
        HELLO.format(from_addr="192.0.2.5").rstrip("\n") + " from=192.0.2.6\n",
        HELLO.format(from_addr="192.0.2.5") + HELLO.format(from_addr="192.0.2.6"),
        "",
        "no hello here from=192.0.2.5\n",
    ],
)
def test_a_hello_without_one_clear_from_address_is_refused(text):
    with pytest.raises(RouteGuardError) as raised:
        route_guard.controller_from_hello(text)
    assert str(raised.value) == route_guard.ROUTE_CONTROLLER_UNREADABLE


# ---- route_groups ------------------------------------------------------------


def _kinds(diff, facts=None):
    return sorted(
        (g.section, g.resolved_type()) for g in route_guard.route_groups(diff, facts)
    )


def test_route_groups_finds_a_new_route_section():
    diff = "network.m0='route'\nnetwork.m0.target='10.0.0.0/8'\n"
    assert _kinds(diff) == [("m0", "route")]


def test_route_groups_finds_an_anonymous_route_change():
    diff = "network.@route[0].gateway='203.0.113.9'\n"
    assert _kinds(diff) == [("@route[0]", "route")]


def test_route_groups_finds_a_route6_by_its_fact():
    diff = "network.cfg0a1b2c.gateway='fd00::1'\n"
    facts = {("network", "cfg0a1b2c"): ("route6", None)}
    assert _kinds(diff, facts) == [("cfg0a1b2c", "route6")]


def test_route_groups_keeps_a_type_less_group_that_sets_a_target():
    diff = "network.mystery.target='10.109.0.0/24'\n"
    assert _kinds(diff) == [("mystery", None)]


def test_route_groups_keeps_a_generated_name_with_no_fact_and_no_target():
    diff = "network.cfg0a1b2c.gateway='203.0.113.9'\n"
    assert _kinds(diff, {}) == [("cfg0a1b2c", None)]


def test_route_groups_ignores_an_interface_and_other_configs():
    diff = (
        "network.lan.ipaddr='10.109.0.11'\n"
        "dhcp.m0='route'\n"
        "network.mystery.gateway='203.0.113.9'\n"
    )
    assert _kinds(diff) == []


def test_route_groups_finds_a_deleted_route():
    diff = "-network.cfg0a1b2c\n"
    facts = {("network", "cfg0a1b2c"): ("route", None)}
    groups = route_guard.route_groups(diff, facts)
    assert [g.deleted for g in groups] == [True]


# ---- build_section -----------------------------------------------------------


def test_build_section_takes_the_staged_value_and_asks_for_the_rest():
    diff = "network.cfg0a1b2c.target='10.5.0.0'\n"
    facts = {("network", "cfg0a1b2c"): ("route", None)}
    asked = []

    def committed(option):
        asked.append(option)
        return "255.255.255.0"

    group = route_guard.route_groups(diff, facts)[0]
    rs = route_guard.build_section(group, committed)
    assert (rs.target, rs.netmask, rs.kind) == ("10.5.0.0", "255.255.255.0", "route")
    assert asked == ["netmask"]


def test_build_section_of_a_deleted_section_uses_the_committed_values():
    facts = {("network", "cfg0a1b2c"): ("route", None)}
    group = route_guard.route_groups("-network.cfg0a1b2c\n", facts)[0]
    values = {"target": "10.109.0.0", "netmask": "255.255.255.0"}
    rs = route_guard.build_section(group, values.get)
    assert (rs.target, rs.netmask) == ("10.109.0.0", "255.255.255.0")


def test_build_section_with_a_deleted_target_has_none():
    diff = "-network.m0.target\n"
    facts = {("network", "m0"): ("route", None)}
    group = route_guard.route_groups(diff, facts)[0]
    rs = route_guard.build_section(group, lambda option: "10.109.0.0")
    assert rs.target is None


# ---- local_address_toward ------------------------------------------------------


def test_local_address_toward_reads_the_socket_name_and_closes_it(monkeypatch):
    closed = []

    class FakeSocket:
        def __init__(self, *args):
            pass

        def connect(self, addr):
            assert addr == ("192.0.2.1", 9)

        def getsockname(self):
            return ("198.51.100.7", 4000)

        def close(self):
            closed.append(True)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.1", 0))],
    )
    monkeypatch.setattr(socket, "socket", FakeSocket)
    assert route_guard.local_address_toward("router.test") == _ip("198.51.100.7")
    assert closed == [True]


def test_local_address_toward_refuses_when_the_host_does_not_resolve(monkeypatch):
    def fail(*a, **k):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(RouteGuardError) as raised:
        route_guard.local_address_toward("router.test")
    assert str(raised.value) == route_guard.ROUTE_CONTROLLER_UNREADABLE


def test_a_network_rename_whose_destination_the_masker_hid_is_unreadable():
    assert route_guard.unreadable_network_change("@network.m0.psk='<masked>'") is True
    assert route_guard.unreadable_network_change("@network.m0.psk='<redacted:029ee5ce>'") is True
    assert route_guard.unreadable_network_change("@network.m0=<masked>") is True


def test_an_ordinary_network_rename_is_readable():
    assert route_guard.unreadable_network_change("@network.iot.foo=ipaddr") is False
    assert route_guard.unreadable_network_change("@network.m0=m1") is False


def test_a_masked_rename_in_another_config_is_readable():
    assert route_guard.unreadable_network_change("@wireless.w0.key='<masked>'") is False
