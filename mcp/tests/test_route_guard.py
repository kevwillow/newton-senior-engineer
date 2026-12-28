"""The pure rule that refuses a static route which would cut a router off."""

from __future__ import annotations

import ipaddress
import socket

import pytest

from newton_mcp import route_guard
from newton_mcp.network_replay import State, Touched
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


def test_connected_networks_reads_every_address_kind():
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
        "ROUTE_UNREADABLE_CHANGE",
        "ROUTE_CONFIG_UNREADABLE",
        "ROUTE_NOT_FOLLOWED",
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


# ---- the edges of each rule ----------------------------------------------------

PEER = {"route_allowed_ips": "1", "allowed_ips": "10.0.0.0/8"}


def _peer(kind="wireguard_wg0", options=PEER, **facts):
    return route_guard.peer_routes("p0", kind, options, **facts)


@pytest.mark.parametrize("target", ["fe80::/10", "febf::/16"])
def test_the_whole_of_link_local_is_refused(target):
    assert "link-local" in _refused([_route(target, kind="route6")], [], "198.51.100.7")


def test_the_address_after_link_local_is_not_link_local():
    route_guard.check([_route("fec0::/16", kind="route6")], [], _ip("198.51.100.7"))


def test_half_the_address_space_is_no_default_route():
    assert "holds 10.1.2.3" in _refused([_route("0.0.0.0/1")], [], "10.1.2.3")


def test_an_unreadable_route6_is_named_as_ipv6():
    with pytest.raises(RouteGuardError) as raised:
        route_guard.target_network(_route("garbage", kind="route6"))
    assert str(raised.value) == route_guard.ROUTE_TARGET_UNREADABLE.format(section="m0", family="IPv6")


@pytest.mark.parametrize("rs, want", [
    (_route(" 10.9.0.0/24 "), "10.9.0.0/24"),
    (_route("10.9.0.0", " 255.255.0.0 "), "10.9.0.0/16"),
    (_route("10.9.0.5", ""), "10.9.0.5/32"),
    (_route("fd00:1::5/64", kind="route6"), "fd00:1::/64"),
])
def test_target_network_reads_padded_and_empty_values(rs, want):
    assert str(route_guard.target_network(rs)) == want


@pytest.mark.parametrize("addresses, netmask, v6, want", [
    ([" 10.1.0.5/24 "], None, [], ["10.1.0.0/24"]),
    (["10.1.0.5"], " 255.255.255.0 ", [], ["10.1.0.0/24"]),
    (["10.1.0.5"], None, [], []),
    (["garbage/24", "10.1.0.5/24"], None, [], ["10.1.0.0/24"]),
    ([], None, [" fd00:1::5 "], ["fd00:1::5/128"]),
    ([], None, ["fd00:1::5/64"], ["fd00:1::/64"]),
    ([], None, ["garbage", "fd00:2::/64"], ["fd00:2::/64"]),
])
def test_interface_networks_reads_what_it_can(addresses, netmask, v6, want):
    assert [str(n) for n in route_guard.interface_networks(addresses, netmask, v6)] == want


def test_only_an_interface_or_alias_gives_the_plan_a_network():
    options = {"ipaddr": "10.1.0.5", "netmask": "255.255.255.0 255.0.0.0", "ip6addr": "fd00:1::5/64"}
    for kind in ("interface", "alias"):
        found = route_guard.touched_networks([Touched("x", None, State(kind, options))])
        assert found == _nets("10.1.0.0/24", "fd00:1::/64")
    assert route_guard.touched_networks([Touched("x", None, State("route", options))]) == []


def test_a_route_is_read_with_the_options_its_type_has():
    def read(kind, options):
        return route_guard.touched_routes([Touched("r", None, State(kind, options))])

    assert read("route", {"target": ["10.0.0.0"], "netmask": "255.0.0.0"}) == [
        RouteSection("r", "route", None, "255.0.0.0")]
    assert read("route6", {"target": "fd00::/64", "netmask": "255.0.0.0"}) == [
        RouteSection("r", "route6", "fd00::/64", None)]


@pytest.mark.parametrize("kind, options", [
    (None, PEER),
    ("interface", PEER),
    ("wireguard_wg0", {"route_allowed_ips": "1"}),
    ("wireguard_wg0", {"route_allowed_ips": "1", "allowed_ips": ""}),
])
def test_a_section_that_makes_no_route_is_no_peer(kind, options):
    assert _peer(kind, options) is None


@pytest.mark.parametrize("options", [
    {**PEER, "route_allowed_ips": "0 1"},
    {**PEER, "route_allowed_ips": ["0", "1"]},
    {**PEER, "disabled": ["1"]},
])
def test_a_switch_that_could_be_read_as_on_makes_routes(options):
    assert _peer(options=options) is not None


def test_a_peer_naming_only_what_changes_no_route_is_unchanged():
    facts = {"before_type": "wireguard_wg0", "alone": True,
             "named": frozenset({"persistent_keepalive", "description"})}
    assert _peer(**facts).ranges_unchanged is True
    assert _peer(**{**facts, "before_type": "wireguard_wg1"}).ranges_unchanged is False


def test_a_peer_that_had_another_type_is_not_unchanged():
    def read(before):
        touched = Touched("p0", State(before, PEER), State("wireguard_wg0", PEER), frozenset(), True)
        return route_guard.touched_peers([touched])[0].ranges_unchanged

    assert read("wireguard_wg0") is True
    assert read("wireguard_wg1") is False


@pytest.mark.parametrize("diff", [
    "-network.bad name='x'",
    "network.bad name='x'",
    "-+network.m0",          # two marks: the second is taken off before the name is read
])
def test_a_network_line_that_cannot_be_parsed_is_unreadable(diff):
    assert route_guard.unreadable_network_change(diff) is True


@pytest.mark.parametrize("diff", [
    "\n\n",
    "firewall.bad name='x'",
    "networkx",
    "@network.m0=''a-b''",
])
def test_a_line_that_hides_no_network_change_is_readable(diff):
    assert route_guard.unreadable_network_change(diff) is False


def test_an_option_takes_fewer_names_than_a_section():
    assert route_guard.unreadable_network_change("@network.m0.foo=a-b") is True
    assert route_guard.unreadable_network_change("@network.m0=a-b") is False


def _dump(**entry):
    return {"interface": [entry]}


@pytest.mark.parametrize("dump", [
    {"interface": 5},
    _dump(**{"ipv4-address": {}}),
    _dump(**{"ipv4-address": ""}),
    _dump(**{"ipv4-address": [{"address": "10.0.0.1", "mask": "0024"}]}),
])
def test_connected_networks_refuses_these_too(dump):
    with pytest.raises(RouteGuardError) as raised:
        route_guard.connected_networks(dump)
    assert str(raised.value) == route_guard.ROUTE_CONNECTED_UNREADABLE


def test_connected_networks_takes_a_three_digit_mask_and_an_interface_with_no_name():
    dump = _dump(**{"ipv6-address": [{"address": "fd00::1", "mask": "128"}]})
    assert route_guard.connected_networks(dump) == _nets("fd00::1/128")


def test_a_local_address_is_read_only_on_a_prefix_assignment():
    dump = _dump(**{"ipv4-address": [{"address": "10.0.0.1", "mask": 24, "local-address": "x"}]})
    assert route_guard.connected_networks(dump) == _nets("10.0.0.0/24")


def test_a_line_that_only_starts_like_hello_is_not_the_hello():
    text = "helloworld from=192.0.2.9\n" + HELLO.format(from_addr="192.0.2.5")
    assert route_guard.controller_from_hello(text) == _ip("192.0.2.5")


def _fake_network(monkeypatch, sockname, info=None):
    """Sockets that answer ``sockname``; returns what was done with them.

    ``getaddrinfo`` takes its arguments any way the real one does and answers the
    socket kind asked for, TCP first when none is asked for, like the real one.
    """
    seen = []

    class FakeSocket:
        def __init__(self, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
            seen.append(("socket", family, type))

        def connect(self, addr):
            seen.append(("connect", addr))

        def getsockname(self):
            return (sockname, 4000)

        def close(self):
            seen.append(("close",))

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if info is not None:
            return info
        kinds = [type] if type else [socket.SOCK_STREAM, socket.SOCK_DGRAM]
        return [(socket.AF_INET, kind, 0, "", ("192.0.2.1", 0)) for kind in kinds] + [
            (socket.AF_INET6, kind, 0, "", ("2001:db8::1", 0, 0, 0)) for kind in kinds]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "socket", FakeSocket)
    return seen


def test_local_address_toward_uses_a_datagram_socket_to_the_first_address(monkeypatch):
    """Connecting a datagram socket sends no packet; a TCP one would call the router."""
    seen = _fake_network(monkeypatch, "198.51.100.7")
    route_guard.local_address_toward("router.test")
    assert seen == [("socket", socket.AF_INET, socket.SOCK_DGRAM), ("connect", ("192.0.2.1", 9)), ("close",)]


@pytest.mark.parametrize("sockname, want", [
    ("2001:db8::7", "2001:db8::7"),
    ("fe80::7%eth0", "fe80::7"),
    ("::ffff:192.0.2.5", "192.0.2.5"),
])
def test_local_address_toward_reads_an_ipv6_name(monkeypatch, sockname, want):
    _fake_network(monkeypatch, sockname)
    assert route_guard.local_address_toward("router.test") == _ip(want)


@pytest.mark.parametrize("sockname, info", [("not-an-address", None), ("192.0.2.5", [])])
def test_local_address_toward_refuses_an_answer_it_cannot_use(monkeypatch, sockname, info):
    _fake_network(monkeypatch, sockname, info)
    with pytest.raises(RouteGuardError) as raised:
        route_guard.local_address_toward("router.test")
    assert str(raised.value) == route_guard.ROUTE_CONTROLLER_UNREADABLE


# ---- check_peers ---------------------------------------------------------------

TUNNEL = {"interface": [
    {"interface": "wg0", "ipv4-address": [{"address": "10.8.0.1", "mask": 24}]},
    {"interface": "wan", "ipv4-address": [{"address": "203.0.113.2", "mask": 24}]},
]}


def _peers(allowed, controller, staged=()):
    peer = route_guard.PeerRoutes("p0", "wg0", (allowed,))
    route_guard.check_peers([peer], TUNNEL, _nets(*staged), _ip(controller))


def _peer_refused(*args, **kw):
    with pytest.raises(RouteGuardError) as raised:
        _peers(*args, **kw)
    return str(raised.value)


def test_a_peer_range_holding_the_controller_is_refused():
    assert _peer_refused("10.0.0.1/8", "10.1.2.3") == route_guard.PEER_CONTROLLER.format(
        section="p0", target="10.0.0.0/8", controller="10.1.2.3")


@pytest.mark.parametrize("controller, staged", [
    ("10.8.0.5", ()),                  # carried by the tunnel's own network
    ("10.5.0.5", ("10.5.0.0/24",)),    # carried by a network the plan adds
])
def test_a_more_specific_network_keeps_the_controller_through_a_peer_range(controller, staged):
    _peers("10.0.0.0/8", controller, staged)


def test_a_peer_range_in_link_local_is_refused():
    assert _peer_refused("fe80::/64", "198.51.100.7") == route_guard.PEER_LINK_LOCAL.format(
        section="p0", target="fe80::/64")


# ---- which of several ----------------------------------------------------------

# two tunnels whose names start alike, and link-local on the first
TWO_TUNNELS = {"interface": [
    {"interface": "wg0", "ipv4-address": [{"address": "10.8.0.1", "mask": 24}],
     "ipv6-address": [{"address": "fe80::1", "mask": 64}]},
    {"interface": "wg01", "ipv4-address": [{"address": "10.9.0.1", "mask": 24}]},
    {"interface": "wan", "ipv4-address": [{"address": "203.0.113.2", "mask": 24}]},
]}


def _pr(*allowed, tunnel="wg0", section="p0", unchanged=False):
    return route_guard.PeerRoutes(section, tunnel, allowed, unchanged)


def _peers_refused(peers, controller="198.51.100.7", staged=()):
    with pytest.raises(RouteGuardError) as raised:
        route_guard.check_peers(peers, TWO_TUNNELS, _nets(*staged), _ip(controller))
    return str(raised.value)


def _connected_text(section, target, connected):
    return route_guard.PEER_CONNECTED.format(section=section, target=target, connected=connected)


def test_every_peer_is_judged():
    peers = [_pr("172.16.0.0/24"), _pr("203.0.113.0/24", section="p1")]
    assert _peers_refused(peers) == _connected_text("p1", "203.0.113.0/24", "203.0.113.0/24")


@pytest.mark.parametrize("tunnel, target", [("wg0", "10.9.0.0/24"), ("wg01", "10.8.0.0/24")])
def test_a_tunnel_whose_name_starts_like_another_is_another_tunnel(tunnel, target):
    assert _peers_refused([_pr(target, tunnel=tunnel)]) == _connected_text("p0", target, target)


def test_each_peer_is_judged_against_its_own_tunnel():
    peers = [_pr("10.8.0.0/24"), _pr("10.8.0.0/24", tunnel="wg01", section="p1")]
    assert _peers_refused(peers) == _connected_text("p1", "10.8.0.0/24", "10.8.0.0/24")


def test_a_range_of_the_tunnel_does_not_end_the_check_of_the_ranges_after_it():
    assert _peers_refused([_pr("10.8.0.0/24", "203.0.113.0/24")]) == _connected_text(
        "p0", "203.0.113.0/24", "203.0.113.0/24")


def test_a_skipped_range_does_not_end_the_check_of_the_ranges_after_it():
    peer = _pr("198.51.100.0/24", "203.0.113.0/24", unchanged=True)
    assert _peers_refused([peer]) == _connected_text("p0", "203.0.113.0/24", "203.0.113.0/24")


def test_one_unchanged_peer_does_not_excuse_the_next():
    peers = [_pr("172.16.0.0/24", unchanged=True), _pr("198.51.100.0/24", section="p1")]
    assert _peers_refused(peers) == route_guard.PEER_CONTROLLER.format(
        section="p1", target="198.51.100.0/24", controller="198.51.100.7")


def test_every_network_the_plan_adds_counts_for_a_peer():
    text = _peers_refused([_pr("192.168.50.0/24")], staged=("172.16.0.0/24", "192.168.50.0/24"))
    assert text == _connected_text("p0", "192.168.50.0/24", "192.168.50.0/24")


def test_link_local_on_the_tunnel_does_not_allow_a_link_local_range():
    assert _peers_refused([_pr("fe80::2/128")]) == route_guard.PEER_LINK_LOCAL.format(
        section="p0", target="fe80::2/128")


@pytest.mark.parametrize("disabled", ["ON", "On ", " 1", "10", "onward", "yesno"])
def test_only_the_exact_text_turns_a_peer_off(disabled):
    assert _peer(options={**PEER, "disabled": disabled}) is not None


def test_an_option_that_starts_like_a_harmless_one_is_not_harmless():
    peer = _peer(before_type="wireguard_wg0", alone=True, named=frozenset({"persistent_keepalive_x"}))
    assert peer.ranges_unchanged is False


def test_every_interface_and_every_address_of_it_counts():
    first = State("interface", {"ipaddr": ["10.1.0.5", "10.2.0.5"], "netmask": "255.255.255.0",
                                "ip6addr": ["fd00:1::5/64", "fd00:2::5/64"]})
    second = State("alias", {"ipaddr": "10.3.0.5/24"})
    found = route_guard.touched_networks([Touched("a", None, first), Touched("b", None, second)])
    assert found == _nets("10.1.0.0/24", "10.2.0.0/24", "fd00:1::/64", "fd00:2::/64", "10.3.0.0/24")


@pytest.mark.parametrize("kind", ["interfaces", "aliases"])
def test_a_type_that_only_starts_like_interface_gives_no_network(kind):
    assert route_guard.touched_networks([Touched("x", None, State(kind, {"ipaddr": "10.1.0.5/24"}))]) == []


@pytest.mark.parametrize("first", [
    "@network.m0=m1",                  # a rename that reads fine
    "network.side.note='x'",           # a line that is no rename
    "firewall.bad name='x'",           # an unreadable line of another config
])
@pytest.mark.parametrize("later", ["@network.m2='<masked>'", "network.bad name='x'"])
def test_no_earlier_line_decides_for_a_later_one(first, later):
    assert route_guard.unreadable_network_change(f"{first}\n{later}\n") is True


def test_a_field_that_only_ends_in_from_is_not_the_from_field():
    text = HELLO.format(from_addr="192.0.2.5").rstrip("\n") + " seenfrom=192.0.2.9\n"
    assert route_guard.controller_from_hello(text) == _ip("192.0.2.5")
