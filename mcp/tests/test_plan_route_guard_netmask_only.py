"""A plan whose diff sets only an interface's netmask is judged by the address the router holds.

``_staged_interface_networks`` reads ``ipaddr``, ``netmask`` and ``ip6addr``
from the diff and, for an option the diff does not set, from the router
(``uci get``).  A diff that sets only ``netmask`` therefore combines the
staged mask with the committed address: a real committed address gives the
interface a network the route check refuses a route over, an absent one
(``uci get`` exit 1, empty) gives it no network at all, and a committed read
that fails refuses the plan.

Installed mode goes through ``newton_plan_change`` with the stage, the reads
and the abort replaced by the fake of ``test_plan_route_guard``; nothing here
reaches a router.
"""

from __future__ import annotations

from test_plan_route_guard import (
    SID,
    _connected_text,
    _plan,
    _records,
    _refusal,
    lab,
    route_guard,
)

NETMASK = "255.255.255.0"

# The router's live addresses: the lan network Newton reaches it on, and
# nothing in 198.51.100.0/24 or 192.168.50.0/24, so every refusal below comes
# from the interface the plan touches and not from the dump.
DUMP = {
    "interface": [
        {
            "interface": "lan",
            "ipv4-address": [{"address": "192.0.2.11", "mask": 24}],
            "ipv6-address": [],
            "ipv6-prefix-assignment": [],
        }
    ]
}

CONTROLLER = "192.0.2.5"
SECTIONS = ["SECTION network lan interface lan"]


def _netmask_only(target: str) -> tuple[str, list[str]]:
    """The batch that sets only ``network.lan.netmask`` beside a new route over ``target``."""
    batch = (
        f"set network.lan.netmask='{NETMASK}'\n"
        "set network.m0=route\n"
        f"set network.m0.target='{target}'\n"
        "set network.m0.gateway='192.0.2.9'\n"
    )
    diff = [
        f"network.lan.netmask='{NETMASK}'",
        "network.m0='route'",
        f"network.m0.target='{target}'",
        "network.m0.gateway='192.0.2.9'",
    ]
    return batch, diff


def test_a_netmask_only_change_over_an_absent_committed_address_plans(lab):
    """The diff sets only the netmask and the router holds no ipaddr for lan: the interface
    gets no network from the change, the route beside it is not over a connected network,
    and the plan is written."""
    lab.dump = DUMP
    lab.from_addr = CONTROLLER
    batch, diff = _netmask_only("198.51.100.0/24")
    result = _plan(lab, batch, diff, SECTIONS)
    assert "error" not in result, result
    assert result["session_id"] == SID
    assert lab.reads == [
        "ubus call system board",
        "ubus call network.interface dump",
        "uci get network.lan.ipaddr",
        "uci get network.lan.ip6addr",
    ]
    assert lab.hellos == 1
    assert lab.aborts == []
    assert len(_records(lab)) == 1


def test_a_netmask_only_change_whose_committed_address_cannot_be_read_refuses(lab):
    """The diff sets only the netmask and the read of the committed ipaddr fails (not uci's
    own exit 1 for an option the router does not hold): the plan is refused, because Newton
    cannot tell which network the interface will hold."""
    lab.dump = DUMP
    lab.from_addr = CONTROLLER
    lab.uci_exit = 2
    batch, diff = _netmask_only("198.51.100.0/24")
    result = _plan(lab, batch, diff, SECTIONS)
    assert _refusal(result) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert [c for c in lab.reads if c.startswith("uci get ")] == ["uci get network.lan.ipaddr"]
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_netmask_only_change_over_the_committed_address_network_is_refused(lab):
    """The diff sets only the netmask and the router holds 192.168.50.1 for lan: the staged
    mask combines with the address read from the router, so a route over 192.168.50.0/24 is
    a route over a network the plan gives that interface, and it is refused."""
    lab.dump = DUMP
    lab.from_addr = CONTROLLER
    lab.uci["network.lan.ipaddr"] = "192.168.50.1"
    batch, diff = _netmask_only("192.168.50.0/24")
    result = _plan(lab, batch, diff, SECTIONS)
    assert _refusal(result) == _connected_text("m0", "192.168.50.0/24", "192.168.50.0/24")
    assert "uci get network.lan.ipaddr" in lab.reads
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_netmask_only_change_over_an_absent_committed_address_plans_the_route_over_it(lab):
    """The diff sets only the netmask and the router holds no ipaddr for lan, while the
    route beside it is over the network that address would have given the interface: with no
    address there is no network from that interface, and the plan is written."""
    lab.dump = DUMP
    lab.from_addr = CONTROLLER
    batch, diff = _netmask_only("192.168.50.0/24")
    result = _plan(lab, batch, diff, SECTIONS)
    assert "error" not in result, result
    assert result["session_id"] == SID
    assert "uci get network.lan.ipaddr" in lab.reads
    assert lab.aborts == []
    assert len(_records(lab)) == 1
