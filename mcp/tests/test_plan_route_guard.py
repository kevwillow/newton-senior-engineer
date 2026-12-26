"""A plan that touches a static route is refused when the route would cut the router off.

Installed mode goes through ``newton_plan_change`` with the stage, the
reads and the abort replaced; no-install mode goes through
``noinstall_flow.plan`` over the fake router.  Nothing here reaches a
router.
"""

from __future__ import annotations

import importlib
import ipaddress
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from exhelp import explained

import newton_mcp.server as server
from newton_mcp.openwrt import noinstall_flow
from newton_mcp.server import NewtonError

import noinstall_fakes
import release_answers
from noinstall_fakes import FakeRouter
from test_noinstall_flow import _answers, _explanation_for, _state, DHCP, RESERVATION
from test_owner_flow import FakeService, _device



class _Lazy:
    """The route guard module, imported when a test first uses it.

    A test that never names the guard (a plan without a route) must not
    depend on the module being importable.
    """

    def __getattr__(self, name: str) -> Any:
        return getattr(importlib.import_module("newton_mcp.route_guard"), name)


route_guard = _Lazy()

SID = "fd595e20f2cd6c2b928fe3156f82d5db"

DUMP = {
    "interface": [
        {
            "interface": "lan",
            "ipv4-address": [{"address": "10.109.0.11", "mask": 24}],
            "ipv6-address": [],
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

HELLO = (
    "hello 0123456789abcdef api=1 version=1.3.4 mode=key prog=aa helper=bb "
    "guard=cc init=dd device=lab-r1 profile=lab approval-key=present "
    "guard-state=idle busy=0 caller=newton role=agent door=ssh tty=0 agent=0 "
    "from={from_addr}\n"
)


def _envelope(text: str, exit_code: int = 0) -> dict[str, Any]:
    return {
        "exit_code": exit_code,
        "stdout": {"kind": "untrusted-device-data", "source": "quasar:read", "text": text},
        "stderr": {"kind": "untrusted-device-data", "source": "quasar:read", "text": ""},
        "truncated": False,
    }


def _connected_text(section: str, target: str, connected: str) -> str:
    return route_guard.ROUTE_CONNECTED.format(section=section, target=target, connected=connected)


# ---- installed mode ----------------------------------------------------------


def _plan_output(diff_lines: list[str], section_lines: list[str] | None = None) -> str:
    """The fixture's plan output with its diff block and SECTION lines replaced."""
    text = (Path(__file__).parent / "fixtures" / "plan_output.txt").read_text()
    out: list[str] = []
    in_diff = False
    wrote_sections = False
    for line in text.splitlines():
        if line.startswith("SECTION "):
            if not wrote_sections:
                out.extend(section_lines if section_lines is not None else [line])
                wrote_sections = True
            continue
        if line.startswith("----- diff"):
            out.append(line)
            out.extend(diff_lines)
            in_diff = True
            continue
        if in_diff:
            if line.startswith("-----"):
                in_diff = False
                out.append(line)
            continue
        out.append(line)
    return "\n".join(out) + "\n"


class Lab:
    """The recorded calls and the canned answers of one installed plan."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.reads: list[str] = []
        self.hellos = 0
        self.aborts: list[tuple[str, str]] = []
        self.uci: dict[str, str] = {}
        self.uci_exit: int | None = None
        self.dump: Any = DUMP
        self.dump_exit = 0
        self.from_addr = "10.109.0.5"
        self.abort_error = False
        self.diff_lines: list[str] = []
        self.section_lines: list[str] | None = None


@pytest.fixture
def lab(tmp_path, monkeypatch):
    inventory = tmp_path / "devices-lab.toml"
    inventory.write_text(
        '[devices.quasar]\nplatform = "openwrt"\n'
        'host = "192.0.2.1"\nuser = "root"\nprofile = "lab"\nlab = true\n'
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    state = Lab(tmp_path)

    def run_script(self, *args, **kwargs):
        text = _plan_output(state.diff_lines, state.section_lines)
        return subprocess.CompletedProcess([], 0, text, "")

    def read(self, device_name, command):
        state.reads.append(command)
        if command == "ubus call system board":
            # the release read: the measured answer of a 25.12.5 router
            return _envelope(release_answers.BOARD_TEXT)
        if command == "ubus call network.interface dump":
            text = state.dump if isinstance(state.dump, str) else json.dumps(state.dump)
            return _envelope(text, state.dump_exit)
        if command.startswith("uci get "):
            if state.uci_exit is not None:
                return _envelope("", state.uci_exit)
            path = command[len("uci get "):]
            if path in state.uci:
                return _envelope(state.uci[path] + "\n")
            return _envelope("", 1)
        return _envelope("")

    def read_hello(self, device_name):
        state.hellos += 1
        return _envelope(HELLO.format(from_addr=state.from_addr))

    def abort(self, device_name, session_id):
        state.aborts.append((device_name, session_id))
        if state.abort_error:
            raise NewtonError("the router did not answer")
        return {}

    monkeypatch.setattr(server.NewtonService, "run_script", run_script)
    monkeypatch.setattr(server.NewtonService, "read", read)
    monkeypatch.setattr(server.NewtonService, "read_hello", read_hello)
    monkeypatch.setattr(server.NewtonService, "abort", abort)
    return state


def _plan(lab: Lab, batch: str, diff_lines: list[str], section_lines: list[str] | None = None):
    lab.diff_lines = diff_lines
    lab.section_lines = section_lines
    return server.newton_plan_change("quasar", batch, **explained(batch))


def _records(lab: Lab) -> list[Path]:
    plans = lab.tmp / "state" / "plans"
    return list(plans.glob("*.json")) if plans.exists() else []


def _new_route(options: list[str], section: str = "m0", kind: str = "route"):
    batch = f"set network.{section}={kind}\n" + "".join(
        f"set network.{section}.{line}\n" for line in options
    )
    diff = [f"network.{section}='{kind}'"] + [f"network.{section}.{line}" for line in options]
    return batch, diff


def _refusal(result: dict[str, Any]) -> str:
    assert "error" in result, result
    return result["error"]


def test_a_new_route_equal_to_a_connected_network_is_refused(lab):
    batch, diff = _new_route(["target='10.109.0.0/24'", "gateway='203.0.113.9'", "interface='wan'"])
    result = _plan(lab, batch, diff)
    assert _refusal(result) == _connected_text("m0", "10.109.0.0/24", "10.109.0.0/24")
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_the_target_and_netmask_form_is_refused(lab):
    batch, diff = _new_route(["target='10.109.0.0'", "netmask='255.255.255.0'", "gateway='203.0.113.9'"])
    result = _plan(lab, batch, diff)
    assert _refusal(result) == _connected_text("m0", "10.109.0.0/24", "10.109.0.0/24")
    assert lab.aborts == [("quasar", SID)]


def test_a_host_route_to_the_controller_on_the_lan_is_refused_as_a_connected_route(lab):
    batch, diff = _new_route(["target='10.109.0.5/32'", "gateway='203.0.113.9'"])
    result = _plan(lab, batch, diff)
    assert _refusal(result) == _connected_text("m0", "10.109.0.5/32", "10.109.0.0/24")
    assert lab.aborts == [("quasar", SID)]


def test_a_route_over_the_controller_is_refused_unless_it_is_the_default_route(lab):
    lab.from_addr = "198.51.100.7"
    batch, diff = _new_route(["target='198.51.100.0/24'", "gateway='203.0.113.9'", "interface='wan'"])
    result = _plan(lab, batch, diff)
    assert _refusal(result) == route_guard.ROUTE_CONTROLLER.format(
        section="m0", target="198.51.100.0/24", controller="198.51.100.7"
    )
    assert lab.aborts == [("quasar", SID)]
    lab.aborts.clear()
    batch, diff = _new_route(["target='0.0.0.0/0'", "gateway='203.0.113.9'", "interface='wan'"])
    result = _plan(lab, batch, diff)
    assert result["session_id"] == SID
    assert lab.aborts == []


def test_an_existing_route_whose_committed_target_is_connected_is_refused(lab):
    lab.uci["network.cfg0a1b2c.target"] = "10.109.0.0/24"
    batch = "set network.cfg0a1b2c.gateway='203.0.113.9'\n"
    result = _plan(
        lab,
        batch,
        ["network.cfg0a1b2c.gateway='203.0.113.9'"],
        ["SECTION network cfg0a1b2c route -"],
    )
    assert _refusal(result) == _connected_text("cfg0a1b2c", "10.109.0.0/24", "10.109.0.0/24")
    assert "uci get network.cfg0a1b2c.target" in lab.reads
    assert lab.aborts == [("quasar", SID)]


def test_a_deleted_route_is_judged_by_its_committed_target(lab):
    lab.uci["network.cfg0a1b2c.target"] = "10.109.0.0"
    lab.uci["network.cfg0a1b2c.netmask"] = "255.255.255.0"
    batch = "delete network.cfg0a1b2c\n"
    result = _plan(lab, batch, ["-network.cfg0a1b2c"], ["SECTION network cfg0a1b2c route -"])
    assert _refusal(result) == _connected_text("cfg0a1b2c", "10.109.0.0/24", "10.109.0.0/24")
    assert "uci get network.cfg0a1b2c.netmask" in lab.reads


def test_a_route6_over_a_connected_prefix_or_link_local_is_refused(lab):
    batch, diff = _new_route(["target='fd36:f531:d0df::/60'", "gateway='fd36:f531:d0df::9'"], "m6", "route6")
    assert _refusal(_plan(lab, batch, diff)) == _connected_text(
        "m6", "fd36:f531:d0df::/60", "fd36:f531:d0df::/60"
    )
    batch, diff = _new_route(["target='fe80::/64'", "gateway='fe80::9'"], "m6", "route6")
    assert _refusal(_plan(lab, batch, diff)) == route_guard.ROUTE_LINK_LOCAL.format(
        section="m6", target="fe80::/64"
    )


def test_a_failed_read_or_hello_refuses_and_aborts(lab):
    batch, diff = _new_route(["target='172.16.5.0/24'", "gateway='203.0.113.9'"])
    lab.dump_exit = 1
    assert _refusal(_plan(lab, batch, diff)) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert lab.aborts == [("quasar", SID)]
    lab.dump_exit = 0
    lab.dump = "this is not json"
    lab.aborts.clear()
    assert _refusal(_plan(lab, batch, diff)) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert lab.aborts == [("quasar", SID)]
    lab.dump = DUMP
    lab.aborts.clear()
    lab.from_addr = "-"
    assert _refusal(_plan(lab, batch, diff)) == route_guard.ROUTE_CONTROLLER_UNREADABLE
    assert lab.aborts == [("quasar", SID)]


def test_a_refusal_is_raised_even_when_the_abort_fails(lab):
    lab.abort_error = True
    batch, diff = _new_route(["target='10.109.0.0/24'", "gateway='203.0.113.9'"])
    assert _refusal(_plan(lab, batch, diff)) == _connected_text("m0", "10.109.0.0/24", "10.109.0.0/24")
    assert lab.aborts == [("quasar", SID)]


def test_a_refusal_is_raised_even_when_the_abort_fails_in_an_unexpected_way(lab, monkeypatch):
    def broken_abort(self, device_name, session_id):
        raise RuntimeError("not a NewtonError")

    monkeypatch.setattr(server.NewtonService, "abort", broken_abort)
    batch, diff = _new_route(["target='10.109.0.0/24'", "gateway='203.0.113.9'"])
    assert _refusal(_plan(lab, batch, diff)) == _connected_text("m0", "10.109.0.0/24", "10.109.0.0/24")


def test_a_committed_read_that_fails_refuses(lab):
    lab.uci_exit = 124
    batch = "set network.cfg0a1b2c.gateway='203.0.113.9'\n"
    result = _plan(
        lab,
        batch,
        ["network.cfg0a1b2c.gateway='203.0.113.9'"],
        ["SECTION network cfg0a1b2c route -"],
    )
    assert _refusal(result) == route_guard.ROUTE_TARGET_UNREADABLE.format(
        section="cfg0a1b2c", family="IPv4"
    )
    assert lab.aborts == [("quasar", SID)]


def test_a_type_less_group_that_sets_a_connected_target_is_refused(lab):
    batch = "set network.mystery.target='10.109.0.0/24'\n"
    result = _plan(
        lab,
        batch,
        ["network.mystery.target='10.109.0.0/24'"],
        ["SECTION network mystery - -"],
    )
    assert _refusal(result) == _connected_text("mystery", "10.109.0.0/24", "10.109.0.0/24")


def test_an_unrelated_route_is_planned_after_exactly_the_dump_and_the_hello(lab):
    batch, diff = _new_route(["target='172.16.5.0/24'", "gateway='203.0.113.9'", "interface='wan'"])
    result = _plan(lab, batch, diff)
    assert result["session_id"] == SID
    # the release read comes first, then the route facts
    assert lab.reads == [
        "ubus call system board",
        "ubus call network.interface dump",
    ]
    assert lab.hellos == 1
    assert lab.aborts == []
    assert len(_records(lab)) == 1


def test_a_plan_without_a_route_makes_no_new_device_contact(lab):
    batch = "set dhcp.skilltest=host\n"
    text = (Path(__file__).parent / "fixtures" / "plan_output.txt").read_text()
    diff = text.split("----- diff -----\n")[1].split("----------------")[0].splitlines()
    result = _plan(lab, batch, diff, ["SECTION dhcp skilltest host-reservation skilltest"])
    assert result["session_id"] == SID
    # the release read and nothing else: a plan without a route touches
    # no route fact of the router
    assert lab.reads == ["ubus call system board"]
    assert lab.hellos == 0


# ---- no-install mode ---------------------------------------------------------

ROUTE_SECTION = {
    ".anonymous": True,
    ".index": 0,
    ".name": "cfg0a1b2c",
    ".type": "route",
    "target": "172.16.5.0",
    "netmask": "255.255.255.0",
    "gateway": "203.0.113.9",
    "interface": "wan",
}
LAN_SECTION = {
    ".anonymous": False,
    ".index": 1,
    ".name": "lan",
    ".type": "interface",
    "proto": "static",
    "ipaddr": "10.109.0.11",
    "netmask": "255.255.255.0",
}


def _ni_plan(
    tmp_path,
    monkeypatch,
    batch,
    *,
    route=None,
    dump=None,
    controller="198.51.100.7",
    extra=None,
    device=None,
    lookups=None,
):
    section = dict(ROUTE_SECTION if route is None else route)
    network = {"lan": LAN_SECTION, "cfg0a1b2c": section, **(extra or {})}
    answers = _answers({"network": network, "dhcp": DHCP})
    answers[("network.interface", "dump")] = DUMP if dump is None else dump
    router = FakeRouter(answers)
    state = _state(tmp_path)
    service = FakeService(state, {"lab-r1": _device(tmp_path) if device is None else device})

    def local_address_toward(host: str):
        if lookups is not None:
            lookups.append(host)
        return ipaddress.ip_address(controller)

    try:
        monkeypatch.setattr(
            importlib.import_module("newton_mcp.route_guard"),
            "local_address_toward",
            local_address_toward,
        )
    except ImportError:
        pass
    try:
        result = noinstall_flow.plan(
            service,
            "lab-r1",
            batch,
            180,
            explanation=_explanation_for(batch),
            owner_confirmed_in_chat=True,
            client_factory=noinstall_fakes.factory(router),
        )
    except NewtonError as exc:
        return exc, router, state
    return result, router, state


def _writes(router: FakeRouter) -> list[Any]:
    reads = {("uci", "get"), ("file", "list"), ("system", "board"), ("network.interface", "dump")}
    return [call for call in router.calls if (call[1], call[2]) not in reads]


def _nothing_kept(state: Path) -> None:
    kept = [p.name for p in state.rglob("*") if p.is_file() and p.name != "redact.key"]
    assert kept == []


def test_noinstall_a_new_connected_route_is_refused_before_any_record(tmp_path, monkeypatch):
    batch = "set network.m0=route\nset network.m0.target='10.109.0.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    result, router, state = _ni_plan(tmp_path, monkeypatch, batch)
    assert isinstance(result, NewtonError)
    assert str(result) == _connected_text("m0", "10.109.0.0/24", "10.109.0.0/24")
    assert _writes(router) == []
    _nothing_kept(state)


def test_noinstall_an_existing_route_with_a_connected_committed_target_is_refused(tmp_path, monkeypatch):
    route = dict(ROUTE_SECTION, target="10.109.0.0")
    batch = "set network.cfg0a1b2c.gateway='203.0.113.10'\n"
    result, _router, state = _ni_plan(tmp_path, monkeypatch, batch, route=route)
    assert isinstance(result, NewtonError)
    assert str(result) == _connected_text("cfg0a1b2c", "10.109.0.0/24", "10.109.0.0/24")
    _nothing_kept(state)


def test_noinstall_a_route_over_the_controller_is_refused(tmp_path, monkeypatch):
    batch = "set network.m0=route\nset network.m0.target='198.51.100.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    result, _router, _state_dir = _ni_plan(tmp_path, monkeypatch, batch)
    assert isinstance(result, NewtonError)
    assert str(result) == route_guard.ROUTE_CONTROLLER.format(
        section="m0", target="198.51.100.0/24", controller="198.51.100.7"
    )


def test_noinstall_an_unreadable_dump_refuses(tmp_path, monkeypatch):
    batch = "set network.m0=route\nset network.m0.target='172.16.6.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    result, router, _state_dir = _ni_plan(tmp_path, monkeypatch, batch, dump=4)
    assert isinstance(result, NewtonError)
    assert str(result) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert _writes(router) == []


def test_noinstall_an_unrelated_route_plans_as_before(tmp_path, monkeypatch):
    batch = "set network.m0=route\nset network.m0.target='172.16.6.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    result, router, _state_dir = _ni_plan(tmp_path, monkeypatch, batch)
    assert not isinstance(result, NewtonError), result
    assert "mode" in result
    assert len(router.calls_of("network.interface", "dump")) == 1


def test_noinstall_a_batch_without_a_route_makes_no_dump_call(tmp_path, monkeypatch):
    result, router, _state_dir = _ni_plan(tmp_path, monkeypatch, RESERVATION)
    assert not isinstance(result, NewtonError), result
    assert router.calls_of("network.interface", "dump") == []


@pytest.mark.parametrize(
    "https_host, expected",
    [("192.0.2.9", "192.0.2.9"), (None, "192.0.2.1")],
    ids=["https_host-set", "https_host-unset"],
)
def test_noinstall_the_controller_address_is_looked_up_toward_the_https_host(
    tmp_path, monkeypatch, https_host, expected
):
    batch = "set network.m0=route\nset network.m0.target='172.16.6.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    lookups: list[str] = []
    device = _device(tmp_path, host="192.0.2.1", https_host=https_host)
    result, _router, _state_dir = _ni_plan(tmp_path, monkeypatch, batch, device=device, lookups=lookups)
    assert not isinstance(result, NewtonError), result
    assert lookups == [expected]


UNRELATED_ROUTE = (
    "set network.m0=route\nset network.m0.target='172.16.6.0/24'\n"
    "set network.m0.gateway='203.0.113.9'\n"
)


def test_noinstall_a_route_from_off_the_routers_networks_carries_the_route_note(
    tmp_path, monkeypatch
):
    """Phase 3 D1b (ruled 2026-12-15): this machine's address is on none of
    the router's networks, so NAT or a VPN may hide the address the router
    sees: the plan warns and names the rollback window, and still plans."""
    result, _router, _state_dir = _ni_plan(tmp_path, monkeypatch, UNRELATED_ROUTE)
    assert not isinstance(result, NewtonError), result
    assert result["route_note"] == noinstall_flow.ROUTE_NOTE.format(
        controller="198.51.100.7", window=180
    )
    assert "198.51.100.7" in result["route_note"] and "180 seconds" in result["route_note"]


@pytest.mark.parametrize("controller", ["10.109.0.50", "203.0.113.77"])
def test_noinstall_a_route_from_a_routers_own_network_has_no_route_note(
    tmp_path, monkeypatch, controller
):
    result, _router, _state_dir = _ni_plan(
        tmp_path, monkeypatch, UNRELATED_ROUTE, controller=controller
    )
    assert not isinstance(result, NewtonError), result
    assert "route_note" not in result


def test_noinstall_a_loopback_controller_gets_the_route_note(tmp_path, monkeypatch):
    """A router reached through a tunnel on this machine (https_host
    127.0.0.1) sees another address: the router's own loopback network does
    not count (cold review F2a)."""
    dump = {"interface": [*DUMP["interface"], {
        "interface": "loopback",
        "ipv4-address": [{"address": "127.0.0.1", "mask": 8}],
    }]}
    result, _router, _state_dir = _ni_plan(
        tmp_path, monkeypatch, UNRELATED_ROUTE, controller="127.0.0.1", dump=dump
    )
    assert not isinstance(result, NewtonError), result
    assert "127.0.0.1" in result["route_note"]


def test_noinstall_a_network_the_plan_adds_does_not_hide_the_route_note(
    tmp_path, monkeypatch
):
    """The note is judged on the networks the router HAS: one the same
    plan gives an interface is not one yet (cold review F2b)."""
    batch = UNRELATED_ROUTE + (
        "set network.lab2=interface\nset network.lab2.proto='static'\n"
        "set network.lab2.device='eth9'\nset network.lab2.ipaddr='198.51.100.1/24'\n"
    )
    result, _router, _state_dir = _ni_plan(tmp_path, monkeypatch, batch)
    assert not isinstance(result, NewtonError), result
    assert "198.51.100.7" in result["route_note"]


def test_noinstall_a_batch_without_a_route_has_no_route_note(tmp_path, monkeypatch):
    result, _router, _state_dir = _ni_plan(tmp_path, monkeypatch, RESERVATION)
    assert not isinstance(result, NewtonError), result
    assert "route_note" not in result


def test_noinstall_a_network_line_newton_cannot_parse_is_refused_before_any_record(
    tmp_path, monkeypatch
):
    """Phase 3 D1a (ruled 2026-12-15): no-install has no unreadable-line step
    of its own because Newton parses the batch itself; a network line it
    cannot parse is refused there, before a write or a record."""
    batch = f"set network.{'a' * 65}=route\nset network.{'a' * 65}.target='10.109.0.0/24'\n"
    result, router, state = _ni_plan(tmp_path, monkeypatch, batch)
    assert isinstance(result, NewtonError)
    assert "the section name fails the UCI grammar" in str(result)
    assert _writes(router) == []
    _nothing_kept(state)


# ---- a change the check cannot parse, and subnets the same plan gives an interface ----

LONG = "a" * 65


def test_a_network_line_the_diff_parser_cannot_read_refuses_the_plan(lab):
    batch = f"set network.{LONG}=route\nset network.{LONG}.target='10.109.0.0/24'\n"
    diff = [f"network.{LONG}='route'", f"network.{LONG}.target='10.109.0.0/24'"]
    result = _plan(lab, batch, diff, [])
    assert _refusal(result) == route_guard.ROUTE_UNREADABLE_CHANGE
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_an_unreadable_line_in_another_config_does_not_refuse(lab):
    batch = "set dhcp.skilltest=host\n"
    text = (Path(__file__).parent / "fixtures" / "plan_output.txt").read_text()
    diff = text.split("----- diff -----\n")[1].split("----------------")[0].splitlines()
    result = _plan(lab, batch, diff, ["SECTION dhcp skilltest host-reservation skilltest"])
    assert result["session_id"] == SID


@pytest.mark.parametrize(
    "lan_lines",
    [
        ["ipaddr='10.50.0.1'", "netmask='255.255.255.0'"],
        ["ipaddr='10.50.0.1/24'"],
    ],
)
def test_a_route_over_the_subnet_the_same_plan_gives_an_interface_is_refused(lab, lan_lines):
    batch = "".join(f"set network.lan.{line}\n" for line in lan_lines)
    batch += "set network.m0=route\nset network.m0.target='10.50.0.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    diff = [f"network.lan.{line}" for line in lan_lines]
    diff += ["network.m0='route'", "network.m0.target='10.50.0.0/24'", "network.m0.gateway='203.0.113.9'"]
    result = _plan(lab, batch, diff, ["SECTION network lan interface lan"])
    assert _refusal(result) == _connected_text("m0", "10.50.0.0/24", "10.50.0.0/24")
    assert lab.aborts == [("quasar", SID)]


def test_a_new_netmask_over_the_committed_address_counts_as_connected(lab):
    lab.uci["network.lan.ipaddr"] = "10.50.0.1"
    batch = "set network.lan.netmask='255.255.255.0'\n"
    batch += "set network.m0=route\nset network.m0.target='10.50.0.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    diff = ["network.lan.netmask='255.255.255.0'", "network.m0='route'",
            "network.m0.target='10.50.0.0/24'", "network.m0.gateway='203.0.113.9'"]
    result = _plan(lab, batch, diff, ["SECTION network lan interface lan"])
    assert _refusal(result) == _connected_text("m0", "10.50.0.0/24", "10.50.0.0/24")


def test_a_committed_interface_address_that_cannot_be_read_refuses(lab):
    lab.uci_exit = 2
    batch = "set network.lan.netmask='255.255.255.0'\n"
    batch += "set network.m0=route\nset network.m0.target='10.50.0.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    diff = ["network.lan.netmask='255.255.255.0'", "network.m0='route'",
            "network.m0.target='10.50.0.0/24'", "network.m0.gateway='203.0.113.9'"]
    result = _plan(lab, batch, diff, ["SECTION network lan interface lan"])
    assert _refusal(result) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert [c for c in lab.reads if c.startswith("uci get ")] == ["uci get network.lan.ipaddr"]
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_an_address_option_renamed_into_place_refuses_the_plan(lab):
    batch = (
        "rename network.iot.foo=ipaddr\n"
        "set network.m0=route\nset network.m0.target='10.50.0.0/24'\n"
        "set network.m0.gateway='203.0.113.9'\n"
    )
    diff = [
        "@network.iot.foo=ipaddr",
        "network.m0='route'",
        "network.m0.target='10.50.0.0/24'",
        "network.m0.gateway='203.0.113.9'",
    ]
    result = _plan(lab, batch, diff, ["SECTION network iot interface iot"])
    assert _refusal(result) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_an_address_option_renamed_into_place_before_another_address_refuses_the_plan(lab):
    batch = (
        "rename network.iot.foo=ipaddr\n"
        "add_list network.iot.ipaddr='10.60.0.1/24'\n"
        "set network.m0=route\nset network.m0.target='10.50.0.0/24'\n"
        "set network.m0.gateway='203.0.113.9'\n"
    )
    diff = [
        "@network.iot.foo=ipaddr",
        "network.iot.ipaddr+='10.60.0.1/24'",
        "network.m0='route'",
        "network.m0.target='10.50.0.0/24'",
        "network.m0.gateway='203.0.113.9'",
    ]
    result = _plan(lab, batch, diff, ["SECTION network iot interface iot"])
    assert _refusal(result) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_rename_whose_destination_the_masker_hid_refuses_the_plan(lab):
    lab.uci["network.m0.target"] = "172.16.5.0/24"
    source = "psk"  # kept out of the literal, which the release scrub would read as a credential
    batch = (
        f"rename network.m0.{source}=target\n"
        "set network.m0.gateway='203.0.113.9'\n"
        "set network.m0.interface='wan'\n"
    )
    diff = [
        "@network.m0.psk='<masked>'",
        "network.m0.gateway='203.0.113.9'",
        "network.m0.interface='wan'",
    ]
    result = _plan(lab, batch, diff, ["SECTION network m0 route m0"])
    assert _refusal(result) == route_guard.ROUTE_UNREADABLE_CHANGE
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_an_address_option_rename_the_masker_hid_refuses_the_plan(lab):
    batch = (
        "rename network.iot.wifi_key=ipaddr\n"
        "set network.m0=route\nset network.m0.target='10.50.0.0/24'\n"
        "set network.m0.gateway='203.0.113.9'\n"
    )
    diff = [
        "@network.iot.wifi_key='<masked>'",
        "network.m0='route'",
        "network.m0.target='10.50.0.0/24'",
        "network.m0.gateway='203.0.113.9'",
    ]
    result = _plan(lab, batch, diff, ["SECTION network iot interface iot"])
    assert _refusal(result) == route_guard.ROUTE_UNREADABLE_CHANGE
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_supernet_a_more_specific_connected_network_still_carries_the_controller_through_is_planned(lab):
    batch, diff = _new_route(["target='10.0.0.0/8'", "gateway='203.0.113.9'", "interface='wan'"])
    result = _plan(lab, batch, diff)
    assert result["session_id"] == SID
    assert lab.aborts == []


def test_a_route_beside_an_unrelated_interface_change_still_plans(lab):
    batch = "set network.lan.ipaddr='10.50.0.1/24'\n"
    batch += "set network.m0=route\nset network.m0.target='172.16.5.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    diff = ["network.lan.ipaddr='10.50.0.1/24'", "network.m0='route'",
            "network.m0.target='172.16.5.0/24'", "network.m0.gateway='203.0.113.9'"]
    result = _plan(lab, batch, diff, ["SECTION network lan interface lan"])
    assert result["session_id"] == SID


def test_noinstall_a_route_over_the_subnet_the_same_batch_gives_an_interface_is_refused(tmp_path, monkeypatch):
    batch = (
        "set network.iot.ipaddr='10.50.0.1'\nset network.iot.netmask='255.255.255.0'\n"
        "set network.m0=route\nset network.m0.target='10.50.0.0/24'\nset network.m0.gateway='203.0.113.9'\n"
    )
    iot = {".anonymous": False, ".index": 2, ".name": "iot", ".type": "interface",
           "proto": "static", "ipaddr": "172.20.0.1", "netmask": "255.255.255.0"}
    result, router, state = _ni_plan(tmp_path, monkeypatch, batch, extra={"iot": iot})
    assert isinstance(result, NewtonError), result
    assert str(result) == _connected_text("m0", "10.50.0.0/24", "10.50.0.0/24")
    assert _writes(router) == []


def test_noinstall_a_section_name_over_the_length_cap_never_plans(tmp_path, monkeypatch):
    batch = f"set network.{LONG}=route\nset network.{LONG}.target='10.109.0.0/24'\nset network.{LONG}.gateway='203.0.113.9'\n"
    result, router, state = _ni_plan(tmp_path, monkeypatch, batch)
    assert isinstance(result, NewtonError), result
    assert _writes(router) == []


def test_every_fixed_text_ends_with_nothing_planned():
    for name in (
        "ROUTE_CONNECTED",
        "ROUTE_LINK_LOCAL",
        "ROUTE_CONTROLLER",
        "ROUTE_TARGET_UNREADABLE",
        "ROUTE_CONNECTED_UNREADABLE",
        "ROUTE_UNREADABLE_CHANGE",
        "ROUTE_CONTROLLER_UNREADABLE",
    ):
        assert getattr(route_guard, name).endswith("; nothing planned")


# ---- a rename onto an option the section already has ---------------------------
# uci then holds the option twice (measured with uci 74f6277a, committed the way
# rpcd does it), so what the route or the address ends up as is not in the diff.

ONTO_HELD = [
    pytest.param({"network.r1": "route", "network.r1.target": "198.51.100.0/24"},
                 ["network.r1.netmask='0.0.0.0/0'", "@network.r1.netmask='target'", "-network.r1.target"],
                 "SECTION network r1 route r1", id="target"),
    pytest.param({"network.lab": "interface", "network.lab.ipaddr": "172.20.9.1/24"},
                 ["network.lab.netmask='172.20.5.1/24'", "@network.lab.netmask='ipaddr'", "-network.lab.ipaddr",
                  "network.m0='route'", "network.m0.target='172.20.5.0/24'", "network.m0.gateway='203.0.113.9'"],
                 "SECTION network lab interface lab", id="ipaddr"),
]


@pytest.mark.parametrize("uci, diff, fact", ONTO_HELD)
def test_a_rename_onto_a_held_option_is_refused(lab, uci, diff, fact):
    lab.uci.update(uci)
    verbs = {"@": "rename ", "-": "delete "}
    batch = "".join(verbs[d[0]] + d[1:] + "\n" if d[0] in verbs else f"set {d}\n" for d in diff)
    assert _refusal(_plan(lab, batch, diff, [fact])).endswith("; nothing planned")
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []
