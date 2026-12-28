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
import re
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


_ID = re.compile(r"cfg[0-9a-f]{6}")


def _quoted(value: str | list[str]) -> str:
    return " ".join(f"'{v}'" for v in ([value] if isinstance(value, str) else value))


def _show(state: Lab, only: str | None = None) -> str:
    """What ``uci show network`` prints for the sections of ``state``, or the one ``only`` names.

    A section is there when ``state.uci`` holds something of it, or when the
    router gives a type for it and the plan does not make it.  An unnamed one
    prints as @type[n] in the whole config and by its id when asked for by id
    (measured 2026-12-12).
    """
    held: dict[str, dict[str, str | list[str]]] = {}
    types: dict[str, str] = {}
    first: dict[str, str] = {}
    for line in state.diff_lines:
        first.setdefault(line.lstrip("-+@^").split("=")[0], line)
    made = {path for path, line in first.items() if line == f"{path}={line.partition('=')[2]}" and line[0] not in "-+@^"}
    for line in state.section_lines or []:
        _, config, name, kind, _ = line.split()
        if config == "network" and kind != "-":
            types[name] = kind
            if f"network.{name}" not in made:
                held.setdefault(name, {})
    for path, value in state.uci.items():
        _, name, *option = path.split(".")
        section = held.setdefault(name, {})
        if option:
            section[option[0]] = value
        else:
            types[name] = str(value)
    out = []
    counts: dict[str, int] = {}
    for name, options in held.items():
        kind = types[name]
        at = counts[kind] = counts.get(kind, -1) + 1
        if only is not None and name != only:
            continue
        shown = f"@{kind}[{at}]" if only is None and _ID.fullmatch(name) else name
        out.append(f"network.{shown}={kind}")
        out += [f"network.{shown}.{o}={_quoted(v)}" for o, v in options.items()]
    return "\n".join(out) + "\n" if out else ""


class Lab:
    """The recorded calls and the canned answers of one installed plan."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.reads: list[str] = []
        self.hellos = 0
        self.aborts: list[tuple[str, str]] = []
        self.uci: dict[str, str | list[str]] = {}
        self.uci_exit: int | None = None
        self.id_exit: int | None = None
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
        if command == "uci show network":
            if state.uci_exit is not None:
                return _envelope("", state.uci_exit)
            return _envelope(_show(state))
        if command.startswith("uci show network."):
            if state.id_exit is not None:
                return _envelope("", state.id_exit)
            text = _show(state, command[len("uci show network."):])
            if text:
                return _envelope(text)
            missing = _envelope("", 1)
            missing["stderr"]["text"] = "uci: Entry not found\n"
            return missing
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
    assert "uci show network.cfg0a1b2c" in lab.reads
    assert lab.aborts == [("quasar", SID)]


def test_a_deleted_route_is_judged_by_its_committed_target(lab):
    lab.uci["network.cfg0a1b2c.target"] = "10.109.0.0"
    lab.uci["network.cfg0a1b2c.netmask"] = "255.255.255.0"
    batch = "delete network.cfg0a1b2c\n"
    result = _plan(lab, batch, ["-network.cfg0a1b2c"], ["SECTION network cfg0a1b2c route -"])
    assert _refusal(result) == _connected_text("cfg0a1b2c", "10.109.0.0/24", "10.109.0.0/24")
    assert "uci show network.cfg0a1b2c" in lab.reads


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


@pytest.mark.parametrize("which, code", [("uci_exit", 124), ("id_exit", 124), ("id_exit", 1)])
def test_a_committed_read_that_fails_refuses(lab, which, code):
    """An exit 1 without uci's own "Entry not found" is a failed read too."""
    setattr(lab, which, code)
    batch = "set network.cfg0a1b2c.gateway='203.0.113.9'\n"
    result = _plan(
        lab,
        batch,
        ["network.cfg0a1b2c.gateway='203.0.113.9'"],
        ["SECTION network cfg0a1b2c route -"],
    )
    assert _refusal(result) == route_guard.ROUTE_CONFIG_UNREADABLE
    assert lab.aborts == [("quasar", SID)]


def test_a_target_set_on_a_section_the_router_does_not_hold_is_refused(lab):
    batch = "set network.mystery.target='10.109.0.0/24'\n"
    result = _plan(
        lab,
        batch,
        ["network.mystery.target='10.109.0.0/24'"],
        ["SECTION network mystery - -"],
    )
    assert _refusal(result) == route_guard.ROUTE_NOT_FOLLOWED


def test_an_unrelated_route_is_planned_after_exactly_its_own_reads(lab):
    batch, diff = _new_route(["target='172.16.5.0/24'", "gateway='203.0.113.9'", "interface='wan'"])
    result = _plan(lab, batch, diff)
    assert result["session_id"] == SID
    # the release read comes first, then the route facts
    assert lab.reads == [
        "ubus call system board",
        "uci show network",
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


def test_a_route_over_the_subnet_the_same_plan_gives_an_alias_is_refused(lab):
    lines = ["network.al='alias'", "network.al.interface='lan'", "network.al.ipaddr='10.50.0.1/24'",
             "network.m0='route'", "network.m0.target='10.50.0.0/24'", "network.m0.gateway='203.0.113.9'"]
    batch = "".join(f"set {line}\n" for line in lines)
    result = _plan(lab, batch, lines, ["SECTION network al alias -", "SECTION network m0 route -"])
    assert _refusal(result) == _connected_text("m0", "10.50.0.0/24", "10.50.0.0/24")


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
    assert _refusal(result) == route_guard.ROUTE_CONFIG_UNREADABLE
    assert lab.reads[-1] == "uci show network"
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
    assert _refusal(result) == route_guard.ROUTE_NOT_FOLLOWED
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
    assert _refusal(result) == route_guard.ROUTE_NOT_FOLLOWED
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
        "ROUTE_CONFIG_UNREADABLE",
        "ROUTE_NOT_FOLLOWED",
        "ROUTE_CONTROLLER_UNREADABLE",
    ):
        assert getattr(route_guard, name).endswith("; nothing planned")


# ---- a WireGuard peer with route_allowed_ips makes routes too ----------------

KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="


def _peer_text(section: str, target: str, connected: str) -> str:
    return route_guard.PEER_CONNECTED.format(section=section, target=target, connected=connected)


def _new_peer(allowed: list[str], *extra: str, section: str = "home", tunnel: str = "wg0"):
    options = [f"public_key='{KEY}'", *extra]
    batch = f"set network.{section}=wireguard_{tunnel}\n" + "".join(
        f"set network.{section}.{o}\n" for o in options
    ) + "".join(f"add_list network.{section}.allowed_ips='{a}'\n" for a in allowed)
    diff = [f"network.{section}='wireguard_{tunnel}'"]
    diff += [f"network.{section}.{o}" for o in options]
    diff += [f"network.{section}.allowed_ips+='{a}'" for a in allowed]
    return batch, diff


def _with_tunnel(lab, address="10.99.0.1", mask=24):
    lab.dump = {"interface": DUMP["interface"] + [
        {"interface": "wg0", "ipv4-address": [{"address": address, "mask": mask}]}]}


@pytest.mark.parametrize("on", ["1", "on", "true", "yes", "enabled"])
def test_a_peer_that_routes_the_lan_into_the_tunnel_is_refused(lab, on):
    batch, diff = _new_peer(["10.99.0.2/32", "10.109.0.0/24"], f"route_allowed_ips='{on}'")
    assert _refusal(_plan(lab, batch, diff)) == _peer_text("home", "10.109.0.0/24", "10.109.0.0/24")
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


@pytest.mark.parametrize("allowed", ["10.109.0.5", "10.109.0.128/25", "fd36:f531:d0df::5"])
def test_a_peer_route_inside_the_lan_is_refused(lab, allowed):
    batch, diff = _new_peer([allowed], "route_allowed_ips='1'")
    assert "the WireGuard peer network.home" in _refusal(_plan(lab, batch, diff))


def test_a_peer_route_over_the_controller_is_refused(lab):
    lab.from_addr = "198.51.100.7"
    batch, diff = _new_peer(["198.51.100.0/24"], "route_allowed_ips='1'")
    assert _refusal(_plan(lab, batch, diff)) == route_guard.PEER_CONTROLLER.format(
        section="home", target="198.51.100.0/24", controller="198.51.100.7")


@pytest.mark.parametrize("extra", [(), ("route_allowed_ips='0'",), ("route_allowed_ips='1'", "disabled='1'")])
def test_a_peer_that_makes_no_route_reads_only_the_config(lab, extra):
    batch, diff = _new_peer(["10.109.0.0/24"], *extra)
    assert _plan(lab, batch, diff)["session_id"] == SID
    assert lab.hellos == 0
    assert lab.reads == ["ubus call system board", "uci show network"]


@pytest.mark.parametrize("allowed", [
    ["10.99.0.2/32"], ["10.99.0.0/24"], ["0.0.0.0/0", "::/0"], ["192.0.2.0/24"],
])
def test_ordinary_peer_routes_plan_as_before(lab, allowed):
    """The tunnel's own network, a full tunnel and a far network are fine."""
    _with_tunnel(lab)
    batch, diff = _new_peer(allowed, "route_allowed_ips='1'")
    assert _plan(lab, batch, diff)["session_id"] == SID
    assert lab.aborts == []


def test_a_peer_of_the_tunnel_newton_comes_through_is_allowed(lab):
    _with_tunnel(lab)
    lab.from_addr = "10.99.0.2"
    batch, diff = _new_peer(["10.99.0.2/32"], "route_allowed_ips='1'")
    assert _plan(lab, batch, diff)["session_id"] == SID


def test_another_tunnels_network_is_not_exempt(lab):
    _with_tunnel(lab)
    batch, diff = _new_peer(["10.99.0.0/24"], "route_allowed_ips='1'", tunnel="wg1")
    assert _refusal(_plan(lab, batch, diff)) == _peer_text("home", "10.99.0.0/24", "10.99.0.0/24")


PEER_FACT = ["SECTION network home wireguard_wg0 -"]


def test_turning_the_routes_on_reads_the_committed_addresses(lab):
    lab.uci["network.home.allowed_ips"] = "10.99.0.2/32 10.109.0.0/24"
    result = _plan(lab, "set network.home.route_allowed_ips='1'\n",
                   ["network.home.route_allowed_ips='1'"], PEER_FACT)
    assert _refusal(result) == _peer_text("home", "10.109.0.0/24", "10.109.0.0/24")


def test_adding_an_address_reads_the_committed_switch(lab):
    lab.uci["network.home.route_allowed_ips"] = "1"
    result = _plan(lab, "add_list network.home.allowed_ips='10.109.0.0/24'\n",
                   ["network.home.allowed_ips+='10.109.0.0/24'"], PEER_FACT)
    assert _refusal(result) == _peer_text("home", "10.109.0.0/24", "10.109.0.0/24")


def test_taking_the_lan_out_of_a_peer_is_allowed(lab):
    lab.uci["network.home.route_allowed_ips"] = "1"
    lab.uci["network.home.allowed_ips"] = ["192.0.2.0/24", "10.109.0.0/24"]
    result = _plan(lab, "del_list network.home.allowed_ips='10.109.0.0/24'\n",
                   ["network.home.allowed_ips-='10.109.0.0/24'"], PEER_FACT)
    assert result.get("session_id") == SID, result


def test_deleting_a_peer_is_never_refused(lab):
    """Taking access away must stay possible, whatever the peer routed."""
    lab.uci["network.home.route_allowed_ips"] = "1"
    lab.uci["network.home.allowed_ips"] = "10.109.0.0/24"
    result = _plan(lab, "delete network.home\n", ["-network.home"], PEER_FACT)
    assert result.get("session_id") == SID, result


def test_a_peer_newton_cannot_read_is_refused(lab):
    batch, diff = _new_peer(["not-an-address"], "route_allowed_ips='1'")
    assert _refusal(_plan(lab, batch, diff)) == route_guard.PEER_UNREADABLE.format(section="home")
    lab.uci_exit = 125
    result = _plan(lab, "set network.home.route_allowed_ips='1'\n",
                   ["network.home.route_allowed_ips='1'"], PEER_FACT)
    assert _refusal(result) == route_guard.ROUTE_CONFIG_UNREADABLE


def test_noinstall_a_peer_that_routes_the_lan_is_refused_before_any_record(tmp_path, monkeypatch):
    # no public_key: this mode refuses to write one, before the route rule is asked
    batch = ("set network.home=wireguard_wg0\n"
             "set network.home.route_allowed_ips='1'\nset network.home.allowed_ips='10.109.0.0/24'\n")
    result, router, state = _ni_plan(tmp_path, monkeypatch, batch)
    assert isinstance(result, NewtonError)
    assert str(result) == _peer_text("home", "10.109.0.0/24", "10.109.0.0/24")
    assert _writes(router) == []
    _nothing_kept(state)


# ---- a section the plan names again, or deletes and makes again ---------------
# `uci changes` prints `config.name='type'` for a section the router already
# holds too, so that line does not prove the router's own values are gone.  A
# delete does, and only the lines after it say what the section is now.

ROUTE_FACT = ["SECTION network r1 route -"]
LAB_FACT = ["SECTION network lab interface -"]
LAB_ROUTE = ["network.r9='route'", "network.r9.interface='wan'", "network.r9.target='172.20.5.0/24'"]


def _batch(diff: list[str]) -> str:
    """The uci batch that stages these diff lines."""
    verbs = {"-": "delete", "@": "rename", "^": "reorder"}
    out = []
    for line in diff:
        if "+='" in line:
            out.append("add_list " + line.replace("+=", "=", 1))
        elif "-='" in line:
            out.append("del_list " + line.replace("-=", "=", 1))
        elif line[0] in verbs:
            out.append(f"{verbs[line[0]]} {line[1:]}")
        else:
            out.append(f"set {line}")
    return "\n".join(out) + "\n"


def test_a_restated_peer_still_reads_the_committed_switch(lab):
    lab.uci["network.home.route_allowed_ips"] = "1"
    diff = ["network.home='wireguard_wg0'", "network.home.allowed_ips='10.109.0.0/24'"]
    assert _refusal(_plan(lab, _batch(diff), diff, PEER_FACT)) == _peer_text(
        "home", "10.109.0.0/24", "10.109.0.0/24")


def test_a_restated_peer_still_reads_the_committed_addresses(lab):
    lab.uci["network.home.allowed_ips"] = "10.99.0.2/32 10.109.0.0/24"
    diff = ["network.home='wireguard_wg0'", "network.home.route_allowed_ips='1'"]
    assert _refusal(_plan(lab, _batch(diff), diff, PEER_FACT)) == _peer_text(
        "home", "10.109.0.0/24", "10.109.0.0/24")


def test_a_peer_made_again_after_a_delete_is_judged(lab):
    batch, diff = _new_peer(["10.109.0.0/24"], "route_allowed_ips='1'")
    result = _plan(lab, "delete network.home\n" + batch, ["-network.home", *diff], PEER_FACT)
    assert _refusal(result) == _peer_text("home", "10.109.0.0/24", "10.109.0.0/24")


def test_a_peer_made_again_does_not_keep_the_old_values(lab):
    lab.uci["network.home.route_allowed_ips"] = "1"
    lab.uci["network.home.allowed_ips"] = "10.109.0.0/24"
    batch, diff = _new_peer(["10.109.0.0/24"])
    result = _plan(lab, "delete network.home\n" + batch, ["-network.home", *diff], PEER_FACT)
    assert result["session_id"] == SID


def test_a_peer_changed_and_then_deleted_is_not_judged(lab):
    lab.uci["network.home.route_allowed_ips"] = "1"
    diff = ["network.home.allowed_ips='10.109.0.0/24'", "-network.home"]
    assert _plan(lab, _batch(diff), diff, PEER_FACT)["session_id"] == SID


def test_a_route_made_again_is_judged_by_its_new_target(lab):
    lab.uci["network.r1.target"] = "192.0.2.0/24"
    diff = ["-network.r1", "network.r1='route'", "network.r1.interface='wan'",
            "network.r1.target='10.109.0.0/24'"]
    assert "the route network.r1 targets 10.109.0.0/24" in _refusal(
        _plan(lab, _batch(diff), diff, ROUTE_FACT))


def test_a_route_made_again_does_not_keep_the_old_netmask(lab):
    lab.uci["network.r1.target"] = "192.0.2.0"
    lab.uci["network.r1.netmask"] = "255.255.0.0"
    diff = ["-network.r1", "network.r1='route'", "network.r1.interface='wan'",
            "network.r1.target='10.109.0.0'"]
    assert "the route network.r1 targets 10.109.0.0/32" in _refusal(
        _plan(lab, _batch(diff), diff, ROUTE_FACT))


def test_a_restated_route_still_reads_the_committed_target(lab):
    lab.uci["network.r1.target"] = "10.109.0.0"
    diff = ["network.r1='route'", "network.r1.netmask='255.255.255.0'"]
    assert "the route network.r1 targets 10.109.0.0/24" in _refusal(
        _plan(lab, _batch(diff), diff, ROUTE_FACT))


def test_a_route_over_an_interface_made_again_is_refused(lab):
    diff = ["-network.lab", "network.lab='interface'", "network.lab.ipaddr='172.20.5.1/24'", *LAB_ROUTE]
    assert "the route network.r9 targets 172.20.5.0/24" in _refusal(
        _plan(lab, _batch(diff), diff, LAB_FACT))


def test_a_route_over_a_restated_interface_reads_the_committed_netmask(lab):
    lab.uci["network.lab.netmask"] = "255.255.255.0"
    diff = ["network.lab='interface'", "network.lab.ipaddr='172.20.5.1'", *LAB_ROUTE]
    assert "the route network.r9 targets 172.20.5.0/24" in _refusal(
        _plan(lab, _batch(diff), diff, LAB_FACT))


def test_an_address_given_before_the_delete_does_not_count(lab):
    diff = ["network.lab.ipaddr='172.20.5.1/24'", "-network.lab", "network.lab='interface'",
            "network.lab.ipaddr='172.20.9.1/24'", *LAB_ROUTE]
    assert _plan(lab, _batch(diff), diff, LAB_FACT)["session_id"] == SID


# ---- plans that only the final config judges right ----------------------------
# Each of these came from a review: judged line by line, a route got through
# or a harmless plan was refused.

LAN = "10.109.0.0/24"
PEER = "wireguard_wg0"
FIRST = "network.@wireguard_wg0[0]"
A_PEER_WITH_ROUTES = ["network.home='wireguard_wg0'", "network.home.route_allowed_ips='1'"]


def _peers(*names: str, on: str) -> dict[str, str]:
    """Peers the router holds, in this order; ``on`` has route_allowed_ips."""
    return {f"network.{name}": PEER for name in names} | {f"network.{on}.route_allowed_ips": "1"}


REFUSED = [
    pytest.param(_peers("a", "b", on="b"),
                 ["-network.a", "@network.b=a", f"network.a.allowed_ips='{LAN}'"],
                 ("peer", "b", LAN), id="renamed-onto-a-deleted-name"),
    pytest.param(_peers("b", on="b"),
                 ["@network.b=c", "@network.c=d", f"network.d.allowed_ips='{LAN}'"],
                 ("peer", "b", LAN), id="renamed-twice"),
    pytest.param(_peers("b", on="b"),
                 ["@network.b=c", f"network.c.allowed_ips='{LAN}'", f"network.b='{PEER}'", "-network.b"],
                 ("peer", "b", LAN), id="old-name-used-again"),
    pytest.param(_peers("cfg0a0001", "cfg0b0002", on="cfg0b0002"),
                 [f"-{FIRST}", f"{FIRST}.allowed_ips='{LAN}'"],
                 ("peer", "@wireguard_wg0[0]", LAN), id="number-moved-by-a-delete"),
    pytest.param(_peers("p0", "p1", on="p1"),
                 ["-network.p0", f"{FIRST}.allowed_ips='{LAN}'"],
                 ("peer", "@wireguard_wg0[0]", LAN), id="number-moved-by-a-named-delete"),
    pytest.param({},
                 [f"network.cfg0a1b2c='{PEER}'", "network.cfg0a1b2c.route_allowed_ips='1'",
                  f"{FIRST}.allowed_ips='{LAN}'"],
                 ("peer", "cfg0a1b2c", LAN), id="one-new-peer-by-id-and-number"),
    pytest.param(_peers("home", on="home"),
                 ["network.home.persistent_keepalive='25'", f"{FIRST}.allowed_ips='{LAN}'"],
                 ("peer", "home", LAN), id="one-held-peer-by-name-and-number"),
    pytest.param({"network.cfg0a0001": "route", "network.cfg0a0001.target": "172.16.5.0/24",
                  "network.cfg0b0002": "route", "network.cfg0b0002.target": LAN},
                 ["-network.@route[0]", "-network.@route[0]"],
                 ("route", "@route[0]", LAN), id="two-deletes-of-the-first-route"),
    pytest.param({"network.r1": "rule"},
                 [f"network.r1.target='{LAN}'", "network.r1='route'"],
                 ("route", "r1", LAN), id="a-rule-made-a-route"),
    pytest.param({"network.r1": "route", "network.r1.target": LAN},
                 ["network.r1='rule'"], ("route", "r1", LAN), id="a-route-made-a-rule"),
    pytest.param({}, [*A_PEER_WITH_ROUTES, f"network.home.allowed_ips+='{LAN}'", "network.home.disabled='0 1'"],
                 ("peer", "home", LAN), id="disabled-is-not-a-switch-value"),
    pytest.param({}, [*A_PEER_WITH_ROUTES, f"network.home.allowed_ips+='{LAN}'",
                      f"network.home.allowed_ips-='{LAN} x'"],
                 ("peer", "home", LAN), id="del-list-of-no-item"),
    pytest.param({"network.lab": "interface"},
                 ["network.lab.ipaddr+='172.20.5.1/24'", "network.lab.ipaddr-='192.0.2.1/24'", *LAB_ROUTE],
                 ("route", "r9", "172.20.5.0/24"), id="del-list-leaves-the-other-address"),
]


@pytest.mark.parametrize("uci, diff, why", REFUSED)
def test_the_final_config_shows_the_route(lab, uci, diff, why):
    lab.uci.update(uci)
    kind, section, network = why
    text = _peer_text if kind == "peer" else _connected_text
    assert _refusal(_plan(lab, _batch(diff), diff, [])) == text(section, network, network)
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_netmask_keeps_its_value_when_a_list_edit_misses_it(lab):
    lab.from_addr = "198.51.100.7"
    lab.uci["network.r1"] = "route"
    diff = ["network.r1.target='198.51.100.0'", "network.r1.netmask='255.255.255.0'", "network.r1.netmask-='x'"]
    assert _refusal(_plan(lab, _batch(diff), diff, [])) == route_guard.ROUTE_CONTROLLER.format(
        section="r1", target="198.51.100.0/24", controller="198.51.100.7")


NOT_FOLLOWED = [
    pytest.param(_peers("a", "b", on="b"), ["@network.b=a"], id="renamed-onto-a-name-in-use"),
    pytest.param(_peers("a", on="a"), [f"^{FIRST}=1", f"{FIRST}.allowed_ips='{LAN}'"], id="number-after-a-reorder"),
    pytest.param(_peers("cfg0a0001", on="cfg0a0001"),
                 ["network.cfg0a0001.persistent_keepalive='25'", f"{FIRST}.allowed_ips='{LAN}'"],
                 id="one-held-peer-by-id-and-number"),
    pytest.param({}, [f"{FIRST}.allowed_ips='{LAN}'"], id="a-number-the-router-does-not-hold"),
    pytest.param(_peers("a", on="a"), ["network.a='<masked>'"], id="a-masked-type"),
]


@pytest.mark.parametrize("uci, diff", NOT_FOLLOWED)
def test_a_plan_the_replay_cannot_follow_is_refused(lab, uci, diff):
    lab.uci.update(uci)
    assert _refusal(_plan(lab, _batch(diff), diff, [])) == route_guard.ROUTE_NOT_FOLLOWED
    assert lab.aborts == [("quasar", SID)]


PLANNED = [
    pytest.param(_peers("b", on="b"), ["@network.b=c", "network.c.persistent_keepalive='25'"], id="one-rename"),
    pytest.param(_peers("cfg0a0001", "cfg0b0002", on="cfg0a0001"),
                 ["-network.@wireguard_wg0[1]", f"{FIRST}.disabled='1'"], id="delete-the-second-stop-the-first"),
    pytest.param(_peers("cfg0a0001", "cfg0b0002", on="cfg0a0001"),
                 ["-network.cfg0b0002", "network.cfg0a0001.disabled='1'"], id="the-same-by-id"),
    pytest.param(_peers("a", on="a") | {"network.a.allowed_ips": LAN}, ["-network.a"], id="delete-a-peer"),
    pytest.param({"network.lab": "interface"},
                 ["network.lab.ipaddr='172.20.5.1/24'", "network.lab.ipaddr='172.20.9.1/24'", *LAB_ROUTE],
                 id="an-address-set-twice"),
    pytest.param({}, ["network.lab2='device'", "network.lab2.name='br-lab'"], id="no-route-at-all"),
]


@pytest.mark.parametrize("uci, diff", PLANNED)
def test_a_harmless_plan_is_planned(lab, uci, diff):
    lab.uci.update(uci)
    result = _plan(lab, _batch(diff), diff, [])
    assert result.get("session_id") == SID, result


# ---- a peer whose ranges and switches a plan leaves alone ---------------------
# The "address Newton comes from" test is skipped for a peer that was there, when
# the plan is that peer alone and names only its keepalive or description.

FAR = "198.51.100.7"
ROUTED = "198.51.100.0/24"
HELD = {"network.home.route_allowed_ips": "1", "network.home.allowed_ips": ROUTED}
KEEPALIVE_LINE = "network.home.persistent_keepalive='25'"


def _held(lab, **changed):
    lab.from_addr = FAR
    lab.uci["network.home"] = PEER
    lab.uci.update(HELD | {f"network.home.{name}": value for name, value in changed.items()})


def _controller_text(target: str, section: str = "home") -> str:
    return route_guard.PEER_CONTROLLER.format(section=section, target=target, controller=FAR)


def _edit(lab, diff):
    return _plan(lab, _batch(diff), diff, [])


@pytest.mark.parametrize("diff", [
    pytest.param(["network.home.persistent_keepalive='25'"], id="keepalive"),
    pytest.param(["network.home.description='laptop'"], id="description"),
    pytest.param(["-network.home.persistent_keepalive"], id="keepalive-removed"),
    pytest.param(["-network.home.description"], id="description-removed"),
    pytest.param(["network.home='wireguard_wg0'", "network.home.persistent_keepalive='25'"], id="restated"),
])
def test_a_harmless_edit_of_a_peer_that_already_routes_newton_is_planned(lab, diff):
    _held(lab)
    result = _edit(lab, diff)
    assert result.get("session_id") == SID, result
    assert lab.aborts == []


@pytest.mark.parametrize("held, diff, target", [
    pytest.param({"allowed_ips": "192.0.2.0/24"}, [f"network.home.allowed_ips+='{ROUTED}'"], ROUTED,
                 id="a-new-target"),
    pytest.param({}, ["network.home.allowed_ips='198.51.0.0/16'"], "198.51.0.0/16", id="a-wider-target"),
    pytest.param({}, ["network.home.allowed_ips='198.51.100.0/28'"], "198.51.100.0/28",
                 id="a-narrower-target"),
    pytest.param({"disabled": "1"}, ["network.home.disabled='0'"], ROUTED, id="peer-enabled-again"),
    pytest.param({"disabled": "1"}, ["-network.home.disabled"], ROUTED, id="disabled-removed"),
    pytest.param({"route_allowed_ips": "0"}, ["network.home.route_allowed_ips='1'"], ROUTED,
                 id="switch-turned-on"),
    pytest.param({"route_allowed_ips": "0 1"}, ["network.home.route_allowed_ips='1'"], ROUTED,
                 id="switch-the-router-read-as-off"),
    pytest.param({}, ["network.home='wireguard_wg1'"], ROUTED, id="another-tunnel"),
    pytest.param({}, [f"network.home.public_key='{KEY}'"], ROUTED, id="new-public-key"),
    pytest.param({}, ["network.home.endpoint_host='203.0.113.50'"], ROUTED, id="new-endpoint-host"),
    pytest.param({}, ["network.home.endpoint_port='1'"], ROUTED, id="any-other-option"),
    pytest.param({}, ["-network.home.public_key"], ROUTED, id="public-key-removed"),
    pytest.param({}, ["network.home.persistent_keepalive='25'", "network.home.endpoint_host='203.0.113.50'"],
                 ROUTED, id="harmless-and-not"),
    pytest.param({}, ["@network.home.description='endpoint_host'"], ROUTED, id="renamed-into-endpoint"),
    pytest.param({}, ["@network.home.endpoint_host='description'"], ROUTED, id="endpoint-renamed-away"),
    pytest.param({}, ["-network.home", "network.home='wireguard_wg0'", "network.home.route_allowed_ips='1'",
                      f"network.home.allowed_ips+='{ROUTED}'"], ROUTED, id="deleted-and-made-again"),
    pytest.param({}, ["^network.home=0"], ROUTED, id="moved-among-the-peers"),
    # an edit of the ranges or a switch is judged in full, whatever it changes
    pytest.param({}, ["network.home.route_allowed_ips='1'"], ROUTED, id="switch-already-on"),
    pytest.param({}, ["network.home.disabled='0'"], ROUTED, id="not-disabled"),
    pytest.param({}, ["network.home.allowed_ips+='10.99.0.2/32'"], ROUTED, id="another-address-added"),
    pytest.param({}, ["@network.home='house'", "network.house.persistent_keepalive='25'"], ROUTED,
                 id="peer-renamed"),
    pytest.param({}, ["@network.home='house'", "@network.house='home'", KEEPALIVE_LINE], ROUTED,
                 id="peer-renamed-and-back"),
    pytest.param({}, ["network.home='wireguard_wg1'", "network.home='wireguard_wg0'", KEEPALIVE_LINE], ROUTED,
                 id="retyped-and-back"),
])
def test_anything_more_than_a_harmless_edit_is_still_refused(lab, held, diff, target):
    _held(lab, **held)
    # a peer that ends up renamed is named as the plan first named it
    assert _refusal(_edit(lab, diff)) == _controller_text(target)
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_kept_route_over_the_lan_is_still_refused(lab):
    """Only the test on Newton's own address is skipped."""
    _held(lab, allowed_ips="10.109.0.0/24")
    assert _refusal(_edit(lab, ["network.home.persistent_keepalive='25'"])) == _peer_text(
        "home", "10.109.0.0/24", "10.109.0.0/24")


def test_a_kept_route_over_a_network_the_plan_adds_is_still_refused(lab):
    _held(lab)
    diff = ["network.lab='interface'", "network.lab.ipaddr='198.51.100.1/24'",
            "network.home.persistent_keepalive='25'"]
    assert _refusal(_edit(lab, diff)) == _peer_text("home", ROUTED, ROUTED)


def _ni_peer(tmp_path, monkeypatch, batch, **changed):
    peer = {".anonymous": False, ".index": 2, ".name": "home", ".type": PEER,
            "route_allowed_ips": "1", "allowed_ips": [ROUTED], **changed}
    return _ni_plan(tmp_path, monkeypatch, batch, extra={"home": peer})


@pytest.mark.parametrize("line", [
    "set network.home.persistent_keepalive='25'",
    "set network.home.description='laptop'",
])
def test_noinstall_a_harmless_edit_of_a_peer_that_already_routes_newton_is_planned(
    tmp_path, monkeypatch, line
):
    result, _router, _state_dir = _ni_peer(tmp_path, monkeypatch, line + "\n")
    assert not isinstance(result, NewtonError), result


@pytest.mark.parametrize("held, line, target", [
    pytest.param({"allowed_ips": ["192.0.2.0/24"]}, f"add_list network.home.allowed_ips='{ROUTED}'", ROUTED,
                 id="a-new-target"),
    pytest.param({}, "add_list network.home.allowed_ips='198.51.0.0/16'", ROUTED,
                 id="a-wider-target"),
    pytest.param({"disabled": "1"}, "set network.home.disabled='0'", ROUTED, id="peer-enabled-again"),
    pytest.param({"route_allowed_ips": "0"}, "set network.home.route_allowed_ips='1'", ROUTED,
                 id="switch-turned-on"),
    pytest.param({}, "set network.home.endpoint_host='203.0.113.50'", ROUTED, id="new-endpoint-host"),
    pytest.param({}, "add_list network.home.allowed_ips='192.0.2.0/24'", ROUTED, id="another-address-added"),
    pytest.param({}, "set network.home.route_allowed_ips='1'", ROUTED, id="switch-already-on"),
    pytest.param({}, "set network.home.disabled='0'", ROUTED, id="not-disabled"),
])
def test_noinstall_anything_more_than_a_harmless_edit_is_still_refused(
    tmp_path, monkeypatch, held, line, target
):
    result, router, state = _ni_peer(tmp_path, monkeypatch, line + "\n", **held)
    assert isinstance(result, NewtonError), result
    assert str(result) == _controller_text(target)
    assert _writes(router) == []
    _nothing_kept(state)


@pytest.mark.parametrize("batch, why", [
    pytest.param("set network.home=wireguard_wg1\n", "changes the type", id="another-tunnel"),
    pytest.param("delete network.home\nset network.home=wireguard_wg0\n", "split it into two changes",
                 id="deleted-and-made-again"),
])
def test_noinstall_cannot_move_or_remake_a_peer_at_all(tmp_path, monkeypatch, batch, why):
    result, router, _state_dir = _ni_peer(tmp_path, monkeypatch, batch)
    assert isinstance(result, NewtonError), result
    assert why in str(result)
    assert _writes(router) == []


# ---- and only when the peer is all the plan touches in the network config -----
# The exemption rests on the route being there already.  A change of anything
# else may be what brings it up or leaves it as the only one.

KEEPALIVE = "network.home.persistent_keepalive='25'"
WG0 = {"network.wg0": "interface", "network.wg0.proto": "wireguard"}


@pytest.mark.parametrize("held, diff", [
    pytest.param(WG0 | {"network.wg0.disabled": "1"}, ["network.wg0.disabled='0'"], id="tunnel-enabled"),
    pytest.param(WG0 | {"network.wg0.disabled": "1"}, ["-network.wg0.disabled"], id="tunnel-disabled-removed"),
    pytest.param(WG0 | {"network.wg0.auto": "0"}, ["network.wg0.auto='1'"], id="tunnel-auto-started"),
    pytest.param({}, ["network.wg0='interface'", "network.wg0.proto='wireguard'",
                      f"network.wg0.private_key='{KEY}'"], id="tunnel-made"),
    pytest.param(WG0, [f"network.wg0.private_key='{KEY}'"], id="tunnel-new-key"),
    pytest.param(WG0, ["-network.wg0"], id="tunnel-deleted"),
    # the same range, taken from another peer or from a static route
    pytest.param({"network.b": PEER, "network.b.route_allowed_ips": "1", "network.b.allowed_ips": ROUTED},
                 ["-network.b.allowed_ips"], id="range-taken-from-another-peer"),
    pytest.param({"network.b": PEER, "network.b.route_allowed_ips": "1", "network.b.allowed_ips": ROUTED},
                 ["-network.b"], id="the-other-peer-deleted"),
    pytest.param({"network.r1": "route", "network.r1.target": ROUTED},
                 ["network.r1.target='192.0.2.0/24'"], id="static-route-moved-off-the-range"),
    # any other section, in any way
    pytest.param({"network.lan": "interface"}, ["network.lan.mtu='1400'"], id="another-section-set"),
    pytest.param({}, ["network.spare='device'"], id="another-section-made"),
    pytest.param({}, ["network.spare='device'", "-network.spare"], id="made-and-deleted-again"),
    pytest.param({"network.lan": "interface"}, ["@network.lan='house'"], id="another-section-renamed"),
    pytest.param({"network.lan": "interface"}, ["^network.lan=0"], id="another-section-moved"),
])
def test_a_harmless_peer_edit_beside_another_network_change_is_refused(lab, held, diff):
    _held(lab)
    lab.uci.update(held)
    assert _refusal(_edit(lab, [*diff, KEEPALIVE])) == _controller_text(ROUTED)
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_harmless_edits_on_two_peers_in_one_plan_are_refused(lab):
    _held(lab)
    lab.uci.update({"network.b": PEER, "network.b.route_allowed_ips": "1", "network.b.allowed_ips": ROUTED})
    diff = [KEEPALIVE, "network.b.persistent_keepalive='25'"]
    assert _refusal(_edit(lab, diff)) == _controller_text(ROUTED)


def _ni_section(name, kind, index, **options):
    return {".anonymous": False, ".index": index, ".name": name, ".type": kind, **options}


@pytest.mark.parametrize("other, line", [
    pytest.param(_ni_section("wg0", "interface", 3, proto="wireguard", disabled="1"),
                 "set network.wg0.disabled='0'", id="tunnel-enabled"),
    pytest.param(_ni_section("wg0", "interface", 3, proto="wireguard", auto="0"),
                 "set network.wg0.auto='1'", id="tunnel-auto-started"),
    pytest.param(_ni_section("b", PEER, 3, route_allowed_ips="1", allowed_ips=[ROUTED]),
                 "set network.b.persistent_keepalive='25'", id="a-second-peer"),
])
def test_noinstall_a_harmless_peer_edit_beside_another_network_change_is_refused(
    tmp_path, monkeypatch, other, line
):
    peer = _ni_section("home", PEER, 2, route_allowed_ips="1", allowed_ips=[ROUTED])
    batch = f"set {KEEPALIVE}\n{line}\n"
    result, router, state = _ni_plan(tmp_path, monkeypatch, batch, extra={"home": peer, other[".name"]: other})
    assert isinstance(result, NewtonError), result
    # either peer may be the first one refused
    assert str(result) in (_controller_text(ROUTED), _controller_text(ROUTED, "b"))
    assert _writes(router) == []
    _nothing_kept(state)


@pytest.mark.parametrize("unknown", ["named", "alone", "before_type"])
def test_a_fact_that_is_not_known_gives_no_exemption(unknown):
    options = {"route_allowed_ips": "1", "allowed_ips": ROUTED}
    facts = {"before_type": PEER, "named": frozenset(), "alone": True}
    assert route_guard.peer_routes("home", PEER, options, **facts).ranges_unchanged
    del facts[unknown]
    assert not route_guard.peer_routes("home", PEER, options, **facts).ranges_unchanged


# ---- a narrower range that carries Newton must not be taken away unseen -------
# The longest match wins: with the /32 gone, another holder of a range inside the
# /24 takes the answers to Newton.

NARROW = f"{FAR}/32"
INNER = "198.51.100.0/28"
OTHER_PEER = {"network.b": PEER, "network.b.route_allowed_ips": "1", "network.b.allowed_ips": INNER}


@pytest.mark.parametrize("other, line", [
    pytest.param(OTHER_PEER, f"network.home.allowed_ips-='{NARROW}'", id="narrow-range-taken-away"),
    pytest.param(OTHER_PEER, f"network.home.allowed_ips='{ROUTED}'", id="ranges-written-without-it"),
    pytest.param({"network.r1": "route", "network.r1.target": INNER},
                 f"network.home.allowed_ips-='{NARROW}'", id="a-static-route-inside"),
])
def test_taking_the_narrow_range_over_newton_away_is_refused(lab, other, line):
    _held(lab, allowed_ips=[ROUTED, NARROW])
    lab.uci.update(other)
    assert _refusal(_edit(lab, [line])) == _controller_text(ROUTED)
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_noinstall_taking_the_narrow_range_over_newton_away_is_refused(tmp_path, monkeypatch):
    other = _ni_section("b", PEER, 3, route_allowed_ips="1", allowed_ips=[INNER])
    peer = _ni_section("home", PEER, 2, route_allowed_ips="1", allowed_ips=[ROUTED, NARROW])
    result, router, state = _ni_plan(
        tmp_path, monkeypatch, f"del_list network.home.allowed_ips='{NARROW}'\n",
        extra={"home": peer, "b": other})
    assert isinstance(result, NewtonError), result
    assert str(result) == _controller_text(ROUTED)
    assert _writes(router) == []
    _nothing_kept(state)


# ---- the keepalive the peer ends up with must be one WireGuard takes ----------
# WireGuard reads the whole tunnel's config in one go: one bad value and the
# tunnel does not start the next time, long after the confirm.

KEY_LINE = "network.home.persistent_keepalive"


@pytest.mark.parametrize("diff", [
    pytest.param([f"{KEY_LINE}='soon'"], id="not-a-number"),
    pytest.param([f"{KEY_LINE}='70000'"], id="out-of-range"),
    pytest.param([f"{KEY_LINE}='65536'"], id="one-past-the-end"),
    pytest.param([f"{KEY_LINE}='25 AllowedIPs=0.0.0.0/1'"], id="more-after-the-number"),
    pytest.param([f"{KEY_LINE}+='25'", f"{KEY_LINE}+='30'"], id="a-list-of-two"),
    pytest.param([f"{KEY_LINE}+='25'"], id="a-list-of-one"),
    pytest.param([KEY_LINE + r"='25\nEndpoint=203.0.113.50:1'"], id="a-backslash"),
    pytest.param([f"{KEY_LINE}='off'"], id="off"),
    pytest.param([f"{KEY_LINE}=''"], id="empty"),
    pytest.param([f"{KEY_LINE}='-1'"], id="a-sign"),
])
def test_a_keepalive_wireguard_does_not_take_is_refused(lab, diff):
    _held(lab)
    assert _refusal(_edit(lab, diff)) == _controller_text(ROUTED)
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


@pytest.mark.parametrize("held", ["soon", "65536", ["25", "30"]], ids=["text", "range", "list"])
def test_a_peer_that_holds_a_bad_keepalive_is_judged_in_full(lab, held):
    _held(lab, persistent_keepalive=held)
    assert _refusal(_edit(lab, ["network.home.description='laptop'"])) == _controller_text(ROUTED)


@pytest.mark.parametrize("held, diff", [
    pytest.param({}, [f"{KEY_LINE}='0'"], id="zero"),
    pytest.param({}, [f"{KEY_LINE}='65535'"], id="the-last-one"),
    pytest.param({"persistent_keepalive": "soon"}, [f"{KEY_LINE}='25'"], id="a-bad-one-put-right"),
    pytest.param({"persistent_keepalive": "soon"}, [f"-{KEY_LINE}"], id="a-bad-one-deleted"),
    pytest.param({"persistent_keepalive": "25"}, ["network.home.description='laptop'"],
                 id="description-beside-a-good-one"),
])
def test_a_keepalive_wireguard_takes_is_planned(lab, held, diff):
    _held(lab, **held)
    result = _edit(lab, diff)
    assert result.get("session_id") == SID, result


@pytest.mark.parametrize("held, line", [
    pytest.param({}, f"set {KEY_LINE}='soon'", id="not-a-number"),
    pytest.param({}, f"set {KEY_LINE}='65536'", id="one-past-the-end"),
    pytest.param({}, f"add_list {KEY_LINE}='25'", id="a-list"),
    pytest.param({"persistent_keepalive": "soon"}, "set network.home.description='laptop'",
                 id="description-beside-a-bad-one"),
])
def test_noinstall_a_keepalive_wireguard_does_not_take_is_refused(tmp_path, monkeypatch, held, line):
    result, router, state = _ni_peer(tmp_path, monkeypatch, line + "\n", **held)
    assert isinstance(result, NewtonError), result
    assert str(result) == _controller_text(ROUTED)
    assert _writes(router) == []
    _nothing_kept(state)


@pytest.mark.parametrize("held, line", [
    pytest.param({}, f"set {KEY_LINE}='0'", id="zero"),
    pytest.param({}, f"set {KEY_LINE}='65535'", id="the-last-one"),
    pytest.param({"persistent_keepalive": "25"}, f"delete {KEY_LINE}", id="deleted"),
    pytest.param({"persistent_keepalive": "25"}, "set network.home.description='laptop'",
                 id="description-beside-a-good-one"),
])
def test_noinstall_a_keepalive_wireguard_takes_is_planned(tmp_path, monkeypatch, held, line):
    result, _router, _state_dir = _ni_peer(tmp_path, monkeypatch, line + "\n", **held)
    assert not isinstance(result, NewtonError), result


def _skips(value: Any) -> bool:
    options = {"route_allowed_ips": "1", "allowed_ips": ROUTED, "persistent_keepalive": value}
    return route_guard.peer_routes("home", PEER, options, PEER, frozenset(), True).ranges_unchanged


@pytest.mark.parametrize("value", [None, "0", "25", "025", "65535", "0" * 5000 + "25"])
def test_these_keepalives_skip_the_test(value):
    assert _skips(value)


@pytest.mark.parametrize("value", [
    "", " ", " 25", "25 ", "25\n", "+25", "-0", "2.5", "0x19", "2_5", "off", "on", r"25\n",
    "\u0662\u0665", "\uff12\uff15", "\u00b2", "65536", "9" * 5000, ["25"], ["25", "30"], 25,
], ids=repr)
def test_no_other_keepalive_skips_the_test(value):
    assert not _skips(value)


# ---- a rename onto an option the section already has ---------------------------
# uci then holds the option twice (measured with uci 74f6277a, committed the way
# rpcd does it): a delete takes the first copy, a set changes the first copy,
# and the last one wins when the file is read again.

ROUTE_R2 = ["network.r2='route'", "network.r2.interface='lan'", "network.r2.gateway='192.168.1.2'"]
HELD_ROUTE = {"network.r1": "route", "network.r1.target": "198.51.100.0/24"}
HELD_LAB = {"network.lab": "interface", "network.lab.ipaddr": "172.20.9.1/24"}

ONTO_HELD = [
    pytest.param(HELD_ROUTE, ["network.r1.netmask='0.0.0.0/0'", "@network.r1.netmask='target'",
                              "-network.r1.target"], id="then-the-first-copy-deleted"),
    pytest.param({}, [*ROUTE_R2, "network.r2.netmask='203.0.113.0/24'", "network.r2.target='0.0.0.0/0'",
                      "@network.r2.netmask='target'"], id="over-the-target-of-a-new-route"),
    pytest.param(HELD_LAB, ["network.lab.netmask='172.20.5.1/24'", "@network.lab.netmask='ipaddr'",
                            "-network.lab.ipaddr", *LAB_ROUTE], id="ipaddr"),
    pytest.param({"network.home": PEER, "network.home.route_allowed_ips": "1",
                  "network.home.allowed_ips": ROUTED, "network.home.disabled": "1"},
                 ["network.home.netmask='0'", "@network.home.netmask='disabled'", "network.home.disabled='1'"],
                 id="disabled"),
]


@pytest.mark.parametrize("uci, diff", ONTO_HELD)
def test_a_rename_onto_a_held_option_is_refused(lab, uci, diff):
    lab.from_addr = FAR
    lab.dump = {"interface": DUMP["interface"][:1]}  # no wan: 203.0.113.0/24 is nobody's network
    lab.uci.update(uci)
    assert _refusal(_plan(lab, _batch(diff), diff, [])) == route_guard.ROUTE_NOT_FOLLOWED
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


@pytest.mark.parametrize("uci, diff", [
    pytest.param({}, [*ROUTE_R2, "network.r2.netmask='10.109.0.0/24'", "@network.r2.netmask='target'"],
                 id="the-name-is-free"),
    pytest.param({"network.r2": "route", "network.r2.target": "192.0.2.0/24"},
                 ["-network.r2.target", "network.r2.netmask='10.109.0.0/24'", "@network.r2.netmask='target'"],
                 id="the-name-was-freed"),
    pytest.param({"network.r2": "route", "network.r2.target": "10.109.0.0/24"},
                 ["@network.r2.target='target'"], id="to-its-own-name"),
])
def test_a_rename_that_leaves_one_copy_is_still_judged(lab, uci, diff):
    lab.uci.update(uci)
    refusal = _refusal(_plan(lab, _batch(diff), diff, []))
    assert "the route network.r2 targets 10.109.0.0/24" in refusal


def test_a_rename_to_a_free_name_that_cuts_nothing_off_is_planned(lab):
    diff = [*ROUTE_R2, "network.r2.netmask='172.31.0.0/24'", "@network.r2.netmask='target'"]
    result = _plan(lab, _batch(diff), diff, [])
    assert result.get("session_id") == SID, result
