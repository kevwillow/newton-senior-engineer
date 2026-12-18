"""A recipe's ``requires_unset`` paths on a router Newton cannot install on.

Every recipe that names a new section after a parameter needs that name
free (the maintainer, 2026-12-09).  On a no-install router the section is
read over the router's own web API, as ``uci show <section>`` (that mode
refuses ``uci get`` of a whole section), and the plan is refused when it is
there.  Only rpcd's "not found" counts as absent: a refused or denied read
also prints nothing on stdout, and is refused as "could not check".  A
path in a config that mode cannot read (``dropbear``) stays unchecked, as
before, and the result says so.

The router is a fake rpcd client, so each answer goes through the real
no-install read lane and its rendering.
"""

from __future__ import annotations

import pytest

from exhelp import explained

import newton_mcp.server as server
from newton_mcp.openwrt import noinstall_flow
from newton_mcp.openwrt import noinstall_read
from noinstall_answers import answer
from noinstall_fakes import FakeRouter
from test_recipe_files import VALUES as SHIPPED_VALUES
from test_recipe_noinstall_requires_set import (  # noqa: F401  (fixtures)
    _fake_noinstall_plan,
    _resolve,
    configured,
    shipped_recipes,
)

#: rpcd's "not found" and "permission denied" codes.
NOT_FOUND = 4
PERMISSION_DENIED = 6


def _router(present: dict[tuple[str, str], dict], missing: object = None) -> FakeRouter:
    """A fake rpcd that holds the (config, section) pairs given.  Every other
    section answers ``missing``: by default the answer lab-r1 gave for a
    section that is not there (measured, ``uci.get.missing.section``)."""
    if missing is None:
        missing = answer("uci.get.missing.section")

    def uci_get(obj, fn, args):
        key = (args.get("config"), args.get("section"))
        if key in present:
            return {"values": present[key]}
        return missing

    return FakeRouter(answers={("uci", "get"): uci_get})


def _plan(monkeypatch, router, recipe_id, values):
    planned: list[tuple] = []
    monkeypatch.setattr(noinstall_read, "default_client_factory", lambda _device: router)
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))
    resolved = _resolve(recipe_id, values)
    result = server.newton_plan_recipe(
        "lab-r1", recipe_id, values=values, **explained(resolved["uci_batch"])
    )
    return result, planned


def _section_reads(router):
    return [
        (args.get("config"), args.get("section"), args.get("option"))
        for _session, obj, fn, args in router.calls
        if (obj, fn) == ("uci", "get")
    ]


def test_a_name_the_no_install_router_holds_is_refused(shipped_recipes, monkeypatch) -> None:
    """``dhcp-reservation`` named ``lan`` would retype the LAN's DHCP pool:
    the router holds ``dhcp.lan``, so nothing is planned."""
    values = dict(SHIPPED_VALUES["dhcp-reservation"], name="lan")
    router = _router({("dhcp", "lan"): {".type": "dhcp", ".name": "lan", "interface": "lan"}})

    result, planned = _plan(monkeypatch, router, "dhcp-reservation", values)

    assert result["error"] == (
        "recipe dhcp-reservation: dhcp.lan exists on the router, and this "
        "recipe needs it absent; nothing planned"
    ), result
    assert planned == []
    assert ("dhcp", "lan", None) in _section_reads(router)


@pytest.mark.parametrize("missing", [None, NOT_FOUND], ids=["measured", "code-4"])
def test_a_free_name_on_a_no_install_router_is_planned(
    shipped_recipes, monkeypatch, missing
) -> None:
    """The router answers "not there" for the section (the answer measured on
    lab-r1, or rpcd's not-found code): the plan goes on, and the path is no
    longer listed as unchecked."""
    values = dict(SHIPPED_VALUES["dhcp-reservation"], name="laptop2")
    router = _router({}, missing=missing)

    result, planned = _plan(monkeypatch, router, "dhcp-reservation", values)

    assert "error" not in result, result
    assert planned, planned
    assert result["preconditions_unchecked"] == [], result
    assert ("dhcp", "laptop2", None) in _section_reads(router)


@pytest.mark.parametrize("code", [PERMISSION_DENIED, 5, 7])
def test_a_denied_or_refused_read_is_not_absent(shipped_recipes, monkeypatch, code) -> None:
    """A denied or refused read prints nothing on stdout too, so it must not
    pass as "absent": the plan is refused as one Newton could not check."""
    values = dict(SHIPPED_VALUES["dhcp-reservation"], name="laptop2")
    router = _router({}, missing=code)

    result, planned = _plan(monkeypatch, router, "dhcp-reservation", values)

    assert result["error"] == (
        "recipe dhcp-reservation: Newton could not check dhcp.laptop2; nothing planned"
    ), result
    assert planned == []


def test_every_section_of_guest_network_is_read(shipped_recipes, monkeypatch) -> None:
    """guest-network needs seven names free; each is read, and one the
    router holds refuses the plan."""
    values = SHIPPED_VALUES["guest-network"]
    purpose = values["purpose"]
    router = _router({("firewall", f"{purpose}_fwd"): {".type": "forwarding"}})

    result, planned = _plan(monkeypatch, router, "guest-network", values)

    assert result["error"] == (
        f"recipe guest-network: firewall.{purpose}_fwd exists on the router, and "
        "this recipe needs it absent; nothing planned"
    ), result
    assert planned == []


def test_a_path_in_a_config_no_install_cannot_read_stays_unchecked(
    shipped_recipes, monkeypatch
) -> None:
    """``ssh-hardening`` needs ``dropbear.@dropbear[1]`` absent, and that
    mode cannot read ``dropbear``: no read is made, the plan goes on as
    before, and the result lists the path as unchecked."""
    values = {}
    router = _router({})

    result, planned = _plan(monkeypatch, router, "ssh-hardening", values)

    assert "error" not in result, result
    assert planned, planned
    assert "dropbear.@dropbear[1]" in result["preconditions_unchecked"], result
    assert all(config != "dropbear" for config, _s, _o in _section_reads(router))
