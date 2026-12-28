"""Recipes that keep networks apart need a firewall that blocks by default.

A zone's own ``forward='REJECT'`` covers traffic back into the same zone.
What no zone and no rule decides falls to the policy of fw4's forward chain,
and that is ``firewall.@defaults[0].forward``.  With ``ACCEPT`` there a guest
network reaches the LAN, whatever the recipe wrote.

fw4 takes any beginning of ``accept``, in any case (``parse_enum``), and
falls back to ``drop`` when the option is not set.  Newton plans on REJECT,
DROP or no value, and refuses everything else.
"""

from __future__ import annotations

import re
import tomllib

import pytest

from exhelp import explained

import newton_mcp.recipes as recipes_mod
import newton_mcp.server as server
from newton_mcp.openwrt import noinstall_flow
from newton_mcp.openwrt import noinstall_read
from noinstall_answers import answer
from noinstall_fakes import FakeRouter
from test_recipe_files import MANIFEST, VALUES as SHIPPED_VALUES, the_real_recipes_dir  # noqa: F401  (fixture)
from test_recipe_noinstall_requires_set import (  # noqa: F401  (fixtures)
    _fake_noinstall_plan,
    _resolve,
    configured,
    shipped_recipes,
)
from test_recipe_tools import _fake_script, _plan_output, _read_result

import release_answers

RECIPES_DIR = MANIFEST.parent / "recipes"
#: The recipes whose words say one network cannot reach another.
KEEPS_APART = ("guest-network", "lan-to-zone", "zone-allow", "zone-no-internet")
#: ``wireguard`` makes a zone too, but only says what its peer reaches.
SAYS_NOTHING_ABOUT_IT = ("wireguard",)
VALUES = {
    **SHIPPED_VALUES,
    "lan-to-zone": {"zone": "guest"},
    "zone-allow": {
        "name": "hub_to_ha", "src": "iot", "dest": "lan", "dest_ip": "192.168.1.20", "port": "8123", "proto": "tcp",
    },
    "zone-no-internet": {"zone": "guest"},
}
PATH = "firewall.@defaults[0].forward"
READ = f"uci get {PATH}"
BLOCKED = ["REJECT", "DROP", "reject", "Drop"]
OPEN = ["ACCEPT", "accept", "Acc", "a", "nonsense", ""]


def _refusal(recipe_id: str) -> str:
    return (
        f"recipe {recipe_id}: this router lets its networks reach each other unless a "
        f"rule forbids it ({PATH} is not REJECT or DROP), so the recipe cannot keep "
        "them apart; set it to REJECT in a change of its own first; nothing planned"
    )


def _unread(recipe_id: str) -> str:
    return f"recipe {recipe_id}: Newton could not check {PATH}; nothing planned"


# ---- the files --------------------------------------------------------------


def test_the_recipes_that_keep_networks_apart_say_so() -> None:
    marked = {
        path.stem
        for path in RECIPES_DIR.glob("*.toml")
        if recipes_mod.load_recipe(path.stem)["requires_blocked_forward"]
    }
    assert marked == set(KEEPS_APART)


def test_a_recipe_that_makes_a_zone_or_a_forwarding_is_marked() -> None:
    for path in RECIPES_DIR.glob("*.toml"):
        text = "\n".join(step["text"] for step in tomllib.loads(path.read_text())["steps"])
        if re.search(r"^set firewall\.\S+=(zone|forwarding)$", text, re.M):
            assert path.stem in KEEPS_APART + SAYS_NOTHING_ABOUT_IT, path.stem


@pytest.mark.parametrize("value", ['"yes"', "1", "[]"])
def test_the_key_must_be_true_or_false(tmp_path, monkeypatch, value) -> None:
    text = (RECIPES_DIR / "guest-network.toml").read_text()
    assert "requires_blocked_forward = true" in text
    folder = tmp_path / "recipes"
    folder.mkdir()
    (folder / "guest-network.toml").write_text(
        text.replace("requires_blocked_forward = true", f"requires_blocked_forward = {value}")
    )
    monkeypatch.setattr(recipes_mod, "recipes_dir", lambda: folder)
    with pytest.raises(recipes_mod.RecipeError, match="requires_blocked_forward must be true or false"):
        recipes_mod.load_recipe("guest-network")


# ---- an installed router ----------------------------------------------------


def _installed(monkeypatch, recipe_id, answered):
    """Plan on ``quasar`` (installed); returns the result, the reads and the
    calls of the router's script."""
    resolved = _resolve(recipe_id, VALUES[recipe_id])
    reads: list[str] = []
    calls: list[tuple] = []

    def fake_read(self, device_name, command):
        reads.append(command)
        if command == "ubus call system board":
            return release_answers.read_result(release_answers.BOARD_TEXT)
        if command == READ:
            return answered
        if command.removeprefix("uci get ") in resolved["requires_set"]:
            return _read_result("wan\n")
        return _read_result("", exit_code=1)

    monkeypatch.setattr(server.NewtonService, "read", fake_read)
    monkeypatch.setattr(
        server.NewtonService,
        "run_script",
        _fake_script(calls, output=_plan_output(), uci_text_holder={}, probes_holder={}),
    )
    result = server.newton_plan_recipe(
        "quasar", recipe_id, values=VALUES[recipe_id], **explained(resolved["uci_batch"])
    )
    return result, reads, calls


@pytest.mark.parametrize("recipe_id", KEEPS_APART)
@pytest.mark.parametrize("value", OPEN)
def test_an_open_default_refuses_the_plan(
    configured, shipped_recipes, monkeypatch, recipe_id, value
) -> None:
    result, _reads, calls = _installed(monkeypatch, recipe_id, _read_result(f"{value}\n"))
    assert result.get("error") == _refusal(recipe_id), result
    assert calls == [], "nothing may be staged on the router"


@pytest.mark.parametrize("recipe_id", KEEPS_APART)
@pytest.mark.parametrize("value", [*BLOCKED, None])
def test_a_blocked_or_unset_default_is_planned(
    configured, shipped_recipes, monkeypatch, recipe_id, value
) -> None:
    answered = _read_result("", exit_code=1) if value is None else _read_result(f"{value}\n")
    result, reads, calls = _installed(monkeypatch, recipe_id, answered)
    assert "error" not in result, result
    assert READ in reads and calls


@pytest.mark.parametrize(
    "answered",
    [_read_result("", exit_code=255), _read_result("REJECT\n", exit_code=1), {}, None],
    ids=["no-connection", "text-and-an-error", "empty", "nothing"],
)
def test_a_read_that_failed_is_not_a_blocked_default(
    configured, shipped_recipes, monkeypatch, answered
) -> None:
    result, _reads, calls = _installed(monkeypatch, "guest-network", answered)
    assert result.get("error") == _unread("guest-network"), result
    assert calls == []


def test_a_recipe_without_the_key_does_not_read_the_default(
    configured, shipped_recipes, monkeypatch
) -> None:
    result, reads, _calls = _installed(monkeypatch, "port-forward", _read_result("ACCEPT\n"))
    assert "error" not in result, result
    assert READ not in reads


# ---- a router without Newton on it ------------------------------------------


def _no_install(monkeypatch, recipe_id, answered):
    """Plan on ``lab-r1``: the answer goes through the real no-install read."""
    planned: list[tuple] = []

    def uci_get(obj, fn, args):
        where = (args.get("config"), args.get("section"), args.get("option"))
        if where == ("firewall", "@defaults[0]", "forward"):
            return answered
        if ".".join(part for part in where if part) in resolved["requires_set"]:
            return {"value": "wan"}
        return answer("uci.get.missing.section")

    resolved = _resolve(recipe_id, VALUES[recipe_id])
    router = FakeRouter(answers={("uci", "get"): uci_get})
    monkeypatch.setattr(noinstall_read, "default_client_factory", lambda _device: router)
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))
    result = server.newton_plan_recipe(
        "lab-r1", recipe_id, values=VALUES[recipe_id], **explained(resolved["uci_batch"])
    )
    return result, planned


@pytest.mark.parametrize("recipe_id", KEEPS_APART)
def test_no_install_refuses_an_open_default(shipped_recipes, monkeypatch, recipe_id) -> None:
    result, planned = _no_install(monkeypatch, recipe_id, {"value": "ACCEPT"})
    assert result.get("error") == _refusal(recipe_id), result
    assert planned == []


@pytest.mark.parametrize("recipe_id", KEEPS_APART)
@pytest.mark.parametrize("answered", [{"value": "REJECT"}, answer("uci.get.missing.option")], ids=["reject", "unset"])
def test_no_install_plans_a_blocked_or_unset_default(
    shipped_recipes, monkeypatch, recipe_id, answered
) -> None:
    result, planned = _no_install(monkeypatch, recipe_id, answered)
    assert "error" not in result, result
    assert planned


@pytest.mark.parametrize("code", [5, 6, 7])
def test_no_install_a_denied_read_is_not_an_unset_default(shipped_recipes, monkeypatch, code) -> None:
    result, planned = _no_install(monkeypatch, "guest-network", code)
    assert result.get("error") == _unread("guest-network"), result
    assert planned == []
