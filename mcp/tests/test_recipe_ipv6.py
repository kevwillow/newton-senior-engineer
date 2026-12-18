"""The ipv6 recipe of the repo: the exact batches it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is the recipe it says it is;
* one golden test per state: the exact ``uci_batch`` and the exact probes
  of ``state=off`` and of ``state=on``;
* every golden batch is accepted by the touched check the plan path runs
  on the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a state the choice does not allow is refused by the name of its param,
  and the value itself is never echoed; a resolve that names no state at
  all is refused by the name of that param;
* on a router Newton cannot install on, the change becomes an owner
  script.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from newton_mcp.openwrt import noinstall_checks
from newton_mcp import probes
from newton_mcp import recipes as recipes_mod
from newton_mcp.openwrt import touched
from newton_mcp.recipes import RecipeError


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "profiles" / "openwrt" / "manifest.toml"

#: The id of the recipe: the file stem and the ``id`` key are the same.
RECIPE_ID = "ipv6"

#: The two states of the recipe, in the order its ``choice`` lists them.
STATES = ("off", "on")


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve(state: str) -> dict:
    """The recipe of the repo, resolved with the state named."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, {"state": state})


# ---- the golden batches -----------------------------------------------------

OFF_BATCH = """\
set dhcp.lan.ra='disabled'
set dhcp.lan.dhcpv6='disabled'
set network.wan6.auto='0'
"""

OFF_PROBES = [
    ["ra-absent", "lan"],
    ["uci-equals", "network.wan6.auto", "0"],
    ["iface-field", "wan6", "up", "false"],
]

ON_BATCH = """\
set dhcp.lan.ra='server'
set dhcp.lan.dhcpv6='server'
set network.wan6.auto='1'
"""

ON_PROBES = [
    ["uci-equals", "network.wan6.auto", "1"],
]

#: The golden batch and the golden probes of each state.
GOLDEN: dict[str, tuple[str, list[list[str]]]] = {
    "off": (OFF_BATCH, OFF_PROBES),
    "on": (ON_BATCH, ON_PROBES),
}


# ---- the file ---------------------------------------------------------------


def test_the_ipv6_recipe_loads() -> None:
    """The recipe file of the repo loads: a file that does not load is
    listed with its error and never planned."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert sorted(recipe["params"]) == ["state"]
    assert recipe["params"]["state"]["kind"] == "choice"
    assert recipe["params"]["state"]["values"] == ["off", "on"]


# ---- the golden batches -----------------------------------------------------


def test_the_golden_batch_of_ipv6_off() -> None:
    """With ``state=off`` the recipe resolves to the exact three lines
    that stop the LAN advertisements, the LAN DHCPv6 server and the WAN
    IPv6 client, and to the exact three probes.

    The third probe reads the live interface state: ``ifstatus wan6``
    must report ``up`` as ``false``, so a router whose WAN IPv6 is still
    up after the reload fails the check instead of passing on the uci
    value alone.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve("off")

    assert resolved["uci_batch"] == OFF_BATCH
    assert resolved["probes"] == OFF_PROBES
    assert len(resolved["uci_batch"].splitlines()) == 3
    assert len(resolved["probes"]) == 3


def test_the_golden_batch_of_ipv6_on() -> None:
    """With ``state=on`` the recipe resolves to the exact three lines
    that hand IPv6 out again, and to the exact one probe: the state the
    router is turned off by is not a state it is turned on by, and the
    live ``wan6`` check of ``state=off`` is not among them.
    """
    resolved = _resolve("on")

    assert resolved["uci_batch"] == ON_BATCH
    assert resolved["probes"] == ON_PROBES
    assert len(resolved["uci_batch"].splitlines()) == 3
    assert len(resolved["probes"]) == 1


# ---- the plan path's touched check ------------------------------------------


@pytest.mark.parametrize("state", STATES)
def test_every_golden_batch_passes_the_touched_check(state: str) -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts every golden batch, the seal does
    not refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve(state)

    entries = touched.derive_touched_entries(resolved["uci_batch"])
    assert isinstance(entries, list)

    sealed, manifest_probes = touched.seal_manifest_ids(
        [], entries, extra_probes=resolved["probes"]
    )
    assert sealed == entries

    # the recipe's own probes are sealed with the manifest's, in the same
    # cap: a plan that does not fit is refused, never trimmed
    assert probes.validate_probes(resolved["probes"]) == resolved["probes"]
    assert len(manifest_probes) + len(resolved["probes"]) <= probes.MAX_PROBE_LINES
    assert (
        touched.sealed_probes_bytes(manifest_probes)
        + touched.sealed_probes_bytes(resolved["probes"])
        <= probes.MAX_PROBES_BYTES
    )


# ---- the values a recipe may take -------------------------------------------


def test_a_state_the_choice_does_not_allow_is_refused() -> None:
    """A state that is not one of the values of the choice is refused,
    and the refusal names the param, never the value."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"state": "disabled"})

    message = str(exc.value)
    assert "state" in message, message
    assert "disabled" not in message


def test_a_resolve_that_names_no_state_is_refused() -> None:
    """The state has no default, so a resolve that names none is refused
    by the name of the param, whatever form of ``when`` names it."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {})

    message = str(exc.value)
    assert "state" in message, message


# ---- the no-install decision ------------------------------------------------


@pytest.mark.parametrize("state", STATES)
def test_the_no_install_decision_of_ipv6_is_not_auto(state: str) -> None:
    """Turning IPv6 off or on is not on the list Newton applies itself:
    the change becomes an owner script."""
    batch = _resolve(state)["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
