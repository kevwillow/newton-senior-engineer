"""The zone-allow recipe file of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): this is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the recipe loads, and it is listed without an error;
* the golden test: the exact ``uci_batch`` and the exact probes, from a
  full set of synthetic values;
* another protocol changes the proto line and nothing else;
* the golden batch is accepted by the touched check the plan path runs on
  the resolved lines (ADR-010), and its probes pass the router's own probe
  grammar;
* a value the recipe refuses is refused by the name of its param, never by
  the value: ``wan`` is not a zone here (that is a port forward), a port is
  1 to 65535, and the address is a dotted IPv4 address;
* on a router Newton cannot install on, the change is an owner script.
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

#: The id of the recipe this file pins.
RECIPE_ID = "zone-allow"


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


# ---- the values ------------------------------------------------------------


#: The values of the recipe: a full set, every param given.
VALUES: dict[str, str] = {
    "name": "hub_to_ha",
    "src": "iot",
    "dest": "lan",
    "dest_ip": "192.168.50.30",
    "port": "8123",
    "proto": "tcp",
}

#: The values the recipe refuses, each with the param it is given for.
REFUSED: tuple[tuple[str, str], ...] = (
    ("src", "wan"),
    ("dest", "wan"),
    ("port", "0"),
    ("port", "65536"),
    ("dest_ip", "192.168.50"),
)


# ---- the golden batch ------------------------------------------------------


ZONE_ALLOW_BATCH = """\
set firewall.hub_to_ha=rule
set firewall.hub_to_ha.name='Allow-hub_to_ha'
set firewall.hub_to_ha.src='iot'
set firewall.hub_to_ha.dest='lan'
set firewall.hub_to_ha.dest_ip='192.168.50.30'
set firewall.hub_to_ha.dest_port='8123'
set firewall.hub_to_ha.proto='tcp'
set firewall.hub_to_ha.target='ACCEPT'
"""

ZONE_ALLOW_PROBES = [
    ["uci-equals", "firewall.hub_to_ha.dest_ip", "192.168.50.30"],
    ["uci-equals", "firewall.hub_to_ha.dest_port", "8123"],
]


def _resolve(values: dict[str, str] | None = None) -> dict:
    """The recipe of the repo, resolved with its golden values (or with
    the golden values and the ones named here)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, dict(VALUES, **(values or {})))


# ---- the file --------------------------------------------------------------


def test_the_zone_allow_recipe_loads() -> None:
    """The recipe file of the repo loads, and it is listed without an error.

    A file that does not load is listed with its error, never skipped: the
    owner sees that a recipe file is broken.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1

    listed = {entry["id"]: entry for entry in recipes_mod.list_recipes("openwrt")}
    assert "error" not in listed[RECIPE_ID], listed[RECIPE_ID]


# ---- the golden batch ------------------------------------------------------


def test_the_golden_batch_of_the_zone_allow_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: a recipe that drifts changes what the router
    is told to do.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == ZONE_ALLOW_BATCH
    assert resolved["probes"] == ZONE_ALLOW_PROBES


def test_another_protocol_changes_only_the_proto_line() -> None:
    """A batch with another protocol differs from the golden one in one
    line, the proto line, and its probes are the golden probes."""
    resolved = _resolve({"proto": "udp"})

    assert resolved["uci_batch"] == ZONE_ALLOW_BATCH.replace(
        "set firewall.hub_to_ha.proto='tcp'",
        "set firewall.hub_to_ha.proto='udp'",
    )
    assert resolved["probes"] == ZONE_ALLOW_PROBES
    # exactly one line differs from the golden batch, and it is the proto line
    changed = [
        line for line in resolved["uci_batch"].splitlines()
        if line not in ZONE_ALLOW_BATCH.splitlines()
    ]
    assert changed == ["set firewall.hub_to_ha.proto='udp'"]


# ---- the plan path's touched check ------------------------------------------


def test_the_golden_batch_passes_the_touched_check() -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts the golden batch, the seal does not
    refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve()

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


# ---- the refusals ----------------------------------------------------------


@pytest.mark.parametrize(("param", "value"), REFUSED)
def test_a_value_the_recipe_refuses_names_its_param(param: str, value: str) -> None:
    """A value the recipe refuses is refused by the name of its param.

    ``wan`` is not a zone of this recipe (that is a port forward), a port
    is 1 to 65535, and the address is a dotted IPv4 address; the refusal
    names the param, never the value.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, dict(VALUES, **{param: value}))

    message = str(exc.value)
    assert param in message, message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_zone_allow_is_not_auto() -> None:
    """A firewall rule that opens one address and port is not on the list
    Newton applies itself: the change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
    assert reason.startswith(noinstall_checks.OWNER_SCRIPT_REASON), reason
