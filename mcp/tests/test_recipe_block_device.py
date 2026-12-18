"""The block-device recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is the recipe it says it is;
* one golden test: the exact ``uci_batch`` and the exact probes, from a
  full set of synthetic values;
* the zone the device is in names the source zone of the rule and the
  fw4 chain the check reads;
* the golden batch is accepted by the touched check the plan path runs
  on the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a value its kind refuses is refused by the name of its param, and the
  value itself is never echoed;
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
RECIPE_ID = "block-device"

#: A synthetic MAC address (the documentation shape).
MAC = "02:00:00:00:00:01"

#: The values of the recipe: a full set, every param given.
VALUES: dict[str, str] = {
    "name": "kids_tablet",
    "mac": MAC,
    "zone": "lan",
}


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve(values: dict[str, str] | None = None) -> dict:
    """The recipe of the repo, resolved with the values given (the golden
    values when none are given)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, VALUES if values is None else values)


# ---- the golden batch -------------------------------------------------------


BLOCK_BATCH = """\
set firewall.kids_tablet=rule
set firewall.kids_tablet.name='Block-kids_tablet'
set firewall.kids_tablet.src='lan'
set firewall.kids_tablet.src_mac='02:00:00:00:00:01'
set firewall.kids_tablet.dest='wan'
set firewall.kids_tablet.proto='all'
set firewall.kids_tablet.target='REJECT'
"""

BLOCK_PROBES = [
    ["uci-equals", "firewall.kids_tablet.target", "REJECT"],
    ["uci-equals", "firewall.kids_tablet.src_mac", "02:00:00:00:00:01"],
    [
        "nft-rule",
        "inet",
        "fw4",
        "forward_lan",
        "present",
        "jump reject_to_wan",
        "Block-kids_tablet",
    ],
]

#: The batch and the probes of a device in another zone: the same rule,
#: with the source zone and the fw4 chain of that zone.
GUEST_BATCH = """\
set firewall.kids_tablet=rule
set firewall.kids_tablet.name='Block-kids_tablet'
set firewall.kids_tablet.src='guest'
set firewall.kids_tablet.src_mac='02:00:00:00:00:01'
set firewall.kids_tablet.dest='wan'
set firewall.kids_tablet.proto='all'
set firewall.kids_tablet.target='REJECT'
"""

GUEST_PROBES = [
    ["uci-equals", "firewall.kids_tablet.target", "REJECT"],
    ["uci-equals", "firewall.kids_tablet.src_mac", "02:00:00:00:00:01"],
    [
        "nft-rule",
        "inet",
        "fw4",
        "forward_guest",
        "present",
        "jump reject_to_wan",
        "Block-kids_tablet",
    ],
]


# ---- the file ---------------------------------------------------------------


def test_the_block_device_recipe_loads() -> None:
    """The recipe file of the repo loads: a file that does not load is
    listed with its error and never planned."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert sorted(recipe["params"]) == ["mac", "name", "zone"]


# ---- the golden batch -------------------------------------------------------


def test_the_golden_batch_of_the_block_device_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == BLOCK_BATCH
    assert resolved["probes"] == BLOCK_PROBES


def test_a_device_in_another_zone_is_blocked_from_that_zone() -> None:
    """The zone the device is in names the source zone of the rule and the
    fw4 chain the check reads: a device in the guest zone is blocked from
    the guest zone, so the rule reads ``src='guest'`` and the nft-rule
    check reads ``forward_guest``."""
    resolved = _resolve(dict(VALUES, zone="guest"))

    assert resolved["uci_batch"] == GUEST_BATCH
    assert resolved["probes"] == GUEST_PROBES
    assert "set firewall.kids_tablet.src='guest'" in resolved["uci_batch"]
    assert "set firewall.kids_tablet.src='lan'" not in resolved["uci_batch"]
    assert ["nft-rule", "inet", "fw4", "forward_guest", "present",
            "jump reject_to_wan", "Block-kids_tablet"] in resolved["probes"]


# ---- the plan path's touched check ------------------------------------------


def test_the_golden_batch_passes_the_touched_check() -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts the golden batch, the seal does
    not refuse it, and the recipe's probes pass the router's own probe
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


# ---- the values a recipe may take -------------------------------------------


def test_a_mac_that_is_not_six_hex_pairs_is_refused() -> None:
    """A MAC address that is not six hex pairs separated by colons is
    refused, and the refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, mac="02:00:00:00:00"))

    message = str(exc.value)
    assert "mac" in message, message
    assert "02:00:00:00:00" not in message


def test_a_section_name_with_a_space_is_refused() -> None:
    """A section name that is not a UCI section name is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, name="kids tablet"))

    message = str(exc.value)
    assert "name" in message, message
    assert "kids tablet" not in message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_block_device_is_not_auto() -> None:
    """A firewall rule that rejects one device is not on the list Newton
    applies itself: the change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
