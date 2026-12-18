"""The block-device-schedule recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is the recipe it says it is;
* one golden test: the exact ``uci_batch`` and the exact probes, from a
  full set of synthetic values;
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
RECIPE_ID = "block-device-schedule"

#: A synthetic MAC address (the documentation shape).
MAC = "02:00:00:00:00:01"

#: The values of the recipe: a full set, every param given.
VALUES: dict[str, str] = {
    "name": "kids_tablet",
    "mac": MAC,
    "zone": "lan",
    "start": "21:00:00",
    "stop": "23:59:59",
    "days": "mon tue wed thu fri",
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


SCHEDULE_BATCH = """\
set firewall.kids_tablet=rule
set firewall.kids_tablet.name='Block-kids_tablet'
set firewall.kids_tablet.src='lan'
set firewall.kids_tablet.src_mac='02:00:00:00:00:01'
set firewall.kids_tablet.dest='wan'
set firewall.kids_tablet.proto='all'
set firewall.kids_tablet.target='REJECT'
set firewall.kids_tablet.start_time='21:00:00'
set firewall.kids_tablet.stop_time='23:59:59'
set firewall.kids_tablet.weekdays='mon tue wed thu fri'
"""

SCHEDULE_PROBES = [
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
    ["uci-equals", "firewall.kids_tablet.start_time", "21:00:00"],
    ["uci-equals", "firewall.kids_tablet.weekdays", "mon tue wed thu fri"],
]


# ---- the file ---------------------------------------------------------------


def test_the_block_device_schedule_recipe_loads() -> None:
    """The recipe file of the repo loads: a file that does not load is
    listed with its error and never planned."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert sorted(recipe["params"]) == ["days", "mac", "name", "start", "stop", "zone"]


# ---- the golden batch -------------------------------------------------------


def test_the_golden_batch_of_the_block_device_schedule_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == SCHEDULE_BATCH
    assert resolved["probes"] == SCHEDULE_PROBES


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


def test_a_start_time_that_is_not_a_time_of_day_is_refused() -> None:
    """A start time that is not a time of ``hh:mm:ss`` is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, start="24:00:00"))

    message = str(exc.value)
    assert "start" in message, message
    assert "24:00:00" not in message


def test_a_stop_time_without_seconds_is_refused() -> None:
    """A stop time that is not two digits, two digits and two digits is
    refused, and the refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, stop="9:00"))

    message = str(exc.value)
    assert "stop" in message, message
    assert "9:00" not in message


def test_a_day_named_twice_is_refused() -> None:
    """A weekday list that names the same day twice is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, days="mon mon"))

    message = str(exc.value)
    assert "days" in message, message
    assert "mon mon" not in message


def test_a_day_that_is_not_a_weekday_name_is_refused() -> None:
    """A weekday list that names something other than the seven lower-case
    weekday names is refused, and the refusal names the param, never the
    value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, days="monday"))

    message = str(exc.value)
    assert "days" in message, message
    assert "monday" not in message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_block_device_schedule_is_not_auto() -> None:
    """A firewall rule that rejects one device in a window is not on the
    list Newton applies itself: the change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
