"""The zone-no-internet recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.

The rules these tests hold:

* the recipe file loads, and its one param is the choice it declares;
* one golden test: the exact one-line ``uci_batch``, the exact probes,
  the resolved ``requires_set`` and the resolved ``suggest_rule``, from
  a full set of synthetic values;
* the other value of the choice resolves every guest to iot;
* the golden batch is accepted by the touched check the plan path runs
  on the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a zone the choice does not allow is refused by the name of the param,
  never by the value;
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

#: The recipe these tests pin.
RECIPE_ID = "zone-no-internet"

#: The values of the recipe: a full set, every param given.
VALUES: dict[str, dict[str, str]] = {RECIPE_ID: {"zone": "guest"}}


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


# ---- the golden batch ------------------------------------------------------


ZONE_OFFLINE_BATCH = """\
delete firewall.guest_fwd
"""

ZONE_OFFLINE_PROBES = [
    ["uci-unset", "firewall.guest_fwd"],
]

#: The UCI path the plan needs to find before it stages the delete: a zone
#: LuCI made has an anonymous forwarding, so it is refused.
ZONE_OFFLINE_REQUIRES_SET = ["firewall.guest_fwd.dest"]

ZONE_OFFLINE_SUGGEST_RULE = "newton-rules add <device> guest-offline guest blocked internet --label 'the guest network cannot reach the internet'"

#: The same recipe for the other network of the choice.
IOT_OFFLINE_BATCH = """\
delete firewall.iot_fwd
"""

IOT_OFFLINE_PROBES = [
    ["uci-unset", "firewall.iot_fwd"],
]

IOT_OFFLINE_REQUIRES_SET = ["firewall.iot_fwd.dest"]

IOT_OFFLINE_SUGGEST_RULE = "newton-rules add <device> iot-offline iot blocked internet --label 'the iot network cannot reach the internet'"


def _resolve(recipe_id: str) -> dict:
    """The recipe of the repo, resolved with its golden values."""
    recipe = recipes_mod.load_recipe(recipe_id)
    return recipes_mod.resolve(recipe, VALUES[recipe_id])


# ---- the file --------------------------------------------------------------


def test_the_zone_no_internet_recipe_loads() -> None:
    """The file of the repo loads, and its one param is the choice the
    recipe declares."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["params"]["zone"]["kind"] == "choice"
    assert recipe["params"]["zone"]["values"] == ["guest", "iot"]


# ---- the golden batch ------------------------------------------------------


def test_the_golden_batch_of_the_zone_no_internet_recipe() -> None:
    """The recipe resolves to the exact batch, the exact probes, the exact
    requires_set and the exact suggested rule.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve(RECIPE_ID)

    assert resolved["uci_batch"] == ZONE_OFFLINE_BATCH
    assert resolved["uci_batch"].splitlines() == ["delete firewall.guest_fwd"]
    assert resolved["probes"] == ZONE_OFFLINE_PROBES
    assert resolved["requires_set"] == ZONE_OFFLINE_REQUIRES_SET
    assert resolved["suggest_rule"] == ZONE_OFFLINE_SUGGEST_RULE


def test_the_iot_zone_resolves_every_guest_to_iot() -> None:
    """The other value of the choice names the iot forwarding everywhere:
    in the batch, in the check, in the requires_set and in the suggested
    rule."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    resolved = recipes_mod.resolve(recipe, {"zone": "iot"})

    assert resolved["uci_batch"] == IOT_OFFLINE_BATCH
    assert resolved["probes"] == IOT_OFFLINE_PROBES
    assert resolved["requires_set"] == IOT_OFFLINE_REQUIRES_SET
    assert resolved["suggest_rule"] == IOT_OFFLINE_SUGGEST_RULE
    assert "guest" not in resolved["uci_batch"]
    assert "guest" not in resolved["suggest_rule"]
    assert all("guest" not in field for probe in resolved["probes"] for field in probe)
    assert all("guest" not in path for path in resolved["requires_set"])


# ---- the plan path's touched check ------------------------------------------


def test_the_golden_batch_passes_the_touched_check() -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts the golden batch, the seal does not
    refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve(RECIPE_ID)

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


# ---- the values the recipe refuses ------------------------------------------


def test_a_zone_the_choice_does_not_allow_is_refused() -> None:
    """A zone outside the choice is refused, and the refusal names the
    param and never the value."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"zone": "lan"})

    message = str(exc.value)
    assert "zone" in message, message
    assert "lan" not in message, message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_zone_no_internet_is_not_auto() -> None:
    """Taking a firewall forwarding away is not on the list Newton applies
    itself: the change becomes an owner script."""
    batch = _resolve(RECIPE_ID)["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
