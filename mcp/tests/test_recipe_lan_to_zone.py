"""The lan-to-zone recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and its one param is the choice between the guest zone
  and the IoT zone;
* one golden test: the exact ``uci_batch`` and the exact probes, from the
  IoT zone;
* the other value of the choice goes through the whole file, and leaves
  nothing of the IoT zone behind;
* the golden batch is accepted by the touched check the plan path runs on
  the resolved lines (ADR-010), and its probes pass the router's own probe
  grammar;
* a zone the recipe does not allow is refused by the name of the param,
  and the value is never echoed;
* on a router Newton cannot install on, the change is an owner script:
  Newton applies only the two classes of its allowlist itself.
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

#: The id of the recipe these tests pin.
RECIPE_ID = "lan-to-zone"


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


# ---- the values ------------------------------------------------------------


#: The golden values: the IoT zone, one of the two the recipe allows.
VALUES: dict[str, str] = {"zone": "iot"}


# ---- the golden batch ------------------------------------------------------


GOLDEN_BATCH = """\
set firewall.lan_iot=forwarding
set firewall.lan_iot.src='lan'
set firewall.lan_iot.dest='iot'
"""

#: The probes of the golden batch: the destination the router must hold,
#: and the rule fw4 renders in the chain of the source zone.
GOLDEN_PROBES = [
    ["uci-equals", "firewall.lan_iot.dest", "iot"],
    [
        "nft-rule", "inet", "fw4", "forward_lan", "present",
        "jump accept_to_iot", "Accept lan to iot forwarding",
    ],
]

#: The same recipe with the other value of the choice.
GUEST_BATCH = """\
set firewall.lan_guest=forwarding
set firewall.lan_guest.src='lan'
set firewall.lan_guest.dest='guest'
"""

GUEST_PROBES = [
    ["uci-equals", "firewall.lan_guest.dest", "guest"],
    [
        "nft-rule", "inet", "fw4", "forward_lan", "present",
        "jump accept_to_guest", "Accept lan to guest forwarding",
    ],
]


def _resolve() -> dict:
    """The recipe of the repo, resolved with its golden values."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, VALUES)


# ---- the file --------------------------------------------------------------


def test_the_recipe_loads() -> None:
    """The file of the repo loads, and it is the lan-to-zone recipe: one
    step, two checks, and one param that is the choice between the guest
    zone and the IoT zone.

    A file that does not load is listed with its error, never skipped.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1
    assert list(recipe["params"]) == ["zone"]
    assert recipe["params"]["zone"]["kind"] == "choice"
    assert recipe["params"]["zone"]["values"] == ["guest", "iot"]
    assert "default" not in recipe["params"]["zone"]
    assert len(recipe["steps"]) == 1
    assert len(recipe["checks"]) == 2

    listed = recipes_mod.list_recipes("openwrt")
    assert not [entry for entry in listed if "error" in entry], listed
    assert RECIPE_ID in [entry["id"] for entry in listed]


# ---- the golden batch ------------------------------------------------------


def test_the_golden_batch_of_the_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == GOLDEN_BATCH
    assert resolved["probes"] == GOLDEN_PROBES


def test_the_guest_zone_resolves_every_iot_to_guest() -> None:
    """The other value of the choice goes through the whole file: the
    section, the destination and both probes name the guest zone, and
    nothing of the IoT zone is left in them."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    resolved = recipes_mod.resolve(recipe, {"zone": "guest"})

    assert resolved["uci_batch"] == GUEST_BATCH
    assert resolved["probes"] == GUEST_PROBES
    assert "iot" not in resolved["uci_batch"]
    assert not [
        field for probe in resolved["probes"] for field in probe if "iot" in field
    ]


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


# ---- the values the recipe allows -------------------------------------------


def test_a_zone_the_recipe_does_not_allow_is_refused() -> None:
    """A zone that is not one of the values the recipe allows is refused,
    and the refusal names the param and never the value: a rejected value
    is not echoed."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"zone": "wan"})

    message = str(exc.value)
    assert "zone" in message, message
    assert "wan" not in message, message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_is_an_owner_script() -> None:
    """A firewall forwarding is not on the list Newton applies itself on
    a router it cannot install on: the change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
    assert reason.startswith(noinstall_checks.OWNER_SCRIPT_REASON), reason
