"""The dns-alias recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is one of the files Newton ships, so what it resolves to is
pinned here, line by line.  A recipe that drifts changes what the router
is told to do, so the whole batch and the whole probe list are written
out.

The rules these tests hold:

* the recipe file loads, and it is listed with no error, never skipped
  silently;
* the golden test: the exact ``uci_batch`` and the exact probes, from a
  full set of synthetic values;
* the golden batch is accepted by the touched check the plan path runs on
  the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a value its kind refuses is refused by the name of its param, and the
  value itself is never echoed back;
* on a router Newton cannot install on, the change is an owner script: a
  ``cname`` section is in no class Newton applies itself.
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

#: The recipe these tests read.
RECIPE_ID = "dns-alias"

#: The values of the golden test: a full set, every param given.
VALUES: dict[str, str] = {
    "name": "files_alias",
    "alias": "files.lan",
    "target": "nas.lan",
}

#: The golden batch: one ``cname`` section, the alias and its target.
DNS_ALIAS_BATCH = """\
set dhcp.files_alias=cname
set dhcp.files_alias.cname='files.lan'
set dhcp.files_alias.target='nas.lan'
"""

#: The golden probes: the target option, and the line dnsmasq's own
#: generated conf holds.
DNS_ALIAS_PROBES = [
    ["uci-equals", "dhcp.files_alias.target", "nas.lan"],
    ["conf-has", "dnsmasq", "line", "present", "cname=files.lan,nas.lan"],
]


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve() -> dict:
    """The recipe of the repo, resolved with its golden values."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, VALUES)


def _refusal(values: dict[str, str]) -> str:
    """The message of the refusal these values end in."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, values)
    return str(exc.value)


# ---- the file ---------------------------------------------------------------


def test_the_dns_alias_recipe_loads() -> None:
    """The recipe file of the repo loads, with the params it declares.

    A file that does not load is listed with its error, never skipped:
    the owner sees that a recipe file is broken.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1
    assert recipe["risk"].startswith("LOW")
    assert {
        name: spec["kind"] for name, spec in recipe["params"].items()
    } == {"name": "name", "alias": "hostname", "target": "hostname"}

    listed = recipes_mod.list_recipes("openwrt")
    entry = next(item for item in listed if item["id"] == RECIPE_ID)
    assert "error" not in entry, entry


# ---- the golden batch -------------------------------------------------------


def test_the_golden_batch_of_the_dns_alias_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == DNS_ALIAS_BATCH
    assert resolved["probes"] == DNS_ALIAS_PROBES


# ---- the plan path's touched check ------------------------------------------


def test_the_golden_batch_of_the_dns_alias_passes_the_touched_check() -> None:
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


# ---- the refusals -----------------------------------------------------------


def test_an_alias_with_a_space_is_refused_by_the_name_of_its_param() -> None:
    """A hostname of lower-case labels carries no space: the refusal names
    the param ``alias``, and the value is never echoed back."""
    message = _refusal(dict(VALUES, alias="files lan"))

    assert "param alias" in message, message
    assert "files lan" not in message


def test_an_empty_target_is_refused_by_the_name_of_its_param() -> None:
    """A target nobody gave is not a hostname either: the refusal names the
    param ``target``."""
    message = _refusal(dict(VALUES, target=""))

    assert "param target" in message, message


def test_a_section_name_with_a_dot_is_refused_by_the_name_of_its_param() -> None:
    """A UCI section name carries no dot: the refusal names the param
    ``name``, and the value is never echoed back."""
    message = _refusal(dict(VALUES, name="files.alias"))

    assert "param name" in message, message
    assert "files.alias" not in message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_dns_alias_is_not_auto() -> None:
    """A ``cname`` section is in no class Newton applies itself on a router
    it cannot install on: the change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
    assert reason.startswith(noinstall_checks.OWNER_SCRIPT_REASON), reason
