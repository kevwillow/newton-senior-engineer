"""The dns-block-domain recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is
told to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is listed with no error;
* one golden test: the exact ``uci_batch`` (one ``add_list`` line) and
  the exact probes (one ``conf-has`` line that reads dnsmasq's own
  generated conf), from the one domain of the values;
* the golden batch is accepted by the touched check the plan path runs
  on the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a value the ``hostname`` kind refuses is refused by the name of the
  param, and the value itself is never echoed;
* on a router Newton cannot install on, the ``dns`` class covers this
  change and every mandatory check of it can run over the stock groups,
  so Newton applies it itself.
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

#: The id of the recipe these tests hold.
RECIPE_ID = "dns-block-domain"

#: The domain of the golden batch: the documentation shape.
DOMAIN = "ads.example.com"

#: The values of the recipe: a full set, every param given.
VALUES: dict[str, str] = {"domain": DOMAIN}

#: The golden batch: the one line the recipe writes.
DNS_BLOCK_BATCH = """\
add_list dhcp.@dnsmasq[0].address='/ads.example.com/'
"""

#: The golden probes: dnsmasq's own generated conf holds the line.
DNS_BLOCK_PROBES = [
    ["conf-has", "dnsmasq", "line", "present", "address=/ads.example.com/"],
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


# ---- the file --------------------------------------------------------------


def test_the_dns_block_domain_recipe_loads() -> None:
    """The file loads, and it is listed with no error.

    The shape of the file is pinned too: one ``hostname`` param with no
    default, one step and one check.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["title"] == "Block a domain"
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1

    domain = recipe["params"]["domain"]
    assert domain["kind"] == "hostname"
    assert domain["help"] == "The domain to block, like ads.example.com."
    assert "default" not in domain

    assert len(recipe["steps"]) == 1
    assert len(recipe["checks"]) == 1

    listed = recipes_mod.list_recipes("openwrt")
    assert [entry["id"] for entry in listed if "error" in entry] == []
    assert RECIPE_ID in [entry["id"] for entry in listed]


# ---- the golden batch ------------------------------------------------------


def test_the_golden_batch_of_the_dns_block_domain_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: the batch is the single ``add_list`` line
    that names the blocked domain, and the only check reads dnsmasq's
    generated conf, so a batch dnsmasq ignores can never confirm.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == DNS_BLOCK_BATCH
    assert len(resolved["uci_batch"].splitlines()) == 1
    assert resolved["probes"] == DNS_BLOCK_PROBES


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


# ---- the values a param refuses ---------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "ads..example",
        "/etc/passwd",
        "Ads.Example.com",
    ],
)
def test_a_refused_domain_names_the_param(value: str) -> None:
    """A domain the ``hostname`` kind refuses is refused by the name of
    the param, and the value is never echoed back.

    The kind takes lower-case labels only: an empty label, a slash and a
    capital letter are all refused, and the value is not normalised.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"domain": value})

    message = str(exc.value)
    assert message == "param domain: the value is not a hostname of lower-case labels"
    assert "domain" in message
    assert value not in message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_dns_block_domain_is_auto() -> None:
    """The blocked domain is a ``dns`` change of the dnsmasq section, and
    that class is one Newton applies itself on a router it cannot install
    on: its read-back runs as the no-install-only ``uci-list`` probe and
    dnsmasq must still be running, and both can run over the stock
    groups."""
    batch = _resolve()["uci_batch"]

    checks = noinstall_checks.checks_for(batch)
    assert [check.name for check in checks] == ["dns"]
    assert all(check.eligible for check in checks), checks

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is True, reason
    assert reason == noinstall_checks.AUTO_APPLY_REASON
