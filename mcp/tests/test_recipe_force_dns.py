"""The force-dns recipe file of the repo: the exact batches it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is
told to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads;
* one golden test per shape: without ``dot`` the batch is the eight
  redirect lines and the redirect probe alone, and with ``dot=block``
  it is the same eight lines plus the seven DNS-over-TLS lines, with
  both probes;
* the zone reaches every section name, every rule name and every
  ``src``;
* every golden batch is accepted by the touched check the plan path
  runs on the resolved lines (ADR-010), and its probes pass the
  router's own probe grammar;
* a zone the ``name`` kind refuses is refused by the name of the param,
  and the value is never echoed;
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

#: The id of the recipe these tests pin.
RECIPE_ID = "force-dns"


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


# ---- the values ------------------------------------------------------------


#: The values of the redirect alone: the zone, and no ``dot``.
VALUES = {"zone": "lan"}

#: The values of the redirect with DNS over TLS refused as well.
DOT_VALUES = {"zone": "lan", "dot": "block"}

#: The same job on another zone.
GUEST_DOT_VALUES = {"zone": "guest", "dot": "block"}


# ---- the golden batches ----------------------------------------------------


FORCE_DNS_BATCH = """\
set firewall.lan_dnsredir=redirect
set firewall.lan_dnsredir.name='Redirect-DNS-lan'
set firewall.lan_dnsredir.src='lan'
set firewall.lan_dnsredir.target='DNAT'
set firewall.lan_dnsredir.proto='tcp udp'
set firewall.lan_dnsredir.src_dport='53'
set firewall.lan_dnsredir.dest_port='53'
set firewall.lan_dnsredir.family='any'
"""

FORCE_DNS_PROBES = [
    ["uci-equals", "firewall.lan_dnsredir.target", "DNAT"],
]

#: The golden batch with ``dot=block``: the eight redirect lines plus the
#: seven lines of the rule that refuses port 853 to the internet.
FORCE_DNS_DOT_BATCH = """\
set firewall.lan_dnsredir=redirect
set firewall.lan_dnsredir.name='Redirect-DNS-lan'
set firewall.lan_dnsredir.src='lan'
set firewall.lan_dnsredir.target='DNAT'
set firewall.lan_dnsredir.proto='tcp udp'
set firewall.lan_dnsredir.src_dport='53'
set firewall.lan_dnsredir.dest_port='53'
set firewall.lan_dnsredir.family='any'
set firewall.lan_nodot=rule
set firewall.lan_nodot.name='Block-DoT-lan'
set firewall.lan_nodot.src='lan'
set firewall.lan_nodot.dest='wan'
set firewall.lan_nodot.proto='tcp'
set firewall.lan_nodot.dest_port='853'
set firewall.lan_nodot.target='REJECT'
"""

FORCE_DNS_DOT_PROBES = [
    ["uci-equals", "firewall.lan_dnsredir.target", "DNAT"],
    ["uci-equals", "firewall.lan_nodot.target", "REJECT"],
]

#: The same batch on the guest zone: every section name, every rule name
#: and every ``src`` carries the zone the owner named.
GUEST_FORCE_DNS_DOT_BATCH = """\
set firewall.guest_dnsredir=redirect
set firewall.guest_dnsredir.name='Redirect-DNS-guest'
set firewall.guest_dnsredir.src='guest'
set firewall.guest_dnsredir.target='DNAT'
set firewall.guest_dnsredir.proto='tcp udp'
set firewall.guest_dnsredir.src_dport='53'
set firewall.guest_dnsredir.dest_port='53'
set firewall.guest_dnsredir.family='any'
set firewall.guest_nodot=rule
set firewall.guest_nodot.name='Block-DoT-guest'
set firewall.guest_nodot.src='guest'
set firewall.guest_nodot.dest='wan'
set firewall.guest_nodot.proto='tcp'
set firewall.guest_nodot.dest_port='853'
set firewall.guest_nodot.target='REJECT'
"""


def _resolve(values: dict[str, str]) -> dict:
    """The recipe of the repo, resolved with the values given."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, values)


# ---- the file --------------------------------------------------------------


def test_the_force_dns_recipe_loads() -> None:
    """The recipe file of the repo loads, and it is the job it says.

    A file that does not load is a broken file the owner never sees, so
    the header, the two params, the two steps and the two checks are
    what the loader returns.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1
    assert sorted(recipe["params"]) == ["dot", "zone"]
    assert recipe["params"]["zone"]["default"] == "lan"
    assert recipe["params"]["dot"]["default"] == ""
    assert len(recipe["steps"]) == 2
    assert len(recipe["checks"]) == 2


# ---- the golden batches ----------------------------------------------------


def test_the_golden_batch_without_dot() -> None:
    """Without ``dot`` the recipe resolves to the redirect alone.

    The whole text is pinned: the eight lines fw4 renders as the
    redirect in ``dstnat_<zone>``, and the one probe that proves it.
    """
    resolved = _resolve(VALUES)

    assert resolved["uci_batch"] == FORCE_DNS_BATCH
    assert resolved["probes"] == FORCE_DNS_PROBES


def test_the_golden_batch_with_dot() -> None:
    """With ``dot=block`` the step and the check that need it are used.

    The batch is the eight redirect lines followed by the seven lines
    of the rule that refuses port 853 to the internet, and both probes
    are there.
    """
    resolved = _resolve(DOT_VALUES)

    assert resolved["uci_batch"] == FORCE_DNS_DOT_BATCH
    assert resolved["probes"] == FORCE_DNS_DOT_PROBES


# ---- the zone --------------------------------------------------------------


def test_the_zone_reaches_every_section_name_and_src() -> None:
    """``zone=guest`` moves the whole job to the guest zone.

    Every section name, every rule name and every ``src`` carries the
    zone the owner named, and nothing of the default zone is left.
    """
    resolved = _resolve(GUEST_DOT_VALUES)

    assert resolved["uci_batch"] == GUEST_FORCE_DNS_DOT_BATCH
    assert "lan" not in resolved["uci_batch"]
    assert resolved["probes"] == [
        ["uci-equals", "firewall.guest_dnsredir.target", "DNAT"],
        ["uci-equals", "firewall.guest_nodot.target", "REJECT"],
    ]


# ---- the plan path's touched check ------------------------------------------


@pytest.mark.parametrize("values", [VALUES, DOT_VALUES], ids=["without-dot", "with-dot"])
def test_every_golden_batch_passes_the_touched_check(values: dict[str, str]) -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts every golden batch, the seal does
    not refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve(values)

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


def test_a_zone_that_is_not_a_section_name_is_refused() -> None:
    """A zone the ``name`` kind refuses is refused by the name of the
    param, and the value itself is never echoed back."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"zone": "my zone"})

    message = str(exc.value)
    assert "zone" in message, message
    assert "my zone" not in message, message


# ---- the no-install decision ------------------------------------------------


@pytest.mark.parametrize("values", [VALUES, DOT_VALUES], ids=["without-dot", "with-dot"])
def test_the_no_install_decision_of_a_force_dns_is_not_auto(
    values: dict[str, str],
) -> None:
    """A firewall redirect and a firewall rule are not on the list Newton
    applies itself: the change becomes an owner script."""
    batch = _resolve(values)["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
    assert reason.startswith(noinstall_checks.OWNER_SCRIPT_REASON), reason
