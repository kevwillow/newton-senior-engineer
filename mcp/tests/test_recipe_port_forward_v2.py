"""The port-forward recipe of the repo, version 2: the exact batches.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned here,
line by line.  A recipe that drifts changes what the router is told to do,
so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is version 2;
* without ``from`` the batch and the probes are version 1's, byte for
  byte: an owner who gives no ``from`` gets the change they had before;
* with ``from`` the batch carries one line more,
  ``set firewall.<name>.src_ip='<from>'``, and the probe list one probe
  more, so only that outside address or network may connect;
* the golden batch is accepted by the touched check the plan path runs on
  the resolved lines (ADR-010), and its probes pass the router's own probe
  grammar;
* a ``from`` that is not an IPv4 network address with a prefix of 1 to 32
  and no host bits is refused by the name of its param, and the value is
  never echoed;
* on a router Newton cannot install on, the change is still an owner
  script, as it was in version 1.

Measured on a real OpenWrt 25.12 router (lab, 2026-12-04): ``src_ip`` on a
redirect renders as ``ip saddr <from> tcp dport <port> ... dnat ip to
<inside>`` in ``dstnat_wan``, so the allowed source connects and any other
source is refused.  fw4 also makes a reflection rule for LAN clients that
has no ``src_ip`` match, so devices inside the LAN still reach the service
through the outside address: that is why the risk stays HIGH.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from newton_mcp.openwrt import noinstall_checks
from newton_mcp import probes
from newton_mcp import recipes as recipes_mod
from newton_mcp.openwrt import touched
from newton_mcp.recipes import RecipeError
from test_recipe_files import FORWARD_BATCH
from test_recipe_files import FORWARD_PROBES
from test_recipe_files import VALUES


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "profiles" / "openwrt" / "manifest.toml"

#: The id of the recipe: the file stem and the ``id`` key are the same.
RECIPE_ID = "port-forward"

#: The five values of version 1: every param of the recipe but ``from``.
V1_VALUES: dict[str, str] = VALUES[RECIPE_ID]

#: The outside source that may connect, as one address.
FROM_HOST = "198.51.100.7/32"

#: The outside source that may connect, as a network.
FROM_NETWORK = "198.51.100.0/24"


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve(values: dict[str, str] | None = None) -> dict:
    """The recipe of the repo, resolved with the values given (the five
    version-1 values when none are given)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, V1_VALUES if values is None else values)


# ---- the golden batches -----------------------------------------------------


#: The golden batch with one outside address: version 1's nine lines plus
#: the line that names the source that may connect.
FORWARD_FROM_BATCH = """\
set firewall.web=redirect
set firewall.web.name='web'
set firewall.web.src='wan'
set firewall.web.src_dport='8080'
set firewall.web.dest='lan'
set firewall.web.dest_ip='192.168.50.30'
set firewall.web.dest_port='80'
set firewall.web.proto='tcp'
set firewall.web.target='DNAT'
set firewall.web.src_ip='198.51.100.7/32'
"""

FORWARD_FROM_PROBES = [
    ["uci-equals", "firewall.web.dest_ip", "192.168.50.30"],
    ["uci-equals", "firewall.web.src_dport", "8080"],
    ["uci-equals", "firewall.web.src_ip", "198.51.100.7/32"],
]

#: The golden batch with an outside network: the same lines, with the
#: network in the place of the one address.
FORWARD_FROM_NETWORK_BATCH = """\
set firewall.web=redirect
set firewall.web.name='web'
set firewall.web.src='wan'
set firewall.web.src_dport='8080'
set firewall.web.dest='lan'
set firewall.web.dest_ip='192.168.50.30'
set firewall.web.dest_port='80'
set firewall.web.proto='tcp'
set firewall.web.target='DNAT'
set firewall.web.src_ip='198.51.100.0/24'
"""

FORWARD_FROM_NETWORK_PROBES = [
    ["uci-equals", "firewall.web.dest_ip", "192.168.50.30"],
    ["uci-equals", "firewall.web.src_dport", "8080"],
    ["uci-equals", "firewall.web.src_ip", "198.51.100.0/24"],
]


# ---- the file ---------------------------------------------------------------


def test_the_port_forward_recipe_loads_and_is_version_2() -> None:
    """The recipe file of the repo loads and says it is version 2: a file
    that does not load is listed with its error and never planned."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 2
    assert sorted(recipe["params"]) == [
        "from",
        "inside_ip",
        "inside_port",
        "name",
        "outside_port",
        "proto",
    ]
    # the new param is optional: an empty default leaves it out
    assert recipe["params"]["from"]["kind"] == "net4"
    assert recipe["params"]["from"]["default"] == ""


# ---- the golden batches -----------------------------------------------------


def test_without_a_from_the_batch_and_the_probes_are_version_1s() -> None:
    """An owner who gives no ``from`` gets the change they had before: the
    step and the check that need ``from`` are dropped, so the batch and
    the probes are version 1's, byte for byte."""
    resolved = _resolve()

    assert resolved["uci_batch"] == FORWARD_BATCH
    assert resolved["probes"] == FORWARD_PROBES


def test_the_golden_batch_of_the_port_forward_with_a_from() -> None:
    """The recipe resolves to the exact batch and the exact probes when
    one outside address may connect: version 1's nine lines plus the
    ``src_ip`` line, and the two probes of version 1 plus the probe that
    reads ``src_ip`` back.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.
    """
    resolved = _resolve(dict(V1_VALUES, **{"from": FROM_HOST}))

    assert resolved["uci_batch"] == FORWARD_FROM_BATCH
    assert resolved["probes"] == FORWARD_FROM_PROBES
    assert len(resolved["uci_batch"].splitlines()) == 10
    assert len(resolved["probes"]) == 3


def test_a_from_network_works_the_same_way() -> None:
    """A whole outside network may connect as well as one address: the
    batch and the probes are the same, with the network in the place of
    the address."""
    resolved = _resolve(dict(V1_VALUES, **{"from": FROM_NETWORK}))

    assert resolved["uci_batch"] == FORWARD_FROM_NETWORK_BATCH
    assert resolved["probes"] == FORWARD_FROM_NETWORK_PROBES
    assert len(resolved["uci_batch"].splitlines()) == 10
    assert len(resolved["probes"]) == 3


# ---- the plan path's touched check ------------------------------------------


def test_the_golden_batch_passes_the_touched_check() -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts the golden batch, the seal does not
    refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve(dict(V1_VALUES, **{"from": FROM_HOST}))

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


# ---- the values the recipe may take -----------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        # no prefix at all
        "198.51.100.7",
        # host bits set below the prefix
        "198.51.100.7/24",
        # a prefix no IPv4 network has
        "198.51.100.0/33",
    ],
)
def test_a_from_that_is_not_a_network_is_refused(value: str) -> None:
    """A ``from`` that is not an IPv4 network address with a prefix of 1
    to 32 and no host bits is refused, and the refusal names the param,
    never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(V1_VALUES, **{"from": value}))

    message = str(exc.value)
    assert "from" in message, message
    assert value not in message, message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_is_an_owner_script_as_in_version_1() -> None:
    """A port forward opens a service to the internet, so it is not on the
    list Newton applies itself on a router it cannot install on: the change
    becomes an owner script, with ``from`` as without it."""
    for values in (V1_VALUES, dict(V1_VALUES, **{"from": FROM_HOST})):
        batch = _resolve(values)["uci_batch"]

        auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

        assert auto is False, reason
