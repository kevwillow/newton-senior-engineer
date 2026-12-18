"""The admin-lan-only recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and its loaded record carries the no-install refusal
  and the reason the owner reads;
* one golden test: the exact ``uci_batch`` and the exact probes, from the
  synthetic LAN address of the tests;
* the golden batch is accepted by the touched check the plan path runs on
  the resolved lines (ADR-010), and its probes pass the router's own probe
  grammar;
* a value its kind refuses is refused by the name of its param, and the
  value itself is never echoed;
* every delete in the recipe follows a set of the same path in the same
  step: a delete of a missing entry fails the whole uci batch on a stock
  router (measured on lab-r1).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from newton_mcp import probes
from newton_mcp import recipes as recipes_mod
from newton_mcp.openwrt import touched
from newton_mcp.recipes import RecipeError
from test_recipe_files import _deletes_without_a_set


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "profiles" / "openwrt" / "manifest.toml"

#: The id of the recipe: the file stem and the ``id`` key are the same.
RECIPE_ID = "admin-lan-only"

#: The router's own LAN address of the tests (a documentation address).
LAN_IP = "192.168.50.1"

#: The values of the recipe: a full set, every param given.
VALUES: dict[str, str] = {
    "lan_ip": LAN_IP,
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


ADMIN_LAN_ONLY_BATCH = """\
set uhttpd.main.listen_http='192.168.50.1:80'
delete uhttpd.main.listen_http
add_list uhttpd.main.listen_http='192.168.50.1:80'
set uhttpd.main.listen_https='192.168.50.1:443'
delete uhttpd.main.listen_https
add_list uhttpd.main.listen_https='192.168.50.1:443'
set uhttpd.main.redirect_https='1'
"""

ADMIN_LAN_ONLY_PROBES = [
    ["listen", "tcp", "192.168.50.1", "443", "uhttpd", "present"],
    ["listen", "tcp", "wildcard", "443", "uhttpd", "absent"],
    ["uci-equals", "uhttpd.main.redirect_https", "1"],
]


# ---- the file ---------------------------------------------------------------


def test_the_admin_lan_only_recipe_loads() -> None:
    """The recipe file of the repo loads, and the record it loads into
    carries the no-install refusal and the reason the owner reads.

    The web service is Newton's own channel in no-install mode, so the
    recipe refuses there instead of becoming an owner script.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert sorted(recipe["params"]) == ["lan_ip"]
    assert recipe["noinstall"] == "refuse"
    assert recipe["noinstall_reason"], recipe["noinstall_reason"]


# ---- the golden batch -------------------------------------------------------


def test_the_golden_batch_of_the_admin_lan_only_recipe() -> None:
    """The recipe resolves to the exact batch and the exact probes.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.  The web page answers on that LAN address only
    (the listener is present there and absent on the wildcard), and plain
    HTTP moves to HTTPS.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == ADMIN_LAN_ONLY_BATCH
    assert resolved["probes"] == ADMIN_LAN_ONLY_PROBES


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


def test_a_lan_address_of_three_numbers_is_refused() -> None:
    """A LAN address that is not four dotted numbers is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve({"lan_ip": "192.168.50"})

    message = str(exc.value)
    assert "lan_ip" in message, message
    assert "192.168.50" not in message


def test_a_lan_address_with_a_port_is_refused() -> None:
    """A LAN address that carries a port is refused: the recipe takes the
    address alone, and the refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve({"lan_ip": "192.168.50.1:80"})

    message = str(exc.value)
    assert "lan_ip" in message, message
    assert "192.168.50.1:80" not in message


# ---- the uci lines the recipe may use ---------------------------------------


def test_every_delete_in_the_recipe_follows_a_set_of_its_path() -> None:
    """Every delete of the recipe follows a set of the same path in the
    same step.

    A delete of a missing entry fails the whole uci batch on a stock
    router (measured on lab-r1): ``uci batch`` rejects every line of the
    batch when one of them deletes an entry that is not there.  The two
    deletes here drop the stock listeners so the add_list lines replace
    them, and each one follows a set of the path it deletes.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    offenders = [
        offender
        for step in recipe["steps"]
        for offender in _deletes_without_a_set(step["text"].splitlines())
    ]

    assert not offenders, offenders
    # the rule above is not vacuous: the recipe really does delete
    assert "delete uhttpd.main.listen_http" in recipe["steps"][0]["text"]
    assert "delete uhttpd.main.listen_https" in recipe["steps"][0]["text"]
