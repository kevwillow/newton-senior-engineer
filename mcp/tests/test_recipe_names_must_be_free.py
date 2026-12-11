"""Every recipe that names a new UCI section after a param refuses a name the
router already holds.

``set dhcp.{name}=host`` with ``name=lan`` would retype the LAN's DHCP pool
into a host entry; the router would take it as an edit of a section it has.
So each section an unconditional step creates under a param's name is in the
recipe's ``requires_unset``: the plan reads it first and is refused when it is
there (the maintainer, 2026-12-09: refuse any existing name, as static-route does).

A step with ``when`` runs only for some values and ``requires_unset`` has no
``when``, so its sections are left out: the plan refuses only a name it
would write.  The guard reads every recipe file the repo ships, so a new
recipe that forgets the line fails here.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from newton_mcp import recipes as recipes_mod

MANIFEST = Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "manifest.toml"

#: ``set config.section=type`` where the section name holds one or more
#: placeholders; the type may be quoted, and trailing blanks are allowed.
NEW_NAMED_SECTION = re.compile(
    r"^set ([a-z0-9_]+\.[a-z0-9_]*(?:\{[a-z][a-z0-9_]*\}[a-z0-9_]*)+)=['\"]?[a-z0-9_-]+['\"]?[ \t]*$",
    re.M,
)


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _recipe_ids() -> list[str]:
    import os

    os.environ.setdefault("NEWTON_MANIFEST", str(MANIFEST))
    return sorted(p.stem for p in recipes_mod.recipes_dir().glob("*.toml"))


def _created_named_sections(recipe: dict) -> list[str]:
    found: list[str] = []
    for step in recipe["steps"]:
        if step.get("when"):
            continue
        found += NEW_NAMED_SECTION.findall(step["text"])
    return found


@pytest.mark.parametrize("recipe_id", _recipe_ids())
def test_each_section_named_after_a_param_must_be_absent(recipe_id: str) -> None:
    recipe = recipes_mod.load_recipe(recipe_id)
    missing = [p for p in _created_named_sections(recipe) if p not in recipe["requires_unset"]]
    assert missing == [], f"{recipe_id} creates {missing} without requires_unset"


#: The sections each recipe that names one after a param must find absent (2026-12-09).
EXPECTED = {
    "block-device": ["firewall.{name}"],
    "block-device-schedule": ["firewall.{name}"],
    "zone-allow": ["firewall.{name}"],
    "port-forward": ["firewall.{name}"],
    "dhcp-reservation": ["dhcp.{name}"],
    "dns-alias": ["dhcp.{name}"],
    "dns-host": ["dhcp.{name}"],
    "static-route": ["network.{name}"],
    "wireguard": ["network.{peer}"],
    "force-dns": ["firewall.{zone}_dnsredir"],
    "lan-to-zone": ["firewall.lan_{zone}"],
    "guest-network": [
        "network.{purpose}_dev", "network.{purpose}", "dhcp.{purpose}",
        "firewall.{purpose}_zone", "firewall.{purpose}_fwd",
        "firewall.{purpose}_dhcp", "firewall.{purpose}_dns",
    ],
}


@pytest.mark.parametrize("recipe_id", sorted(EXPECTED))
def test_the_pinned_requires_unset_of_each_named_section_recipe(recipe_id: str) -> None:
    """The guard above finds these by regex; this pins them by hand, so a
    regex that stops matching cannot pass the guard on nothing."""
    recipe = recipes_mod.load_recipe(recipe_id)
    assert _created_named_sections(recipe) == EXPECTED[recipe_id]
    assert recipe["requires_unset"] == EXPECTED[recipe_id]


@pytest.mark.parametrize(
    "line, section",
    [
        ("set firewall.{name}=rule", "firewall.{name}"),
        ("set network.{peer}=wireguard_wg0", "network.{peer}"),
        ("set network.wg0_{peer}=wireguard_wg0", "network.wg0_{peer}"),
        ("set firewall.{zone2}_x=rule", "firewall.{zone2}_x"),
        ("set firewall.{name}_v6=rule", "firewall.{name}_v6"),
        ("set firewall.{a}_{b}=rule", "firewall.{a}_{b}"),
        ("set firewall.{name}='rule'", "firewall.{name}"),
        ("set wireless.{purpose}_wifi=wifi-iface  ", "wireless.{purpose}_wifi"),
    ],
)
def test_the_guard_finds_every_form_of_a_named_section(line: str, section: str) -> None:
    assert NEW_NAMED_SECTION.findall(line) == [section]


@pytest.mark.parametrize(
    "line",
    ["set firewall.{name}.src='lan'", "set network.wg0=interface", "add_list firewall.{zone}_zone.network='x'"],
)
def test_the_guard_skips_options_fixed_names_and_lists(line: str) -> None:
    assert NEW_NAMED_SECTION.findall(line) == []
