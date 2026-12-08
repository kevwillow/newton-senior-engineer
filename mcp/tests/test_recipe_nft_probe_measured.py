"""Every nft-rule probe a shipped recipe gives matches the rule fw4 really prints.

The router's nft-rule probe (match_count in newton-router) needs its positive
texts in the line in the order the probe gives them. fw4 prints the verdict
before the comment, so a probe that names the comment first never matches and
the router rolls the change back at its deadline. The lines below are the real
`nft list chain inet fw4 forward_lan` output of lab-r1 (OpenWrt 25.12.5,
nftables 1.1.6), measured 2026-12-08 with each recipe's uci lines applied.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

RECIPES = Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "recipes"

MEASURED = {
    "block-device": (
        {"name": "rc_block", "zone": "lan"},
        "ether saddr 02:00:00:00:00:62 counter packets 0 bytes 0 "
        'jump reject_to_wan comment "!fw4: Block-rc_block"',
    ),
    "block-device-schedule": (
        {"name": "rc_sched", "zone": "lan"},
        'ether saddr 02:00:00:00:00:63 meta hour "00:00"-"23:59:59" meta day '
        '{ "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", '
        '"Saturday" } counter packets 0 bytes 0 jump reject_to_wan comment '
        '"!fw4: Block-rc_sched"',
    ),
    "lan-to-zone": (
        {"zone": "guest"},
        'jump accept_to_guest comment "!fw4: Accept lan to guest forwarding"',
    ),
}


def _holds(line: str, texts: list[str]) -> bool:
    """match_count's rule: each positive text after the one before it, a !text nowhere."""
    rest = line
    for text in texts:
        if text.startswith("!"):
            if text[1:] in line:
                return False
            continue
        at = rest.find(text)
        if at < 0:
            return False
        rest = rest[at + len(text):]
    return True


def _nft_rule_probes(recipe_id: str, values: dict[str, str]) -> list[list[str]]:
    data = tomllib.loads((RECIPES / f"{recipe_id}.toml").read_text(encoding="utf-8"))
    fill = lambda s: re.sub(r"\{(\w+)\}", lambda m: values[m.group(1)], s)
    return [[fill(a) for a in c["probe"]] for c in data.get("checks", [])
            if c["probe"][0] == "nft-rule"]


def test_every_recipe_with_an_nft_rule_probe_has_a_measured_line() -> None:
    have = {p.stem for p in RECIPES.glob("*.toml")
            if '"nft-rule"' in p.read_text(encoding="utf-8")}
    assert have == set(MEASURED)


@pytest.mark.parametrize("recipe_id", sorted(MEASURED))
def test_the_nft_rule_probe_matches_the_line_fw4_prints(recipe_id: str) -> None:
    values, line = MEASURED[recipe_id]
    probes = _nft_rule_probes(recipe_id, values)
    assert probes
    for probe in probes:
        assert probe[1:4] == ["inet", "fw4", "forward_lan"]
        assert probe[4] == "present"
        assert _holds(line, probe[5:]), probe
