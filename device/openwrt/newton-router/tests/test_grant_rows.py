"""The host's table of changes an easy grant covers, against the router's seal.

``mcp/tests/grant_rows.py`` holds each covered batch with the ``section``
lines the router prints for it, and the host's tests build their plan records
from those lines.  This module runs the seal for every row, so a line in the
table that the router does not print fails here.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from leash_corpus import SCENARIOS, SCENARIO_IDS, base_config
from leash_model import Scenario, Sec

sys.path.append(str(Path(__file__).resolve().parents[4] / "mcp" / "tests"))
from grant_rows import COMMITTED, FAULTS, LEASHES, ROWS, diff_of  # noqa: E402
from newton_mcp.router_output import parse_plan  # noqa: E402


def _scenario(row, profile):
    committed = {
        config: [Sec(typ, name, **options) for typ, name, options in sections]
        for config, sections in COMMITTED.items()
    }
    ops = [
        ("newsec", op[1], Sec(op[2][0], None, **op[2][1]), op[3]) if op[0] == "newsec" else op
        for op in row.ops
    ]
    return Scenario(committed, ops, profile=profile)


@pytest.mark.parametrize("profile", sorted(LEASHES))
@pytest.mark.parametrize("row", ROWS, ids=[row.name for row in ROWS])
def test_the_router_prints_the_lines_the_grant_table_holds(router, row, profile):
    router.use_leash_uci()
    result = router.sealed_scenario(_scenario(row, profile))

    assert (result.rc, result.err) == (0, ""), result.out
    assert "\n".join(_scenario(row, profile).build()["changes"]) == diff_of(row)
    lines = result.out.splitlines()
    assert [line[len("section "):] for line in lines if line.startswith("section ")] == row.sections
    assert [line[len("section-was "):] for line in lines if line.startswith("section-was ")] == []
    assert [line[len("leash "):] for line in lines if line.startswith("leash ")] == LEASHES[profile]


def _printed(out, word):
    return [line[len(word) + 1:] for line in out.splitlines() if line.startswith(word + " ")]


@pytest.mark.parametrize("fault", FAULTS, ids=[fault.name for fault in FAULTS])
def test_the_router_prints_the_lines_the_fault_table_holds(router, fault):
    router.use_leash_uci()
    result = router.sealed_scenario(_scenario(fault, "lab"))

    assert (result.rc, result.err) == (0, ""), result.out
    assert _printed(result.out, "section") == fault.sections
    assert _printed(result.out, "section-was") == fault.sections_was
    assert _printed(result.out, "leash") == fault.leash


# ---- the host reads every line the program prints ------------------------------

def _as_the_wrapper_prints(out):
    """A seal reply as ``owrt-change.sh`` echoes it: the word in capitals, the rest cut at 120."""
    lines = ["BACKUP /tmp/fake.tar.gz (2 config files)", "STAGED session=" + "0" * 32, "BASEHASH " + "b" * 64]
    for line in out.splitlines():
        word, _, rest = line.partition(" ")
        if word == "digest":
            lines.append("PLANDIGEST " + rest)
        elif word == "probes":
            lines.append("PROBES " + rest)
        elif word in ("profile", "approval", "section", "section-was", "leash"):
            lines.append(f"{word.upper()} {rest[:120]}")
    return "\n".join([*lines, "----- diff -----", "dhcp.x='host'", "----------------", ""])


def _host_reads(out):
    parsed = parse_plan(_as_the_wrapper_prints(out))
    assert parsed is not None, out
    assert parsed["leash"] == _printed(out, "leash")
    assert parsed["sections"] == [line[:120] for line in _printed(out, "section")]


@pytest.mark.parametrize("index", range(len(SCENARIOS)), ids=SCENARIO_IDS)
def test_the_host_reads_every_line_of_the_leash_table(router, index):
    _name, ops, _expect, profile, zones = SCENARIOS[index]
    router.use_leash_uci()
    result = router.sealed_scenario(Scenario(base_config(), ops, profile=profile, zones=zones, mode="index"))

    assert (result.rc, result.err) == (0, ""), result.out
    _host_reads(result.out)


@pytest.mark.parametrize("mode", ["index", "id"])
@pytest.mark.parametrize("profile", sorted(LEASHES))
@pytest.mark.parametrize("row", [*ROWS, *FAULTS], ids=[row.name for row in [*ROWS, *FAULTS]])
def test_the_host_reads_every_line_of_the_grant_tables(router, row, profile, mode):
    router.use_leash_uci()
    scenario = _scenario(row, profile)
    scenario.mode = mode
    result = router.sealed_scenario(scenario)

    assert (result.rc, result.err) == (0, ""), result.out
    _host_reads(result.out)


def test_the_host_reads_a_section_line_longer_than_the_wrapper_prints(router):
    long = "n" * 70
    router.use_leash_uci()
    scenario = Scenario({}, [("newsec", "dhcp", Sec("host", name=long), "s" * 64)], profile="lab")
    result = router.sealed_scenario(scenario)

    assert (result.rc, result.err) == (0, ""), result.out
    assert len(_printed(result.out, "section")[0]) > 120
    _host_reads(result.out)
