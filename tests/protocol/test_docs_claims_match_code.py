"""Text that states a fact is tied to the fact it states.

Each test pins one claim that was wider than the code or older than the
tree: the safety claims scoped to the opt-in Active Directory build mode,
the serial script, the terminal approval, the doctor's kept variables, the
audit log path, the lab runner's scenario directory, the recipe restore
path and the status lines of the dev README, the two design docs on
a raw-command tool, the dual-WAN lab check and the AD undo claim of the
READMEs.
"""

import re
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RELEASE_SRC = REPO / "docs/release/README-1.0.md"
RELEASE_README = RELEASE_SRC if RELEASE_SRC.exists() else REPO / "README.md"

RAW_TOOL = "newton_raw_command"
DESIGN_DOCS = ("docs/design/AGENTS.md", "docs/design/07-MCP-AND-SKILLS-INTERFACE.md")
#: what a sentence that names the tool, or a raw-command tool, may not say
EXISTS_CLAIMS = ("exists behind", "feature-flagged", "feature flag", "lab profile only", "lab-only", "off by default")


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


def _sentences_naming_raw_tool(rel: str) -> list[str]:
    """The sentences of one file that name the tool or a raw-command tool."""
    flat = _flat(REPO / rel)
    found = [s for s in re.split(r"(?<=[.!?])\s+", flat) if RAW_TOOL in s or "raw-command" in s]
    assert found, f"{rel} does not say whether a raw-command tool ships"
    return found


@pytest.mark.parametrize("rel", DESIGN_DOCS)
def test_design_docs_say_no_raw_command_tool_ships(rel):
    """The design called `newton_raw_command` a lab-only tool behind a feature flag. No such tool or flag was built, so every sentence that names it says it is not shipped."""
    for sentence in _sentences_naming_raw_tool(rel):
        assert "no raw-command tool ships" in sentence.lower(), sentence
        for claim in EXISTS_CLAIMS:
            assert claim not in sentence.lower(), sentence


def test_no_raw_command_tool_or_flag_is_built():
    """What the design docs say: no registered tool, and nothing in the code trees, carries that name."""
    import asyncio

    from newton_mcp import server

    names = [tool.name for tool in asyncio.run(server.mcp.list_tools())]
    assert RAW_TOOL not in names
    assert not [name for name in names if "raw" in name]
    for folder in ("mcp/newton_mcp", "lab", "scripts", "device", "commands", "profiles"):
        for path in (REPO / folder).rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts:
                assert b"raw_command" not in path.read_bytes(), path


def test_never_claims_name_the_ad_build_mode_exception():
    """build mode reboots servers, installs roles and writes GPOs with no undo."""
    text = _flat(RELEASE_README)
    assert "outside the opt-in build mode" in text
    assert "stops for your approval at a checkpoint instead" in text
    for path in ("SECURITY.md", "README.md", "docs/FEATURES.md"):
        flat = _flat(REPO / path)
        if path != "README.md" or RELEASE_README != REPO / "README.md":
            assert "outside the opt-in Active Directory build mode" in flat, path
    skill = _flat(REPO / "SKILL.md")
    assert "**no tool that runs arbitrary commands**, reboots," not in skill
    assert "outside AD build mode none reboots" not in skill
    # the RouterOS (CHR) undo is a reboot into the backup; the text names it
    assert "no tool reboots a device except the RouterOS (CHR) undo and the opt-in AD build mode" in skill


def test_release_readme_build_mode_lists_the_password_reset_and_account_delete():
    text = _flat(RELEASE_README)
    assert "resets the built-in administrator's password and deletes its own temporary build account" in text


UNDO_LINE = "- **The undo is armed on the device before it writes.**"
#: the READMEs of a tree: the release one, and the dev one when the tree keeps both
README_OPENINGS = [RELEASE_README] + ([REPO / "README.md"] if RELEASE_README != REPO / "README.md" else [])
AD_UNDO_CLAIM = re.compile(
    r"On Active Directory, outside the opt-in (Active Directory )?build mode, "
    r"the domain controller arms its own undo before it writes, for every change but an unlock, "
    r"which has nothing to put back\."
)
#: (helper on the domain controller, the one verb its arming skips, how it arms, how it writes)
DC_HELPERS = (
    pytest.param(
        "mcp/newton_mcp/ad/collector/newton-ad-samba-write",
        'if verb != "unlock":',
        'arm_undo(txid, int(request["window"]))',
        "write_after(directory, request)",
        id="samba",
    ),
    pytest.param(
        "mcp/newton_mcp/ad/collector/write.ps1",
        "if ([string]$Request['verb'] -ne 'unlock') {",
        "Register-NewtonUndoTask -Txid $txid -UndoAt $undoAt",
        "Invoke-NewtonWrite -Request $Request -Resolved $resolved -Adapter $Adapter",
        id="windows",
    ),
)


@pytest.mark.parametrize("path", README_OPENINGS, ids=lambda p: str(p.relative_to(REPO)))
def test_readme_scopes_the_ad_undo_claim_to_outside_build_mode(path):
    """Build mode writes on the new domain controllers with no undo armed, so the claim that the DC arms its own undo for every change but an unlock holds outside the opt-in build mode only."""
    found = [line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith(UNDO_LINE)]
    assert len(found) == 1, path
    assert AD_UNDO_CLAIM.search(found[0]), found[0]
    assert "On Active Directory the domain controller arms its own undo" not in found[0]


@pytest.mark.parametrize("rel,skip,arm,write", DC_HELPERS)
def test_the_dc_helpers_arm_the_undo_before_the_write_for_every_verb_but_unlock(rel, skip, arm, write):
    """The fact the READMEs state: each helper arms its undo at one place of its apply, skips it for unlock alone, and arms it before the write is sent."""
    src = (REPO / rel).read_text(encoding="utf-8")
    assert src.count(arm) == 1, rel
    assert re.search(re.escape(skip) + r"\s*(?:try\s*\{\s*)?" + re.escape(arm), src), rel
    assert src.index(arm) < src.index(write), rel
    from newton_mcp.ad.write import request

    assert "unlock" in request.VERBS


WH_TEST = "test_dualwan_scenario_effect_sets_wh_vars_from_batch"
WH_TEST_FILE = REPO / "lab/tests/test_dualwan_budget.py"


def _skill_row(start: str) -> str:
    """The one table row of SKILL.md that begins with *start*."""
    rows = [line for line in (REPO / "SKILL.md").read_text(encoding="utf-8").splitlines() if line.startswith(start)]
    assert len(rows) == 1, start
    return rows[0]


def test_skill_dualwan_row_names_the_test_that_ties_wh_vars_to_the_batch():
    """The WH_* copy at the top of a dual-WAN scenario's effect cmd is tied to that scenario's batch by one lab test. `wh_budget` only computes the budget from those values, so it is not the evidence for the match."""
    row = _skill_row("| Dual-WAN health tool |")
    # the match claim names the test that enforces it ...
    assert f"match the batch or `{WH_TEST}` fails" in row
    # ... and no longer points at the budget helper as its evidence
    assert "match the scenario batch (`lab/dualwan-lib.sh:wh_budget`)" not in row
    assert "(lab-tested; `lab/dualwan-lib.sh:wh_budget`)" not in row
    assert "budgeted by `lab/dualwan-lib.sh:wh_budget`" in row
    # the named test exists, compares the copy with the batch, and covers the scenarios the row names
    lab_tests = WH_TEST_FILE.read_text(encoding="utf-8")
    body = lab_tests.split(f"def {WH_TEST}(")[1].split("\n# ---- ")[0]
    assert "_parse_batch_setting(batch" in body and "got == expected" in body
    budgeted = lab_tests.split("BUDGETED = {")[1].split("}")[0]
    for name in re.findall(r"`(dw-\d\d)`", row):
        assert f'"{name}-' in budgeted, name
    # and the helper the row does name is the one the lab library exports
    lib = (REPO / "lab/dualwan-lib.sh").read_text(encoding="utf-8")
    assert re.search(r"^wh_budget\(\)\s*\{", lib, re.MULTILINE)


def test_skill_install_text_keeps_its_limits():
    """the remedy for the shell-startup risk and the doctor's limit stay."""
    skill = _flat(REPO / "SKILL.md")
    assert 'Full protection needs the agent to run as a separate Unix user (docs/design/04, "Install bootstrap")' in skill
    assert "removes inherited variables only and cannot defend against a shell the agent controls" in skill


def test_release_readme_does_not_say_no_tool_can_express_a_firewall_flush():
    text = _flat(RELEASE_README)
    assert "No Newton tool can express them" not in text
    assert "guard rail, not a sandbox" in text
    assert "refuses the known forms" not in text
    assert "sent as typed" in text


def test_release_readme_scopes_ask_twice_to_the_dialog():
    text = _flat(RELEASE_README)
    assert "HIGH changes ask twice in the Claude Code dialog (the terminal asks once)" in text


def test_security_scope_names_the_rpcd_owner_commands():
    text = _flat(REPO / "SECURITY.md")
    doc = (REPO / "mcp/newton_mcp/openwrt/rpcd_cli.py").read_text(encoding="utf-8")
    for name in ("owner-check", "owner-print", "owner-finish", "owner-cleanup"):
        assert name in text, name
        assert f"``{name}``" in doc.split('"""')[1], name


def test_doctor_docs_list_every_kept_variable():
    names = ("PATH", "HOME", "TERM", "SSH_AUTH_SOCK", "LANG", "DEBUG", "CLAUDE_CODE_DEBUG", "SUDO_USER")
    doctor = (REPO / "scripts/newton-doctor").read_text(encoding="utf-8")
    allow = re.search(r"local -a allowlist=\(([^)]*)\)", doctor).group(1).split()
    header = " ".join(doctor.split("set -uo pipefail")[0].replace("#", " ").split())
    skill = _flat(REPO / "SKILL.md")
    for name in names:
        assert name in allow, name
        assert name in header, name
        assert f"`{name}`" in skill, name


def test_skill_gives_the_installed_audit_log_path():
    skill = _flat(REPO / "SKILL.md")
    assert "/var/lib/newton/state/mcp-audit.log" in skill
    assert "~/.local/state/newton/mcp-audit.log" in skill


def test_testing_method_says_the_runner_reads_one_scenario_directory():
    text = _flat(REPO / "docs/TESTING-METHOD.md")
    assert "every `lab/scenarios/*.toml` and `lab/scenarios/openwrt/*.toml`" not in text
    assert "one scenario directory" in text and "--scenarios" in text
    runner = (REPO / "lab/newton-lab-test.py").read_text(encoding="utf-8")
    assert 'directory.glob("*.toml")' in runner


def test_zone_no_internet_risk_names_a_restore_that_works():
    """guest-network refuses while the guest network exists, so it cannot restore."""
    recipe = tomllib.loads((REPO / "profiles/openwrt/recipes/zone-no-internet.toml").read_text())
    assert "guest-network restores" not in recipe["risk"]
    assert "newton_plan_undo" in recipe["risk"]


def test_roadmap_points_the_sdk_port_at_the_2_0_0_section():
    road = _flat(REPO / "docs/ROADMAP.md")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "SDK 2.x port is in `CHANGELOG.md` Unreleased" not in road
    assert "## [2.0.0]" in changelog


def test_dev_readme_counts_match_the_tree():
    readme = REPO / "README.md"
    if not (RELEASE_SRC.exists() and readme.exists()):
        pytest.skip("no separate dev README in this tree")
    text = _flat(readme)
    from newton_mcp import guided

    items = len(guided.AUDIT_ITEMS)
    words = {6: "six", 7: "seven", 8: "eight"}
    assert f"fixed {words[items]}-item read-only audit" in text
    # a dated result of one run: a scenario added later was not in it
    assert "The 107 scenarios it held on 2026-12-18 all passed in one run" in text
    assert len(list((REPO / "lab/scenarios-pulsar").glob("*.toml"))) >= 107
    assert "(see \"Test counts as of 2026-10-24\" above)" not in text
    assert "the blast radius, the recovery card and the network map) are not built" not in text


def test_features_describes_the_ad_build_config_and_its_installed_path():
    text = _flat(REPO / "docs/FEATURES.md")
    assert "ad-build.toml" in text
    assert "/var/lib/newton/.config/newton/ad-build.toml" in text
    skill = _flat(REPO / "SKILL.md")
    assert "ad-build.toml" in skill.split("### Build mode")[1].split("## Other platforms")[0]
    doc = (REPO / "mcp/newton_mcp/ad/build/config.py").read_text(encoding="utf-8").split('"""')[1]
    assert "/var/lib/newton/.config/newton" in doc
    assert "beside the\ninventory" not in doc
