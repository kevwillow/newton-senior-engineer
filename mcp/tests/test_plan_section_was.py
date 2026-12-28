"""MCP side: the plan's sealed ``SECTION-WAS`` lines are read strictly.

The router program judges a retyped section by its COMMITTED type as well as by its
staged one, and says so in a ``section-was <cfg> <section> <committed type>`` line of
the seal reply.  ``scripts/owrt-change.sh plan`` echoes it as
``SECTION-WAS <rest>`` before the ``----- diff -----`` block.  The host reads it:

* a well-formed line becomes one ``(cfg, section, committed type)`` entry in the
  parsed plan's ``sections_was``, in plan order;
* a plan with no such line (a router program that prints none) gives ``[]``;
* anything else that starts with the word -- a wrong token count, a bad character,
  a double or trailing space, the program's empty marker ``-``, an over-long type,
  a prefix with no space, a lower-case spelling -- refuses the plan: ``parse_plan``
  returns ``None`` and ``plan()`` takes its "planning failed" path;
* a line for a section the same head has no ``SECTION`` line for, and a repeated
  ``(cfg, section)``, refuse the plan too;
* the diff block cannot forge any of it (only the head is read);
* the parsed key never reaches the plan record, the plan hash or the tool result.

The pairs below are the router program's own, as the plan prints them: the
``SECTION`` line carries the STAGED type, the ``SECTION-WAS`` line the committed one.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from exhelp import explained

from test_undo_server import (  # noqa: F401  (tests dir is on sys.path)
    AGENT,
    LAB_DEVICE,
    LAB_HOST,
    _confirmed_change,
    _install_fake_script,
    configured,
)

from newton_mcp import server


SID = "fd595e20f2cd6c2b928fe3156f82d5db"
FIXTURE = Path(__file__).parent / "fixtures" / "plan_output.txt"
DIFF_MARKER = "----- diff -----"

# (cfg, section, staged type, committed type) -- the router's own retype pairs
PAIRS = [
    ("network", "lan", "foo", "interface"),
    ("network", "br_lan", "interface", "device"),
    ("network", "vlan10", "interface", "bridge-vlan"),
    ("firewall", "lanzone", "foo", "zone"),
]


def _pair_lines(pair) -> list[str]:
    """The two plan lines the router's seal reply produces for one retyped section."""
    cfg, section, staged, committed = pair
    return [
        f"SECTION {cfg} {section} {staged} -",
        f"SECTION-WAS {cfg} {section} {committed}",
    ]


def _output(lines=(), *, in_diff: str = "") -> str:
    """The fixture plan output with ``lines`` spliced before the diff marker."""
    text = FIXTURE.read_text()
    head, tail = text.split(DIFF_MARKER, 1)
    if lines:
        head = head.rstrip("\n") + "\n" + "\n".join(lines) + "\n"
    if in_diff:
        tail = tail.replace("\n", "\n" + in_diff + "\n", 1)
    return head + DIFF_MARKER + tail


# a sealed SECTION-WAS line reaches the parsed plan; the SECTION lines stay SECTION lines.
@pytest.mark.parametrize("pair", PAIRS, ids=[f"{p[0]}.{p[1]}" for p in PAIRS])
def test_a_section_was_line_is_parsed_into_sections_was(pair):
    cfg, section, staged, committed = pair
    parsed = server.parse_plan(_output(_pair_lines(pair)))
    assert parsed is not None
    assert parsed["sections_was"] == [(cfg, section, committed)]
    assert parsed["sections"] == [
        "dhcp skilltest host-reservation skilltest",
        f"{cfg} {section} {staged} -",
    ]


# a router program that prints no such line is accepted: the key is an empty list and
# nothing else about the parsed plan moves.
def test_a_plan_without_section_was_lines_has_an_empty_sections_was():
    parsed = server.parse_plan(FIXTURE.read_text())
    assert parsed is not None
    assert parsed["sections_was"] == []
    assert set(parsed) == {
        "staged_check", "session_id", "base_hash", "diff", "backup_path",
        "touched_configs", "probes_count", "probes_sha", "profile",
        "sections", "leash", "approval_required", "digest", "sections_was",
    }
    assert parsed["session_id"] == SID
    assert parsed["base_hash"] == "8" * 64
    assert parsed["digest"] == "3" * 64
    assert parsed["probes_count"] == 2
    assert parsed["probes_sha"] == "1" * 64
    assert parsed["profile"] == "lab"
    assert parsed["approval_required"] is False
    assert parsed["touched_configs"] == ["dhcp"]
    assert parsed["sections"] == ["dhcp skilltest host-reservation skilltest"]
    assert parsed["leash"] == ["wan-rule firewall.wan_rule.src"]
    assert parsed["staged_check"] == {
        "fw4": "not-checked", "reason": "no-report", "not_checked": ["dhcp"],
    }
    assert parsed["diff"].splitlines() == [
        "dhcp.skilltest='host'",
        "dhcp.skilltest.name='skilltest'",
        "dhcp.skilltest.mac='02:00:00:00:00:99'",
        "dhcp.skilltest.ip='192.0.2.99'",
    ]
    assert parsed["backup_path"].endswith(".tar.gz")


# two retyped sections keep the order the plan printed them in.
def test_two_section_was_lines_keep_plan_order():
    parsed = server.parse_plan(_output(_pair_lines(PAIRS[1]) + _pair_lines(PAIRS[2])))
    assert parsed is not None
    assert parsed["sections_was"] == [
        ("network", "br_lan", "device"),
        ("network", "vlan10", "bridge-vlan"),
    ]


# anything that starts with the word and is not exactly the grammar refuses the plan.
MALFORMED = [
    ("too few tokens", "SECTION-WAS network lan"),
    ("too many tokens", "SECTION-WAS network lan interface extra"),
    ("bad character in the config", "SECTION-WAS net!work lan interface"),
    ("bad character in the section", "SECTION-WAS network la$n interface"),
    ("bad character in the type", "SECTION-WAS network lan inter%face"),
    ("double space", "SECTION-WAS network  lan interface"),
    ("trailing space", "SECTION-WAS network lan interface "),
    ("the empty marker as a type", "SECTION-WAS network lan -"),
    ("over-long type", "SECTION-WAS network lan " + "a" * 65),
    ("no space after the word", "SECTION-WASX network lan interface"),
    ("lower case", "section-was network lan interface"),
]


@pytest.mark.parametrize(("why", "line"), MALFORMED, ids=[why for why, _ in MALFORMED])
def test_a_malformed_section_was_line_refuses_the_plan(why, line):
    assert server.parse_plan(_output(["SECTION network lan foo -", line])) is None


# the router prints the line right after its section line: a line with no SECTION line
# for the same (cfg, section) in the same head is refused, never guessed.
def test_a_section_was_line_without_a_section_line_refuses_the_plan():
    assert server.parse_plan(_output(["SECTION-WAS network lan interface"])) is None


# one committed type per section: a repeated (cfg, section) is refused.
def test_a_duplicate_section_was_line_refuses_the_plan():
    parsed = server.parse_plan(_output([
        "SECTION network lan foo -",
        "SECTION-WAS network lan interface",
        "SECTION-WAS network lan interface",
    ]))
    assert parsed is None


# a type line written through a @type[N] selector the staged view does not resolve:
# the router shows the committed type on the section line AND prints section-was with
# it, so equal types are legitimate and parse.
def test_a_section_was_equal_to_the_shown_type_is_accepted():
    parsed = server.parse_plan(_output([
        "SECTION network br_lan device -",
        "SECTION-WAS network br_lan device",
    ]))
    assert parsed is not None
    assert parsed["sections_was"] == [("network", "br_lan", "device")]


# diff text cannot forge a committed type: only the head is read.
def test_a_section_was_line_in_the_diff_block_is_not_read():
    parsed = server.parse_plan(_output(in_diff="SECTION-WAS network lan interface"))
    assert parsed is not None
    assert parsed["sections_was"] == []


def test_a_section_line_in_the_diff_block_cannot_legitimise_a_section_was_line():
    """A head SECTION-WAS line is an orphan unless the HEAD has the section line.

    The (config, section) keys a SECTION-WAS line may name are collected from
    the head alone, so a plan whose only SECTION line for that key sits inside
    the diff block is refused: the diff block cannot vouch for a section the
    router's own fact lines never named.
    """
    output = _output(["SECTION-WAS network lan interface"], in_diff="SECTION network lan foo -")
    assert server.parse_plan(output) is None


@pytest.fixture
def configured_lab(tmp_path, monkeypatch):
    inventory = tmp_path / "devices-lab.toml"
    inventory.write_text(
        '[devices.quasar]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\nprofile = "lab"\nlab = true\n'
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _retype_output(*, with_was: bool) -> str:
    """A plan output for ``set network.br_lan=interface`` over a committed bridge device."""
    lines = ["SECTION network br_lan interface -"]
    if with_was:
        lines.append("SECTION-WAS network br_lan device")
    return (
        "BACKUP /tmp/fake.tar (2 config files)\n"
        f"STAGED session={SID}\n"
        f"BASEHASH {'b' * 64}\n"
        f"PROBES 0 {'a' * 64}\n"
        "PROFILE lab\n"
        + "".join(f"{line}\n" for line in lines)
        + "APPROVAL not-required\n"
        f"PLANDIGEST {'d' * 64}\n"
        f"{DIFF_MARKER}\n"
        "network.br_lan='interface'\n"
        "----------------\n"
    )


def _answer_the_network_config(monkeypatch):
    """The plan reads the network config, to check it for a route: br_lan is a device there."""
    read = server.NewtonService.read

    def answer(self, device_name, command, *args, **kwargs):
        if command != "uci show network":
            return read(self, device_name, command, *args, **kwargs)
        shown = {"stdout": "network.br_lan=device\nnetwork.br_lan.name='br-lan'\n", "stderr": ""}
        return {
            "exit_code": 0,
            "truncated": False,
            **{
                stream: {"kind": "untrusted-device-data", "source": f"{device_name}:read", "text": text}
                for stream, text in shown.items()
            },
        }

    monkeypatch.setattr(server.NewtonService, "read", answer)


def _plan(monkeypatch, output: str, batch: str):
    _answer_the_network_config(monkeypatch)
    monkeypatch.setattr(
        server.NewtonService,
        "run_script",
        lambda *a, **k: subprocess.CompletedProcess([], 0, output, ""),
    )
    return server.NewtonService().plan("quasar", batch, **explained(batch))


# the parsed key is the host's own working value: it is in no result and no record.
def test_a_section_was_line_never_appears_in_the_plan_result_or_record(configured_lab, monkeypatch):
    batch = "set network.br_lan=interface"
    planned = _plan(monkeypatch, _retype_output(with_was=True), batch)
    assert "sections_was" not in planned
    assert "SECTION-WAS" not in json.dumps(planned)
    saved = json.loads((configured_lab / "state" / "plans" / f"{SID}.json").read_text())
    assert "sections_was" not in saved
    assert "SECTION-WAS" not in json.dumps(saved)
    assert saved["router_sections"] == ["network br_lan interface -"]


# end to end: the committed type the router reported is what makes the retyped bridge
# device a layer-2 change on the host.
def test_a_plan_that_retypes_a_bridge_device_requires_approval(configured_lab, monkeypatch):
    batch = "set network.br_lan=interface"
    planned = _plan(monkeypatch, _retype_output(with_was=True), batch)
    assert planned["requires_approval"] is True
    assert any(reason.startswith("bridge-member:") for reason in planned["approval_reasons"]), planned["approval_reasons"]
    assert any("layer-2" in reason for reason in planned["approval_reasons"]), planned["approval_reasons"]
    # the same plan without the SECTION-WAS line: the staged type alone was free
    without = _plan(monkeypatch, _retype_output(with_was=False), batch)
    assert without["requires_approval"] is False
    assert without["approval_reasons"] == []


# end to end: a line that is not the grammar stops the plan before any record exists.
def test_a_malformed_section_was_line_stops_the_plan_before_any_record(configured_lab, monkeypatch):
    batch = "set network.br_lan=interface"
    output = _retype_output(with_was=True).replace(
        "SECTION-WAS network br_lan device", "SECTION-WAS network  br_lan device"
    )
    with pytest.raises(server.NewtonError):
        _plan(monkeypatch, output, batch)
    plans = configured_lab / "state" / "plans"
    assert not plans.exists() or list(plans.glob("*.json")) == []


def test_an_undo_plan_is_judged_by_the_committed_type_too(configured, monkeypatch):
    """An undo plan's seal with a SECTION-WAS line is judged by the committed type.

    ``newton_plan_undo`` plans through the branch that also hands the undo's
    deleted values to the policy, so the committed types the seal reported have
    to reach that call as well: an undo plan whose seal shows a section retyped
    from ``device`` to ``interface`` gets the reasons and the approval verdict a
    normal plan of the very same seal gets.
    """
    _original, current = _confirmed_change(configured, device=LAB_DEVICE, host=LAB_HOST)
    _install_fake_script(
        monkeypatch,
        current,
        plan_diff="network.br_lan='interface'",
        plan_section="SECTION network br_lan interface -\nSECTION-WAS network br_lan device",
    )

    _answer_the_network_config(monkeypatch)

    undo = server.NewtonService().plan_undo(LAB_DEVICE, SID, AGENT, True)
    undo_record = json.loads(
        (configured / "state" / "plans" / f"{undo['session_id']}.json").read_text()
    )
    normal = server.NewtonService().plan(
        LAB_DEVICE, undo_record["uci_batch"], **explained(undo_record["uci_batch"])
    )

    assert undo["requires_approval"] is True, undo["approval_reasons"]
    assert any(reason.startswith("bridge-member:") for reason in undo["approval_reasons"]), undo["approval_reasons"]
    assert any("layer-2" in reason for reason in undo["approval_reasons"]), undo["approval_reasons"]
    assert undo["risk"] == normal["risk"] == "critical"
    assert undo["requires_approval"] == normal["requires_approval"]
    assert undo["approval_reasons"] == normal["approval_reasons"]
