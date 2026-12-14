"""The recovery card and the blast-radius block of the approval screen (1.6.6 P4).

The card is printed only for a lockout-class OpenWrt plan: one whose
hashed ``reasons`` carry a code of ``policy.LOCKOUT_REASON_CODES``.  It
informs and never refuses (the owner's rulings 2026-12-07).  The block is the
plan's own ``blast_radius`` lines, printed after "Risk reasons:" and
masked like every other line.  The terminal of ``newton-approve`` and
the in-client dialog show the same bytes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from newton_mcp import approve
from newton_mcp import policy

from test_approve import write_plan, write_record
from test_recovery_line import SID, _record, _show

CARD = "RECOVERY CARD: this change can cut you off from the router."

BLAST = [
    "What depends on this change (read from the router at 14:02; names in quotes are the router's):",
    "  network.lan: interface 'lan' (device 'br-lan'): up, 192.168.1.1/24",
    "      Wi-Fi networks on 'lan': 'newton-test-home' (radio0), 3 connected now",
]


def _lockout(code: str) -> list[str]:
    return [f"{code}: a made-up reason text for {code}"]


def _terminal(tmp_path: Path, monkeypatch: Any, capsys: Any, **fields: Any) -> str:
    state, _ = write_plan(tmp_path, monkeypatch)
    write_record(state, _record(**fields))
    return _show(monkeypatch, capsys)


@pytest.fixture(autouse=True)
def _inventory(tmp_path: Path, monkeypatch: Any) -> Path:
    """An inventory with the test device and no console note."""
    path = tmp_path / "devices.toml"
    path.write_text(
        '[devices.quasar]\nplatform="openwrt"\nhost="192.0.2.1"\nuser="root"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    return path


# ---- which plans get the card ------------------------------------------------


def test_the_eight_lockout_codes() -> None:
    assert policy.LOCKOUT_REASON_CODES == frozenset({
        "mgmt-interface", "mgmt-zone", "mgmt-config", "mgmt-route",
        "forwarding-mgmt", "bridge-member", "section-unidentified", "unparsed-change",
    })


@pytest.mark.parametrize("code", sorted(policy.LOCKOUT_REASON_CODES))
def test_every_lockout_code_gets_the_card(tmp_path, monkeypatch, capsys, code) -> None:
    out = _terminal(tmp_path, monkeypatch, capsys, reasons=_lockout(code))
    assert CARD in out.splitlines()


@pytest.mark.parametrize("reasons", [
    ["wan-zone: WAN exposure: change to a wan zone (the section itself): x"],
    ["upnp-on: UPnP is turned on"],
    ["wireless configuration changes require approval"],
    ["mgmt-interfaces: not the code, a longer word"],
    [policy.PROD_REASON],
])
def test_other_reasons_get_no_card(tmp_path, monkeypatch, capsys, reasons) -> None:
    out = _terminal(tmp_path, monkeypatch, capsys, reasons=reasons)
    assert CARD not in out


@pytest.mark.parametrize("reasons", ["mgmt-zone: a string, not a list", [3], [None, "x"], {"a": 1}])
def test_unreadable_reasons_get_the_card(reasons) -> None:
    """A record whose reasons cannot be read is shown the card: an edited
    record never hides it."""
    assert approve.is_lockout_plan({"reasons": reasons})


def test_an_empty_reason_list_gets_no_card() -> None:
    assert not approve.is_lockout_plan({"reasons": []})


@pytest.mark.parametrize("platform", ["vyos", "junos", "routeros", "eos"])
def test_a_vendor_plan_gets_no_card(platform) -> None:
    plan = {"platform": platform, "reasons": _lockout("mgmt-interface"), "timeout_s": 90}
    assert approve.recovery_card_lines(plan) == []


# ---- what the card says --------------------------------------------------------


def test_the_installed_card(tmp_path, monkeypatch, capsys) -> None:
    out = _terminal(
        tmp_path, monkeypatch, capsys, timeout_s=90,
        reasons=_lockout("mgmt-interface"), blast_radius=BLAST,
        backup_path="/var/lib/newton/backups/quasar-1.tar.gz",
    )
    lines = out.splitlines()
    start = lines.index(CARD)
    expected = [
        CARD,
        '  What can be lost: the devices and Wi-Fi networks listed under "What depends on this change".',
        "  Undo deadline: the router puts the old settings back by itself 90s after the apply, unless Newton confirms.",
        "  Backup on this machine: /var/lib/newton/backups/quasar-1.tar.gz",
        "  If you cannot reach the router after the deadline:",
        "    1. Wait two more minutes. The guard also restores if the first restore fails.",
        "    2. Power the router off and on. The guard restores the old settings at boot.",
        "    3. Console: none recorded.",
        "       OpenWrt's failsafe mode (a button pressed while the router boots; the button depends on the",
        "       model) gives a root shell at 192.168.1.1 with the saved settings ignored.",
        "  This card informs only: Newton refuses nothing because of it.",
    ]
    assert lines[start:start + len(expected)] == expected
    # after the recovery line, before the stage expiry
    assert lines.index("If Newton loses contact: the router puts the old settings back by itself 90s after the apply; its guard does it too if that fails, and after a reboot") < start
    assert start < next(i for i, line in enumerate(lines) if line.startswith("Stage expires:"))


def test_the_no_install_card_says_do_not_power_off() -> None:
    plan = {"platform": "openwrt", "mode": "auto", "timeout_s": 120,
            "reasons": _lockout("mgmt-zone"), "device": "quasar"}
    lines = approve.recovery_card_lines(plan)
    assert "    1. Wait two more minutes." in lines
    assert "    2. Do NOT power the router off during the 120s window: a reboot keeps the change." in lines
    assert "       After the window, a reboot changes nothing." in lines
    assert not any("guard" in line for line in lines), lines


def test_the_owner_script_card_says_do_not_power_off() -> None:
    plan = {"platform": "openwrt", "router_leash": "owner-script", "timeout_s": 60,
            "reasons": _lockout("bridge-member"), "device": "quasar"}
    lines = approve.recovery_card_lines(plan)
    assert lines[0] == CARD
    assert "    2. Do NOT power the router off during the 60s window: a reboot keeps the change." in lines


def test_a_card_without_a_block_or_a_bound_backup_says_so() -> None:
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar",
            "reasons": _lockout("mgmt-config"), "backup_path": "/not/bound/without/a/block"}
    lines = approve.recovery_card_lines(plan)
    assert "  What can be lost: unknown (this plan carries no list of what depends on it); see the risk reasons above." in lines
    assert "  Backup on this machine: none bound to this plan" in lines


def test_an_unreadable_timeout_is_unknown() -> None:
    plan = {"platform": "openwrt", "timeout_s": "90", "device": "quasar",
            "reasons": _lockout("mgmt-route")}
    assert "  Undo deadline: unknown (the plan's timeout cannot be read)" in approve.recovery_card_lines(plan)


def test_the_console_note_is_read_from_the_inventory(_inventory: Path) -> None:
    _inventory.write_text(
        '[devices.quasar]\nplatform="openwrt"\nhost="192.0.2.1"\nuser="root"\n'
        'console="USB serial at 115200 under the desk"\n',
        encoding="utf-8",
    )
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar",
            "reasons": _lockout("mgmt-interface")}
    assert "    3. Console: USB serial at 115200 under the desk." in approve.recovery_card_lines(plan)


def test_the_console_note_is_masked(_inventory: Path) -> None:
    _inventory.write_text(
        '[devices.quasar]\nplatform="openwrt"\nhost="192.0.2.1"\nuser="root"\n'
        'console="serial; key=\'never-display-this\'"\n',
        encoding="utf-8",
    )
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar",
            "reasons": _lockout("mgmt-interface")}
    lines = approve.recovery_card_lines(plan)
    assert any(line.startswith("    3. Console: serial") for line in lines)
    assert not any("never-display-this" in line for line in lines)


def test_an_unreadable_inventory_makes_the_console_unknown(_inventory: Path) -> None:
    _inventory.write_text("this is not toml [[[", encoding="utf-8")
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar",
            "reasons": _lockout("mgmt-interface")}
    assert "    3. Console: unknown (the inventory could not be read)." in approve.recovery_card_lines(plan)


def test_a_device_missing_from_the_inventory_makes_the_console_unknown() -> None:
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "other",
            "reasons": _lockout("mgmt-interface")}
    assert "    3. Console: unknown (the device is not in the inventory)." in approve.recovery_card_lines(plan)


def test_a_backup_path_is_masked_and_escaped() -> None:
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar",
            "reasons": _lockout("mgmt-interface"), "blast_radius": BLAST,
            "backup_path": "/tmp/x\x1b[2Jy"}
    line = next(l for l in approve.recovery_card_lines(plan) if l.startswith("  Backup on this machine:"))
    assert "\x1b" not in line and "\\x1b" in line


# ---- the blast-radius block ------------------------------------------------------


def test_the_block_is_printed_after_the_risk_reasons_and_before_the_diff(tmp_path, monkeypatch, capsys) -> None:
    out = _terminal(tmp_path, monkeypatch, capsys, blast_radius=BLAST)
    lines = out.splitlines()
    risk = lines.index("Risk reasons:")
    diff = lines.index("Diff:")
    start = lines.index(BLAST[0])
    assert risk < start < diff
    assert lines[start:start + 3] == BLAST


def test_a_plan_without_a_block_prints_none(tmp_path, monkeypatch, capsys) -> None:
    out = _terminal(tmp_path, monkeypatch, capsys)
    assert "What depends on this change" not in out


@pytest.mark.parametrize("value", ["one string", [1, 2], None, [BLAST[0], None]])
def test_an_unreadable_block_says_unknown(value) -> None:
    assert approve.blast_lines({"blast_radius": value}) == [
        "What depends on this change: unknown (the plan record's block cannot be read)."
    ]


def test_block_lines_are_masked_and_escaped() -> None:
    lines = approve.blast_lines({"blast_radius": [
        "  Wi-Fi networks on 'lan': 'x\x1b[2Jy' (radio0)",
        "  key='never-display-this'",
    ]})
    assert "\x1b" not in lines[0] and "\\x1b" in lines[0]
    assert "never-display-this" not in lines[1]


def test_the_dialog_shows_the_terminal_bytes(tmp_path, monkeypatch, capsys) -> None:
    state, _ = write_plan(tmp_path, monkeypatch)
    record = _record(timeout_s=90, reasons=_lockout("mgmt-interface"), blast_radius=BLAST,
                     backup_path="/var/lib/newton/backups/q.tar.gz")
    write_record(state, record)
    explanation, digest = approve.validate_plan_for_approval(record)
    rendered = approve.render_plan_text(SID, record, explanation, digest).splitlines()
    out = _show(monkeypatch, capsys).splitlines()
    for line in [CARD, BLAST[0], "  Backup on this machine: /var/lib/newton/backups/q.tar.gz"]:
        assert line in rendered and line in out, line


def test_an_unreadable_block_is_not_pointed_at() -> None:
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar",
            "reasons": _lockout("mgmt-interface"), "blast_radius": ["ok", 3],
            "backup_path": "/var/lib/newton/backups/quasar-1.tar.gz"}
    lines = approve.recovery_card_lines(plan)
    assert lines[1] == ("  What can be lost: unknown (the plan record's list of what depends on it cannot be read); "
                        "see the risk reasons above.")
    # the backup is still bound: the record carries the block key
    assert "  Backup on this machine: /var/lib/newton/backups/quasar-1.tar.gz" in lines


def test_a_console_note_that_is_not_text_is_unknown(monkeypatch) -> None:
    from newton_mcp import server

    class Entry:
        console = 5

    monkeypatch.setattr(server, "load_inventory", lambda *a, **k: {"quasar": Entry()})
    plan = {"platform": "openwrt", "timeout_s": 90, "device": "quasar", "reasons": _lockout("mgmt-interface")}
    assert "    3. Console: unknown (the inventory's console note cannot be read)." in approve.recovery_card_lines(plan)


def test_every_reason_code_policy_writes_is_classified() -> None:
    """A new reason code in policy.py fails here until someone decides whether it can lock the owner out."""
    import re
    from pathlib import Path

    source = Path(policy.__file__).read_text(encoding="utf-8")
    written = set(re.findall(r'"([a-z][a-z0-9-]+): ', source))
    not_lockout = {
        "path-option", "zone-exposure", "wan-zone", "wan-rule", "wan-redirect", "wan-forwarding", "upnp-on",
        "unknown-package", "ntp-server-open", "firewall-type", "exec-option", "exec-include", "exec-config",
        "defaults-accept",
    }
    assert written, "no reason codes found: the pattern no longer matches policy.py"
    assert written <= policy.LOCKOUT_REASON_CODES | not_lockout, sorted(written - policy.LOCKOUT_REASON_CODES - not_lockout)


@pytest.mark.parametrize("marker", [{"router_leash": "rpcd"}, {"router_profile": "no-install"}])
def test_a_no_install_record_without_mode_still_gets_the_no_install_card(marker: dict) -> None:
    # mode is not hash-bound; router_leash and router_profile are
    plan = {"platform": "openwrt", "timeout_s": 120, "reasons": _lockout("mgmt-zone"),
            "device": "quasar", **marker}
    lines = approve.recovery_card_lines(plan)
    assert "    2. Do NOT power the router off during the 120s window: a reboot keeps the change." in lines
    assert not any("guard" in line for line in lines), lines


@pytest.mark.parametrize("marker", [{"router_leash": "rpcd"}, {"router_profile": "no-install"}])
def test_a_no_install_record_without_mode_still_gets_the_no_install_recovery_line(marker: dict) -> None:
    plan = {"platform": "openwrt", "timeout_s": 120, **marker}
    line = approve.recovery_line(plan)
    assert line is not None and "guard" not in line, line
