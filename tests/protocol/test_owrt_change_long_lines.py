"""The plan's printed diff is shown whole, never cut short.

The plan prints the staged diff between its two markers, and the reader of
that block makes decisions on it (a route check reads the ipaddr values out
of it).  A line cut at 120 characters would drop the tail of a long scalar,
so the tail would never be checked.  The masker cuts a line short in a second
way: past 64 '=' signs it prints a marker and drops the rest, so a line short
in bytes can still reach the reader without its tail.  These tests pin the
printed block:

* a long ipaddr list is printed whole, tail included;
* a line of exactly the cap is printed whole;
* a line over the cap is refused before any plan record is written, and the
  staged change is discarded;
* a line the masker would cut short (more than 64 '=' signs, however short in
  bytes) is refused the same way;
* a line of exactly 64 '=' signs still plans and prints whole;
* the masker's ceiling and that refusal read one constant, so they cannot
  drift apart;
* short lines still print, and a secret option value stays masked.
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_owrt_change  # noqa: E402
from test_owrt_change import (  # noqa: E402,F401
    PROG, SCRIPT, SID, plan_record, protocol, remote_calls, set_router_state,
)

# the cap the plan prints a diff line whole up to
CAP = 4096
# the most '=' signs one line may hold before the masker would cut it short
MASK_MAX = 64


def _changes(tmp_path):
    changes = tmp_path / "change.uci"
    changes.write_text("set system.@system[0].description='lab'\n")
    return changes


def _printed_diff(stdout):
    """The lines the plan printed between its diff markers."""
    lines = stdout.splitlines()
    start = lines.index("----- diff -----")
    end = lines.index("----------------", start)
    return lines[start + 1:end]


def _ipaddr_line(total):
    """A network.lan.ipaddr line of exactly *total* bytes, padded with
    documentation addresses and closed by its quote."""
    prefix = "network.lan.ipaddr='"
    pad = ("192.168.50.1/24 " * (total // 16 + 1))[: total - len(prefix) - 1]
    line = f"{prefix}{pad}'"
    assert len(line.encode()) == total
    return line


def _equals_line(count):
    """A network.lan.ipaddr line holding exactly *count* '=' signs in all (the
    option's own '=' included), with the address a route check reads standing
    after the run of '=' (the tail the masker drops when it cuts the line
    short)."""
    line = f"network.lan.ipaddr='{'=' * (count - 1)} 192.168.50.1/24'"
    assert line.count("=") == count
    return line


def _script_with_limit(tmp_path, limit):
    """A runnable copy of the host script whose MASK_MAX_ASSIGNMENTS is
    *limit*, under tmp_path/host<limit> so the copy finds its secret-name catalog at
    $HERE/../mcp/newton_mcp/secret_names.txt."""
    text = SCRIPT.read_text()
    # one constant, and it is the ceiling the masker cuts at
    assert re.findall(r"^MASK_MAX_ASSIGNMENTS=(\d+)$", text, re.M) == [str(MASK_MAX)]
    patched = re.sub(
        r"^MASK_MAX_ASSIGNMENTS=\d+$",
        f"MASK_MAX_ASSIGNMENTS={limit}",
        text,
        flags=re.M,
    )
    host = tmp_path / f"host{limit}"
    catalog = host / "mcp" / "newton_mcp" / "secret_names.txt"
    catalog.parent.mkdir(parents=True)
    catalog.write_text(
        (SCRIPT.parents[1] / "mcp" / "newton_mcp" / "secret_names.txt").read_text()
    )
    script = host / "scripts" / "owrt-change.sh"
    script.parent.mkdir(parents=True)
    script.write_text(patched)
    script.chmod(0o755)
    return script


def test_long_ipaddr_list_is_printed_whole(protocol, tmp_path):
    """A staged ipaddr list longer than 120 bytes is printed whole, so the
    last address of the list reaches the reader of the diff."""
    addresses = " ".join(f"192.168.50.{n}/24" for n in range(1, 21))
    line = f"network.lan.ipaddr='{addresses}'"
    assert len(line.encode()) > 120
    set_router_state(protocol, diff=line + "\n")

    result = protocol["run_plan"](_changes(tmp_path))

    assert result.returncode == 0, result.stdout
    assert line in _printed_diff(result.stdout)
    assert "192.168.50.20/24" in result.stdout


def test_line_at_the_cap_is_printed_whole(protocol, tmp_path):
    """A diff line of exactly the cap is printed whole: the cap is the
    longest line the plan shows, not one byte less."""
    line = _ipaddr_line(CAP)
    set_router_state(protocol, diff=line + "\n")

    result = protocol["run_plan"](_changes(tmp_path))

    assert result.returncode == 0, result.stdout
    assert _printed_diff(result.stdout) == [line]


def test_line_over_the_cap_is_refused(protocol, tmp_path):
    """A diff line longer than the cap is refused: the staged change is
    discarded, the diff is not printed and no plan record is written, so
    nothing is decided on a line shown cut short."""
    line = _ipaddr_line(CAP + 1)
    set_router_state(protocol, diff=line + "\n")

    result = protocol["run_plan"](_changes(tmp_path))

    assert result.returncode == 1, result.stdout
    assert "the staged diff has a line longer than 4096 bytes" in result.stdout
    assert "the staged change was discarded" in result.stdout
    assert f"{PROG} abort {SID}" in remote_calls(protocol)
    assert "STAGED" not in result.stdout
    assert "----- diff -----" not in result.stdout
    assert not plan_record(protocol, ".sha256").exists()


def test_short_lines_still_pass_and_a_secret_stays_masked(protocol, tmp_path):
    """Short lines still print as they are, and the value of a secret option
    is still masked in the printed diff."""
    value = "ExampleSecretValue1"
    diff = f"dhcp.lab.limit='50'\nwireless.radio0.key='{value}'\n"
    set_router_state(protocol, diff=diff)

    result = protocol["run_plan"](_changes(tmp_path))

    assert result.returncode == 0, result.stdout
    printed = _printed_diff(result.stdout)
    assert "dhcp.lab.limit='50'" in printed
    assert "wireless.radio0.key='<masked>'" in printed
    assert value not in result.stdout


def test_line_with_too_many_assignments_is_refused(protocol, tmp_path):
    """A staged line holding more than 64 '=' signs is refused, however short
    it is in bytes: the masker would print it cut short, so the address after
    the run of '=' would never reach the reader of the diff.  The staged
    change is discarded, the diff is not printed and no plan record is
    written, so nothing is decided on a line shown cut short."""
    line = _equals_line(MASK_MAX + 1)
    assert len(line.encode()) < CAP
    set_router_state(protocol, diff=line + "\n")

    result = protocol["run_plan"](_changes(tmp_path))

    assert result.returncode == 1, result.stdout
    assert "the staged diff has a line with more than 64 '=' signs" in result.stdout
    assert "which Newton will not show or check cut short" in result.stdout
    assert "the staged change was discarded" in result.stdout
    assert "longer than 4096 bytes" not in result.stdout
    assert f"{PROG} abort {SID}" in remote_calls(protocol)
    assert "STAGED" not in result.stdout
    assert "----- diff -----" not in result.stdout
    assert "192.168.50.1/24" not in result.stdout
    assert not plan_record(protocol, ".sha256").exists()


def test_line_at_the_assignment_limit_is_planned(protocol, tmp_path):
    """A staged line holding exactly 64 '=' signs is planned and printed
    whole, tail included: 64 is the most '=' signs the masker scans a line
    for, so nothing of it is cut."""
    line = _equals_line(MASK_MAX)
    set_router_state(protocol, diff=line + "\n")

    result = protocol["run_plan"](_changes(tmp_path))

    assert result.returncode == 0, result.stdout
    assert _printed_diff(result.stdout) == [line]
    assert "192.168.50.1/24" in result.stdout


def test_masker_and_refusal_read_one_constant(protocol, tmp_path, monkeypatch):
    """The masker's ceiling and the plan's refusal read one constant, so they
    cannot drift apart: with MASK_MAX_ASSIGNMENTS raised to 100 a staged line
    of 65 '=' signs is planned and printed whole (the masker does not cut it
    and the refusal does not fire), and with it lowered to 40 a line of 41 '='
    signs is refused, which the script as shipped (64) would have planned."""
    line = _equals_line(MASK_MAX + 1)
    set_router_state(protocol, diff=line + "\n")
    monkeypatch.setattr(test_owrt_change, "SCRIPT", _script_with_limit(tmp_path, 100))

    raised = protocol["run_plan"](_changes(tmp_path))

    assert raised.returncode == 0, raised.stdout
    assert _printed_diff(raised.stdout) == [line]
    assert "<masked: too many assignments>" not in raised.stdout
    assert "192.168.50.1/24" in raised.stdout

    short = _equals_line(41)
    set_router_state(protocol, diff=short + "\n")
    monkeypatch.setattr(test_owrt_change, "SCRIPT", _script_with_limit(tmp_path, 40))

    lowered = protocol["run_plan"](_changes(tmp_path))

    assert lowered.returncode == 1, lowered.stdout
    assert "the staged diff has a line with more than 40 '=' signs" in lowered.stdout
    assert "the staged change was discarded" in lowered.stdout


def test_ambient_oneline_max_does_not_lift_the_120_cut(protocol):
    """A ONELINE_MAX set in the caller's environment does not lift the 120-byte
    cut on router text outside the plan diff: a failing health snapshot whose
    message is 400 bytes long is still shown cut at 120, so a long router
    message cannot reach the output whole by way of an inherited variable."""
    long_error = "health: " + "routererrortext " * 25
    set_router_state(protocol, health_snapshot=long_error)

    result = protocol["run"](extra_env={"ONELINE_MAX": "100000"})

    assert result.returncode == 1
    assert f"helper said: {long_error[:120]}" in result.stdout
    assert long_error[:121] not in result.stdout
