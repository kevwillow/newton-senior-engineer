"""The TP-11 Samba helper smoke script, checked without a VM.

`lab/vm/samba-helper-smoke.sh` provisions a throwaway Samba domain
controller, renders the AD write setup of the repository, runs it as root
and then runs the write helper's real undo timer, its sweep timer and its
units on that controller.  It needs root, the network and a git bundle, and
it changes the machine it runs on, so it cannot run in the test suite.
What is checked here is the script itself:

- it is valid bash (`bash -n`) and shellcheck has nothing to say about it
- every check prints one `PASS <id>` or `FAIL <id> <why>` line, and the
  counters add up
- it refuses to run without a bundle, and refuses to run as a normal user
- the checks of the spec's steps are in it, with the commands the spec
  named
- the prepare installs `ldb-tools`, the package that holds `ldbsearch`
  and `ldbmodify`
- the provision stops the three services the samba package starts and
  moves its `smb.conf` aside, before samba-tool runs, and the `smb.conf`
  a failed provision leaves behind goes away before the retry
- the short name of the machine is not the NetBIOS name of the domain
- neither the admin password of the domain nor the approval passphrase of
  the setup ever reaches a command line
- the tree comes from the git bundle: the script names no URL at all
- the undo window of the apply is the shortest the helper accepts
- the token is built the way the vector of the contract builds it, with
  the key the setup made
- each phase runs only when the step it depends on succeeded
- the summary line and the exit status of a failed check
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

LAB_DIR = Path(__file__).resolve().parent.parent
REPO = LAB_DIR.parent

# The script the tests read.  NEWTON_SAMBA_HELPER_SMOKE_SCRIPT points them
# at another copy of it, so that a test can be run against the script of
# an older commit.
SCRIPT = Path(
    os.environ.get("NEWTON_SAMBA_HELPER_SMOKE_SCRIPT")
    or LAB_DIR / "vm" / "samba-helper-smoke.sh"
).expanduser()

# The helper the script runs on the controller: the window of the undo is
# the shortest this helper accepts.
HELPER = REPO / "mcp" / "newton_mcp" / "ad" / "collector" / "newton-ad-samba-write"

# Every check the script prints, one id per line of the script.
EXPECTED_CHECKS = (
    "S1-tools",
    "S2-tree",
    "S3-wheel",
    "S4-host",
    "S5-domain",
    "S6-setup",
    "S7-units",
    "S8-read",
    "S9-modes",
    "S10-apply",
    "S11-undo",
    "S12-sweep",
)

# The commands the spec named for the steps of TP-11.
SPEC_COMMANDS = (
    "apt-get install",                       # the packages (S1)
    "git bundle list-heads",                 # the bundle is the only way in (S2)
    "pip",                                   # the wheel in a venv (S3)
    "samba-tool domain provision",           # the throwaway domain (S5)
    "samba-tool ou create",                  # the delegated location (S5)
    "samba-tool user create",                # the throwaway user (S5)
    "systemctl enable --now samba-ad-dc.service",  # the service of the DC (S5)
    "newton_mcp.ad.setupgen_write write samba",    # the setup of the write path (S6)
    "setsid --wait",                         # the setup, with no terminal (S6)
    "systemd-analyze verify",                # the units of the setup (S7)
    "systemctl list-timers newton-ad-sweep.timer",  # the sweep timer (S7)
    "/usr/local/sbin/newton-ad-samba-write",  # the helper on stdin (S8)
    "newton-ad-undo-$TXID.timer",             # the timer of the undo (S10)
    "journalctl -u newton-ad-sweep.service -b",  # the sweep after the boot (S12)
    "systemctl show newton-ad-sweep.service -p ExecMainStatus",
)

# The three services the samba package starts.  A provision refuses to run
# while any of them is up, so the prepare has to stop and disable every
# one of them before samba-tool runs.
PACKAGE_SERVICES = ("smbd", "nmbd", "winbind")

# The stubs the phase tests put in place of the steps that need a VM, a
# root, a domain and an installed helper: the flow itself is what is
# under test.
PHASE_STUBS = "".join(
    f'run_s{index}() {{ echo "run_s{index} ran"; return 0; }}\n'
    for index in range(1, 12)
)


# The two shapes the release scrub refuses in a file that ships: a comment
# that opens with a review id and a colon, and a line that reads as a
# credential assignment.  The script, its README and this file all ship in
# the public tree, so none of them holds either shape.
FINDING_ID_COMMENT = re.compile(r"#[ \t]*(-+[ \t]*)?[A-Z]{1,3}[0-9]{1,2}[a-z]?:")
CREDENTIAL_ASSIGNMENT = re.compile(
    r"\b(password|passwd|passphrase|psk|secret|api[_-]?key|auth[_-]?token)"
    r"[ \t]*[=:]"
)

# The files of the Samba helper smoke that ship: the script, the README
# and this test.
SHIPPED_FILES = (
    LAB_DIR / "vm" / "samba-helper-smoke.sh",
    LAB_DIR / "vm" / "README.md",
    Path(__file__).resolve(),
)


def _script_text() -> str:
    assert SCRIPT.is_file(), f"{SCRIPT} is missing"
    return SCRIPT.read_text(encoding="utf-8")


def _bash(snippet: str, *, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-c", snippet],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _systemctl_verb_and_units(line: str) -> tuple[str | None, set[str]]:
    """The verb of a systemctl call and the units of the package it names.

    The call is read word by word: a unit counts only when it is an
    argument of its own, not when it is part of the name of another one.
    The `.service` suffix systemd takes is the same unit.
    """
    argv = line.split()[1:]
    verb = next((arg for arg in argv if not arg.startswith("-")), None)
    units = {
        arg[: -len(".service")] if arg.endswith(".service") else arg
        for arg in argv
        if arg.removesuffix(".service") in PACKAGE_SERVICES
    }
    return verb, units


def test_samba_helper_smoke_script_is_valid_bash():
    """`bash -n` says the script parses."""
    result = subprocess.run(
        ["bash", "-n", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_samba_helper_smoke_script_is_shellcheck_clean():
    """shellcheck has no warning about the script."""
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        pytest.skip("shellcheck is not installed")
    result = subprocess.run(
        [shellcheck, "-S", "warning", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_samba_helper_smoke_script_prints_one_line_per_check():
    """pass and fail print the documented line and count the check."""
    result = _bash(
        f'source "{SCRIPT}"\n'
        'pass S1-tools\n'
        'fail S2-tree "the bundle has no head"\n'
        'printf "COUNTS %s %s %s\\n" "$CHECKS" "$PASSED" "$FAILED"\n'
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "PASS S1-tools",
        "FAIL S2-tree the bundle has no head",
        "COUNTS 2 1 1",
    ]


def test_samba_helper_smoke_script_refuses_to_run_without_a_bundle():
    """No bundle, no run: the script says how it is called and stops."""
    result = subprocess.run(
        ["bash", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert "usage:" in result.stderr
    assert "--after-reboot" in result.stderr


def test_samba_helper_smoke_script_reads_the_json_answers(tmp_path):
    """The answers of the helper are read field by field."""
    answer = tmp_path / "answer.json"
    answer.write_text('{"v":1,"code":"ok","live":{"uac":512}}', encoding="utf-8")
    result = _bash(
        f'source "{SCRIPT}"\n'
        f'WORK={tmp_path}\n'
        'json_value "$WORK/answer.json" code\n'
        'json_value "$WORK/answer.json" live.uac\n'
        'record_state "$WORK/answer.json"\n'
        'record_state "$WORK/nothing.json"\n'
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["ok", "512", ""]


def test_samba_helper_smoke_script_drops_the_secret_lines_from_the_reasons():
    """A line that may hold a secret never reaches the log.

    The line of the log names the secret without a separator, so that the
    file itself does not read as the assignment of a credential; the filter
    of the script drops the line for the word it holds.
    """
    result = _bash(
        f'source "{SCRIPT}"\n'
        'safe_reason "the setup did not finish\nAdmin password hunter2\\n"\n'
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["the setup did not finish"]


def test_samba_helper_smoke_script_refuses_to_run_as_a_normal_user(tmp_path):
    """The script is for the root of the VM and says so."""
    if os.geteuid() == 0:
        pytest.skip("this test runs as root, so the script would not refuse")
    bundle = tmp_path / "tp11.bundle"
    bundle.write_bytes(b"")
    result = subprocess.run(
        ["bash", str(SCRIPT), str(bundle)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert "root" in result.stderr


def test_samba_helper_smoke_script_checks_every_step_of_the_spec():
    """Every check id of the spec's steps is in the script."""
    text = _script_text()
    missing = [
        name
        for name in EXPECTED_CHECKS
        if not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text)
    ]
    assert not missing


def test_samba_helper_smoke_script_installs_the_ldb_tools():
    """The prepare installs ldb-tools: ldbsearch and ldbmodify live there."""
    text = _script_text()
    match = re.search(r"apt-get install\b.*?apt-install\.log", text, re.DOTALL)
    assert match is not None
    assert "ldb-tools" in match.group(0)


def test_samba_helper_smoke_script_clears_the_package_before_the_provision(tmp_path):
    """The provision stops and disables every one of the three services of
    the package and moves the package's smb.conf aside, before samba-tool
    runs: drop one of them from the prepare and this fails."""
    stubs = tmp_path / "bin"
    stubs.mkdir()
    log = tmp_path / "calls.log"
    smb_conf = tmp_path / "smb.conf"
    smb_conf.write_text(
        "[global]\n\tserver role = standalone server\n", encoding="utf-8"
    )
    aside = tmp_path / "smb.conf.pkg-default"
    stub = stubs / "systemctl"
    stub.write_text(
        f'#!/bin/sh\nprintf "systemctl %s\\n" "$*" >> "{log}"\nexit 1\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    # samba-tool stands in for the provision: it fails, and it leaves an
    # smb.conf of its own behind, the way a failed provision does.
    stub = stubs / "samba-tool"
    stub.write_text(
        '#!/bin/sh\n'
        f'printf "samba-tool %s\\n" "$*" >> "{log}"\n'
        'case "$1 $2" in\n'
        f'"domain provision") printf "role = active directory domain controller\\n"'
        f' > "{smb_conf}" ;;\n'
        "esac\n"
        "exit 1\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    # mv and rm do their work, and say which of their paths were there.
    for name in ("mv", "rm"):
        real = shutil.which(name)
        assert real is not None
        stub = stubs / name
        stub.write_text(
            f'#!/bin/sh\nprintf "%s %s\\n" "{name}" "$*" >> "{log}"\n'
            'for arg in "$@"; do\n'
            '  case "$arg" in -*) continue ;; esac\n'
            f'  if [ -e "$arg" ]; then printf "{name}-exists %s\\n" "$arg"'
            f' >> "{log}"; fi\n'
            "done\n"
            f'exec "{real}" "$@"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
    result = _bash(
        f'source "{SCRIPT}"\n'
        f'WORK={tmp_path}/work\n'
        f'SMB_CONF={smb_conf}\n'
        f'SMB_CONF_PKG={aside}\n'
        f'PATH="{stubs}:$PATH"\n'
        'mkdir -p "$WORK"\n'
        'provision_domain\n'
    )
    # Both provision attempts fail, so the stub of samba-tool is what the
    # script sees: the calls it made are what the checks below read.
    assert result.returncode == 1, result.stdout + result.stderr
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    provision = [
        i
        for i, line in enumerate(calls)
        if line.startswith("samba-tool domain provision")
    ]
    assert provision, calls
    first_provision = provision[0]
    # Every one of the three services of the package is stopped and
    # disabled before samba-tool runs, and its smb.conf goes aside.
    stopped: dict[str, int] = {}
    disabled: dict[str, int] = {}
    for index, line in enumerate(calls):
        if index >= first_provision or not line.startswith("systemctl "):
            continue
        verb, units = _systemctl_verb_and_units(line)
        if verb == "stop":
            for unit in units:
                stopped.setdefault(unit, index)
        elif verb == "disable":
            for unit in units:
                disabled.setdefault(unit, index)
    for service in PACKAGE_SERVICES:
        assert service in stopped, f"{service} is not stopped before the provision: {calls}"
        assert service in disabled, f"{service} is not disabled before the provision: {calls}"
    move = [
        i
        for i, line in enumerate(calls)
        if line.startswith("mv ") and str(smb_conf) in line and "pkg-default" in line
    ]
    assert move, calls
    assert move[0] < first_provision
    # A provision that failed leaves an smb.conf of its own: the retry
    # reads that one, so it goes away first.
    assert len(provision) >= 2, calls
    between = calls[provision[0] + 1 : provision[1]]
    assert any(line.startswith("rm ") and str(smb_conf) in line for line in between), calls
    assert any(line.startswith("rm-exists ") for line in between), calls
    # The package's smb.conf is the one that is kept aside.
    assert aside.is_file()
    assert "standalone server" in aside.read_text(encoding="utf-8")


def test_samba_helper_smoke_script_names_the_machine_apart_from_the_domain():
    """The short name of the machine is not the NetBIOS name of the domain:
    samba-tool refuses to provision a machine whose name is the domain's."""
    text = _script_text()
    host = re.search(r"^HOST=(\S+)$", text, re.MULTILINE)
    netbios = re.search(r"^NETBIOS=(\S+)$", text, re.MULTILINE)
    realm = re.search(r"^REALM=(\S+)$", text, re.MULTILINE)
    fqdn = re.search(r"^FQDN=(\S+)$", text, re.MULTILINE)
    assert host and netbios and realm and fqdn
    assert host.group(1).lower() != netbios.group(1).lower()
    # The name the helper binds to is the short name of the machine in the
    # domain of the realm.
    assert fqdn.group(1) == f"{host.group(1)}.{realm.group(1).lower()}"


def test_samba_helper_smoke_script_runs_the_commands_of_the_spec():
    """The commands the spec named are in the script."""
    text = _script_text()
    missing = [command for command in SPEC_COMMANDS if command not in text]
    assert not missing


def test_samba_helper_smoke_script_keeps_the_passwords_off_the_command_line():
    """Neither the admin password nor the passphrase reaches an argv."""
    text = _script_text()
    # samba-tool takes the admin password on its argv only: the run does
    # not pass one at all, and lets samba-tool pick one nobody needs.
    assert "--adminpass" not in text
    # The passphrase of the setup is fed on stdin, out of a mode-600 file.
    assert '"$WORK/approval.passphrase"' in text
    assert "umask 077" in text
    # A secret never reaches the log: the reasons are read through the
    # filter that drops the lines that may hold one.
    assert "safe_tail_reason" in text
    assert "safe_reason" in text


def test_samba_helper_smoke_script_never_names_a_url():
    """The tree comes from the bundle: the script names no URL at all."""
    text = _script_text()
    assert not re.search(r"https?://", text)
    assert "git bundle list-heads" in text


def test_samba_helper_smoke_script_arms_the_undo_with_the_shortest_window():
    """The window of the apply is the one the helper accepts, and it is
    the shortest one."""
    text = _script_text()
    match = re.search(r"^UNDO_WINDOW=(\d+)$", text, re.MULTILINE)
    assert match is not None
    window = int(match.group(1))
    helper = HELPER.read_text(encoding="utf-8")
    floor = re.search(r"^WINDOW_MIN_S = (\d+)$", helper, re.MULTILINE)
    assert floor is not None
    assert window == int(floor.group(1))


def test_samba_helper_smoke_script_signs_the_token_with_the_key_of_the_setup():
    """The token is built the way the vector of the contract builds it."""
    text = _script_text()
    assert "from newton_mcp.ad.write import request" in text
    assert "request.digest(payload)" in text
    assert "request.token(" in text
    assert "CONFIG_DIR=/etc/newton-ad" in text
    assert "$CONFIG_DIR/approval.key" in text


def test_samba_helper_smoke_script_runs_the_helper_as_the_write_login():
    """The helper is run the way it accepts a request: as the write login."""
    text = _script_text()
    assert 'LOGIN=newton-ops-ssh' in text
    assert "su - \"$LOGIN\"" in text
    assert "sudo -n" in text


def test_samba_helper_smoke_script_summarises_and_fails_on_a_failed_check():
    """The last line is the summary, and a failed check is a non-zero exit."""
    text = _script_text()
    assert (
        "SUMMARY samba-helper-smoke: %d checks, %d passed, %d failed" in text
    )
    assert re.search(r"if \(\(FAILED > 0\)\); then\s*\n\s*exit 1", text)


def test_samba_helper_smoke_script_runs_every_phase_when_the_steps_hold():
    """Every phase runs when the step before it succeeded."""
    result = _bash(
        f'source "{SCRIPT}"\n'
        f"{PHASE_STUBS}"
        'run_the_flow\n'
    )
    assert result.returncode == 0, result.stderr
    for index in range(1, 12):
        assert f"run_s{index} ran" in result.stdout


def test_samba_helper_smoke_script_stops_at_the_first_failed_step():
    """A failed step stops the phases below it, and they say why."""
    result = _bash(
        f'source "{SCRIPT}"\n'
        'run_s1() { echo "run_s1 ran"; return 0; }\n'
        'run_s2() { echo "run_s2 ran"; return 0; }\n'
        'run_s3() { echo "run_s3 ran"; return 0; }\n'
        'run_s4() { echo "run_s4 ran"; return 0; }\n'
        'run_s5() { echo "run_s5 ran"; return 1; }\n'
        'run_s6() { echo "run_s6 ran"; return 0; }\n'
        'run_s7() { echo "run_s7 ran"; return 0; }\n'
        'run_s8() { echo "run_s8 ran"; return 0; }\n'
        'run_s9() { echo "run_s9 ran"; return 0; }\n'
        'run_s10() { echo "run_s10 ran"; return 0; }\n'
        'run_s11() { echo "run_s11 ran"; return 0; }\n'
        'run_the_flow\n'
    )
    assert result.returncode == 0, result.stderr
    assert "run_s5 ran" in result.stdout
    assert "run_s6 ran" not in result.stdout
    assert "run_s11 ran" not in result.stdout
    assert "FAIL S6-setup" in result.stdout
    assert "FAIL S11-undo" in result.stdout


def test_samba_helper_smoke_script_does_not_gate_a_phase_on_a_value():
    """The transaction id is a value the apply sets, never a gate."""
    text = _script_text()
    assert "-n $TXID" not in text
    assert "-z $TXID" not in text


def test_samba_helper_smoke_script_has_the_after_reboot_phase():
    """The sweep after the boot is a phase of its own."""
    text = _script_text()
    assert "--after-reboot" in text
    assert "journalctl -u newton-ad-sweep.service -b" in text
    assert "newton-samba-helper-smoke.service" in text


def test_samba_helper_smoke_ships_no_comment_that_opens_with_a_finding_id():
    """No comment of a shipped file opens with a review id and a colon.

    The release scrub refuses a public tree whose comment opens with a
    finding id and a colon, so the files of the Samba helper smoke say
    what they mean in plain words.
    """
    offenders = []
    for path in SHIPPED_FILES:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if FINDING_ID_COMMENT.search(line):
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert not offenders


def test_samba_helper_smoke_ships_no_line_that_reads_as_a_credential():
    """No line of a shipped file reads as the assignment of a credential.

    The release scrub refuses a public tree whose line assigns a
    credential, so a message says what happened without naming a secret.
    """
    offenders = []
    for path in SHIPPED_FILES:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if CREDENTIAL_ASSIGNMENT.search(line):
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert not offenders
