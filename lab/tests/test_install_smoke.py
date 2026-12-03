"""The TP-10 install smoke script, checked without a VM.

`lab/vm/install-smoke.sh` runs the real installer, the sudo rules it writes,
`newton-doctor` and the update path on a throwaway Debian 13 VM.  It needs
root, the network and a git bundle, and it changes the machine it runs on, so
it cannot run in the test suite.  What is checked here is the script itself:

- it is valid bash (`bash -n`) and shellcheck has nothing to say about it
- every check prints one `PASS <id>` or `FAIL <id> <why>` line, and the
  counters add up
- it refuses to run without a bundle, and refuses to run as a normal user
- the checks of the audit's steps V1-V5 and V8 are in it, with the commands
  the audit named
- the owner's password never reaches a command line
- the tree comes from the git bundle: the script names no URL at all
- the doctor's report is read the way the doctor prints it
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

# The script the tests read.  NEWTON_INSTALL_SMOKE_SCRIPT points them at
# another copy of it, so that a test can be run against the script of an
# older commit: the report of the fix on tp10 does that with the script of
# b5f6627e.
SCRIPT = Path(
    os.environ.get("NEWTON_INSTALL_SMOKE_SCRIPT")
    or LAB_DIR / "vm" / "install-smoke.sh"
).expanduser()

# Every check the script prints, one id per line of the script.
EXPECTED_CHECKS = (
    "V1-tools",
    "V1-python",
    "V1-owner",
    "V1-owner-sudo",
    "V2-bundle",
    "V2-clone",
    "V2-tree",
    "V3-install",
    "V3-install-errors",
    "V3-user",
    "V3-modes",
    "V3-sudoers",
    "V3-launchers",
    "V3-import",
    "V3-writable",
    "V4-mcp-nopassword",
    "V4-mcp-starts",
    "V4-mcp-args",
    "V4-approve-password",
    "V4-shell-refused",
    "V4-nopasswd-rules",
    "V5-doctor",
    "V5-guard",
    "V5-creds",
    "V8-update",
    "V8-block",
    "V8-rollback",
    "V8-rollback-message",
)

# The commands the audit named for V1-V5 and V8.
AUDIT_COMMANDS = (
    "apt-get install",             # the prepare (V1)
    "git bundle list-heads",       # the bundle is the only way in (V2)
    "script -qec",                 # the installer needs a pty (V3)
    "newton-install",              # the installer itself (V3)
    "visudo -c",                   # the sudoers files parse (V3)
    "import newton_mcp",           # the package comes from site-packages (V3)
    "-perm /022 -not -type l",     # nothing under /opt/newton is writable (V3)
    "sudo -k -n -u newton",        # the rules, from the owner's account (V4)
    "newton-approve",              # the one that asks for a password (V4)
    "newton-doctor",               # the doctor (V5)
    "newton-bootstrap",            # the update path (V8)
    "--dport 443",                 # the network to PyPI, blocked (V8)
)

# The stubs the phase tests put in place of the steps that need a VM, a
# root and an installed Newton: the flow itself is what is under test.
PHASE_STUBS = (
    'check_install_errors() { return 0; }\n'
    'check_newton_user() { return 0; }\n'
    'check_modes() { return 0; }\n'
    'check_sudoers() { return 0; }\n'
    'check_launchers() { return 0; }\n'
    'check_import() { return 0; }\n'
    'check_code_not_writable() { return 0; }\n'
    'run_v4() { return 0; }\n'
    'run_v5() { return 0; }\n'
    'run_v8() { return 0; }\n'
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

# The files of the install smoke that ship: the script, the README and this
# test.
SHIPPED_FILES = (
    LAB_DIR / "vm" / "install-smoke.sh",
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


def test_install_smoke_script_is_valid_bash():
    """`bash -n` says the script parses."""
    result = subprocess.run(
        ["bash", "-n", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_install_smoke_script_is_shellcheck_clean():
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


def test_install_smoke_script_prints_one_line_per_check():
    """pass and fail print the documented line and count the check."""
    result = _bash(
        f'source "{SCRIPT}"\n'
        'pass V1-tools\n'
        'fail V2-tree "the clone is not clean"\n'
        'printf "COUNTS %s %s %s\\n" "$CHECKS" "$PASSED" "$FAILED"\n'
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "PASS V1-tools",
        "FAIL V2-tree the clone is not clean",
        "COUNTS 2 1 1",
    ]


def test_install_smoke_script_refuses_to_run_without_a_bundle():
    """No bundle, no run: the script says how it is called and stops."""
    result = subprocess.run(
        ["bash", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert "usage:" in result.stderr


def test_install_smoke_script_refuses_to_run_as_a_normal_user(tmp_path):
    """The script is for the root of the VM and says so."""
    if os.geteuid() == 0:
        pytest.skip("this test runs as root, so the script would not refuse")
    bundle = tmp_path / "tp10.bundle"
    bundle.write_bytes(b"")
    result = subprocess.run(
        ["bash", str(SCRIPT), str(bundle)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert "root" in result.stderr


def test_install_smoke_script_checks_every_step_of_the_audit():
    """Every check id of the audit's steps is in the script."""
    text = _script_text()
    missing = [
        name
        for name in EXPECTED_CHECKS
        if not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text)
    ]
    assert not missing


def test_install_smoke_script_runs_the_commands_of_the_audit():
    """The commands the audit named are in the script."""
    text = _script_text()
    missing = [command for command in AUDIT_COMMANDS if command not in text]
    assert not missing


def test_install_smoke_script_keeps_the_password_off_the_command_line():
    """The owner's password is fed to sudo on stdin, never as an argument."""
    text = _script_text()
    allowed = re.compile(
        r"OWNER_PW=(\$pw|)|printf .*\"\$OWNER_PW\"|\[\[ .*OWNER_PW"
    )
    offenders = [
        line
        for line in text.splitlines()
        if "OWNER_PW" in line and not allowed.search(line)
    ]
    assert not offenders
    assert 'chmod 0600 "$PW_FILE"' in text


def test_install_smoke_script_never_names_a_url():
    """The tree comes from the bundle: the script names no URL at all."""
    text = _script_text()
    assert not re.search(r"https?://", text)
    assert "git bundle list-heads" in text


def test_install_smoke_script_reads_the_doctor_report(tmp_path):
    """The doctor's lines are read the way the doctor prints them."""
    (tmp_path / "v5-doctor.log").write_text(
        "PASS creds-unreadable\n"
        "PASS restricted-key-unreadable: no keys directory this account can see\n"
        "FAIL sudo-only-mcp: newton-mcp with arguments was allowed\n",
        encoding="utf-8",
    )
    result = _bash(
        f'source "{SCRIPT}"\n'
        f"WORK='{tmp_path}'\n"
        'doctor_passed creds-unreadable && echo "yes creds-unreadable"\n'
        'doctor_passed restricted-key-unreadable && echo "yes restricted"\n'
        'doctor_passed sudo-only-mcp || echo "no sudo-only-mcp"\n'
        'grep -q "^FAIL " "$WORK/v5-doctor.log" && echo "has a failure"\n'
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "yes creds-unreadable",
        "yes restricted",
        "no sudo-only-mcp",
        "has a failure",
    ]


def test_install_smoke_script_knows_a_sudo_refusal():
    """Only a refusal of sudo counts as one; other failures do not."""
    result = _bash(
        f'source "{SCRIPT}"\n'
        'for m in "sudo: /bin/sh -c id is not allowed to execute" \\\n'
        '         "sudo: a password is required" \\\n'
        '         "sudo: sorry, user owner is not allowed to execute"; do\n'
        '\tsudo_refused "$m" || echo "MISSED $m"\n'
        'done\n'
        'for m in "sudo: owner is not in the sudoers file" \\\n'
        '         "the server did not answer"; do\n'
        '\tsudo_refused "$m" && echo "ACCEPTED $m"\n'
        'done\n'
        'true\n'
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == []


def test_install_smoke_script_summarises_and_fails_on_a_failed_check():
    """The last line is the summary, and a failed check is a non-zero exit."""
    text = _script_text()
    assert "SUMMARY install-smoke: %d checks, %d passed, %d failed" in text
    assert re.search(r"if \(\(FAILED > 0\)\); then\s*\n\s*exit 1", text)


def test_install_smoke_installs_the_tree_it_checked():
    """The tree check runs, and the install follows it.

    The tree check is what sets the commit id, so a phase that waits for
    the commit id never runs the tree check at all: nothing is installed
    and every check below it fails for that one reason.  The gate is the
    result of the step before it.
    """
    result = _bash(
        f'source "{SCRIPT}"\n'
        # The bundle and the clone are fine, and they set nothing: the
        # commit id comes from the tree check alone.
        'get_tree() { return 0; }\n'
        'check_tree() { echo "check_tree ran"; '
        'COMMIT_ID=0123456789abcdef0123456789abcdef01234567; return 0; }\n'
        'run_install() { echo "run_install ran"; return 0; }\n'
        f"{PHASE_STUBS}"
        'run_the_flow\n'
    )
    assert result.returncode == 0, result.stderr
    assert "check_tree ran" in result.stdout
    assert "run_install ran" in result.stdout


def test_install_smoke_installs_nothing_without_a_tree():
    """No tree, no tree check and no install."""
    result = _bash(
        f'source "{SCRIPT}"\n'
        'get_tree() { return 1; }\n'
        'check_tree() { echo "check_tree ran"; return 0; }\n'
        'run_install() { echo "run_install ran"; return 0; }\n'
        f"{PHASE_STUBS}"
        'run_the_flow\n'
    )
    assert result.returncode == 0, result.stderr
    assert "check_tree ran" not in result.stdout
    assert "run_install ran" not in result.stdout
    assert (
        "FAIL V2-tree the tree was not cloned, so it could not be checked"
        in result.stdout
    )


def test_install_smoke_does_not_gate_a_phase_on_the_commit_id():
    """The commit id is a value the tree check sets, never a gate."""
    text = _script_text()
    assert "-n $COMMIT_ID" not in text
    assert "-z $COMMIT_ID" not in text


def test_install_smoke_ships_no_comment_that_opens_with_a_finding_id():
    """No comment of a shipped file opens with a review id and a colon.

    The release scrub refuses a public tree whose comment opens with a
    finding id and a colon, so the files of the install smoke say what
    they mean in plain words.
    """
    offenders = []
    for path in SHIPPED_FILES:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if FINDING_ID_COMMENT.search(line):
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert not offenders


def test_install_smoke_ships_no_line_that_reads_as_a_credential():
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
