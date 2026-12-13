"""The owner's setup script for the 1.4 write path.

The script is printed, never run: the owner reads it and runs it as a
Domain Admin on the domain controller.  The tests here read the printed
script and check that it carries every step of the contract, that the
pre-checks come before any change, that the delegation runs on the PDC
only, that the sshd restart is the last step, that it carries no secret
and no GUID of a schema object, and that the two scripts agree with
``derive_k`` and ``approval_fingerprint`` on the approval key.
"""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from newton_mcp import approve
from newton_mcp.ad import setupgen_write as write
from newton_mcp.ad.write import inventory
from newton_mcp.server import load_inventory
from pwsh_path import PWSH


REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "scripts" / "newton-ad-setup"

DOMAIN = "win.newton.test"
DOMAIN_DN = "DC=win,DC=newton,DC=test"
OU = "OU=Users,DC=win,DC=newton,DC=test"
DEVICE = "windc1"
HOST = "windc1.win.newton.test"
PASSPHRASE = "correct horse battery staple"
#: The v2 salt the fixtures bake in (key format v2, the maintainer 2026-12-09/10).
SALT = bytes(range(16))

#: The objectGUID of the domain head, the format the loader accepts
#: (``AD_GUID_RE``), one per platform of the printed entries.
WIN_DOMAIN_GUID = "af9619ff-8b86-d011-b42d-00c04fc964ff"
SAMBA_DOMAIN_GUID = "bf9619ff-8b86-d011-b42d-00c04fc964ff"

#: The objectGUID of a delegated location, one per platform of the
#: printed entries.
WIN_DELEGATED_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"
SAMBA_DELEGATED_GUID = "1a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The GUID of a schema object, of any shape.
GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

#: The GUID of the Default Domain Controllers Policy.  It is not a
#: schema object: the contract names it.
DC_POLICY_GUID = "6AC1786C-016F-11D2-945F-00C04fB984F9"

#: The GUID of the right of a password reset.  It is not a schema
#: object either: it is an extended right, and the script types it as
#: the value the directory is checked against.
# Rights-GUID of r-user-force-change-password (Reset Password), Microsoft AD
# schema reference, read 2026-12-11.
RESET_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"


def _key_body(key_type: str) -> str:
    """The base64 body of a synthetic public key of one type."""
    payload = key_type.encode("ascii")
    blob = len(payload).to_bytes(4, "big") + payload + bytes(32)
    return base64.b64encode(blob).decode("ascii")


KEY_BODY = _key_body("ssh-ed25519")
PUBLIC_KEY = f"ssh-ed25519 {KEY_BODY}"


@pytest.fixture
def helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The stub write helpers of this build.

    The two write helpers are built on other branches and they are not
    in this tree: the tests point the path constants of the module at
    small stub files.
    """
    stub = tmp_path / "helpers"
    stub.mkdir()
    windows = stub / "write.ps1"
    windows.write_text("# the stub of the Windows write helper\n", encoding="utf-8")
    samba = stub / "newton-ad-samba-write"
    samba.write_text("#!/bin/sh\n# the stub of the Samba write helper\n", encoding="utf-8")
    monkeypatch.setattr(write, "WRITE_HELPER_PATH", windows)
    monkeypatch.setattr(write, "SAMBA_WRITE_HELPER_PATH", samba)
    return stub


@pytest.fixture
def windows_script(helpers: Path) -> str:
    """The printed Windows write setup script."""
    return write.windows_write_script(
        domain=DOMAIN,
        pubkey=write.validate_public_key(PUBLIC_KEY),
        device=DEVICE,
        host=HOST,
        ous=[OU],
        approval_salt=SALT,
    )


@pytest.fixture
def samba_script(helpers: Path) -> str:
    """The printed Samba write setup script."""
    return write.samba_write_script(
        domain="lab.newton.test",
        pubkey=write.validate_public_key(PUBLIC_KEY),
        device="sambadc1",
        host="sambadc1.lab.newton.test",
        ous=["OU=Users,DC=lab,DC=newton,DC=test"],
        approval_salt=SALT,
    )


def _step(text: str, number: int) -> str:
    """The text of one step of a script."""
    lines = text.splitlines()
    marker = f"Step {number}:"
    start = next(index for index, line in enumerate(lines) if marker in line)
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if re.match(r'^\s*(?:Write-Host|echo)\s+.{0,4}Step \d+:', lines[index]):
            end = index
            break
    return "\n".join(lines[start:end])


def _powershell_function(script: str, name: str) -> str:
    """The text of one function of the generated PowerShell script."""
    lines = script.splitlines()
    start = next(
        index for index, line in enumerate(lines) if line.startswith(f"function {name}")
    )
    end = next(index for index in range(start + 1, len(lines)) if lines[index] == "}")
    return "\n".join(lines[start : end + 1])


def _embedded_python(script: str, name: str) -> str:
    """The text of one program the generated bash script writes."""
    lines = script.splitlines()
    start = next(
        index
        for index, line in enumerate(lines)
        if line.startswith(f'cat > "${{WORK_DIR}}/{name}"')
    )
    begin = start + 1
    end = next(
        index
        for index in range(begin, len(lines))
        if lines[index] == "NEWTON_AD_PY_EOF"
    )
    return "\n".join(lines[begin:end])


# ---- the step order ---------------------------------------------------------


def test_the_windows_script_holds_every_step(windows_script: str) -> None:
    """The steps of the script are in it, in the order of the contract."""
    steps = [
        "Step 0: the pre-checks",
        "Step 1: the newton-ops account",
        "Step 2: the delegation",
        "Step 3: the approval key",
        "Step 4: the files",
        "Step 5: the login",
        "Step 6: the SeBatchLogonRight",
        "Step 7: the inventory entry",
        "Step 8: the sshd restart",
    ]
    places = [windows_script.index(step) for step in steps]
    assert places == sorted(places)


def test_the_samba_script_holds_every_step(samba_script: str) -> None:
    """The steps of the script are in it, in the order of the contract."""
    steps = [
        "Step 0: the pre-checks",
        "Step 1: the newton-ops account",
        "Step 2: the delegation",
        "Step 3: the approval key",
        "Step 4: the files",
        "Step 5: the keytab",
        "Step 6: the login",
        "Step 7: the inventory entry",
    ]
    places = [samba_script.index(step) for step in steps]
    assert places == sorted(places)


def test_the_pre_checks_come_before_any_change(
    windows_script: str, samba_script: str
) -> None:
    """The pre-checks change nothing in the domain and they come first.

    A run that stops in the pre-checks must leave the domain as it was,
    so the pre-checks hold no command that changes anything of it.  The
    one file they write is the backup of the policy of the PDC, on the
    disk of the controller.
    """
    for script in (windows_script, samba_script):
        prechecks = _step(script, 0)
        for word in (
            "New-AD",
            "Set-AD",
            "Add-AD",
            "Remove-AD",
            "Set-Acl",
            "dsacls",
            "ldbmodify",
            "samba-tool user create",
            "install ",
            "useradd",
            "chmod",
            "chown",
            "exportkeytab",
        ):
            assert word not in prechecks, f"{word} is in the pre-checks"
    # The Samba pre-checks write nothing at all.
    assert "New-Item" not in _step(samba_script, 0)


def test_the_only_file_the_pre_checks_write_is_the_backup_of_the_policy(
    windows_script: str,
) -> None:
    """The step 0 creates the folder of the backup and nothing else.

    The backup of the policy of the PDC is a file on the disk of the
    controller: the domain is as it was when the run stops there.
    """
    prechecks = _step(windows_script, 0)

    assert prechecks.count("New-Item") == 1
    assert "New-Item -ItemType Directory -Path $backupDir -Force" in prechecks


def test_the_delegation_runs_on_the_pdc_only(
    windows_script: str, samba_script: str
) -> None:
    """The delegation runs on the PDC and nowhere else.

    The other domain controllers replicate the delegation, so a run on
    another controller changes nothing there.
    """
    windows = _step(windows_script, 2)
    assert "if (-not $isPdc) {" in windows
    assert "delegation: done on the PDC" in windows
    assert windows.index("if (-not $isPdc) {") < windows.index("& dsacls @dsaclsArgs")

    samba = _step(samba_script, 2)
    assert 'if [ "${IS_PDC}" != "yes" ]; then' in samba
    assert "delegation: done on the PDC" in samba
    assert samba.index('if [ "${IS_PDC}" != "yes" ]; then') < samba.index(
        "ad_write_setup.py\" delegate"
    )


def test_the_pdc_is_found_with_the_role_owner(
    windows_script: str, samba_script: str
) -> None:
    """The PDC is the controller whose rootDSE names the role owner."""
    assert "Get-ADRootDSE -Properties dsServiceName" in windows_script
    assert "fSMORoleOwner" in windows_script
    assert "dsServiceName" in samba_script
    assert "fSMORoleOwner" in samba_script


def test_the_sshd_restart_is_the_last_step(windows_script: str) -> None:
    """The restart of sshd is the last thing the script does.

    A restart of sshd that is a child of the SSH session dies with the
    session, so it goes through a one-shot SYSTEM task, and it is the
    last step of the script.
    """
    restart = windows_script.index("Step 8: the sshd restart")
    for number in range(0, 8):
        assert windows_script.index(f"Step {number}:") < restart
    assert "Register-ScheduledTask -TaskName $RestartTask" in windows_script
    assert "New-ScheduledTaskPrincipal -UserId 'SYSTEM'" in windows_script
    assert "Restart-Service sshd -Force" in windows_script
    assert "& $sshdExe -t" in windows_script
    assert windows_script.rstrip().endswith("}")


def test_the_sshd_configuration_is_put_back_when_it_is_refused(
    windows_script: str,
) -> None:
    """A refused configuration is put back the way it was read."""
    assert "sshd_config.bak-newton-write" in windows_script
    assert (
        "[System.IO.File]::WriteAllText($SshdConfig, $config, "
        "(New-Object System.Text.UTF8Encoding($false)))"
    ) in windows_script
    assert "sshd refused the configuration" in windows_script


# ---- the static checks ------------------------------------------------------


def test_the_script_never_uses_invoke_expression(
    windows_script: str, samba_script: str
) -> None:
    """No step builds a command out of text."""
    assert "Invoke-Expression" not in windows_script
    assert "Invoke-Expression" not in samba_script
    assert "eval " not in samba_script


def test_the_script_never_builds_a_plain_password(windows_script: str) -> None:
    """The password of the account is never a plain string.

    The secure string is built one character at a time, so the password
    is never a string that a module would log.
    """
    assert "-AsPlainText" not in windows_script
    assert "ConvertTo-SecureString" not in windows_script
    assert "$secure.AppendChar(" in windows_script


def test_the_script_never_holds_the_key(windows_script: str, samba_script: str) -> None:
    """The key is never printed and it is never in the text of the script.

    Only the fingerprint is shown, so that the owner may compare it with
    the one the Newton host printed.
    """
    key = approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE)
    fingerprint = approve.approval_fingerprint(key)
    for script in (windows_script, samba_script):
        assert key not in script
        assert fingerprint not in script
    assert "Write-Host ($keyHex" not in windows_script
    assert "print(key.hex())" not in samba_script
    assert "fingerprint" in windows_script
    assert "fingerprint" in samba_script


def test_dsacls_is_run_with_an_argv_array(windows_script: str) -> None:
    """dsacls is run with an argument array, never with a command string."""
    assert "$dsaclsArgs = @($ou, '/I:S', '/G', $ace)" in windows_script
    assert "$dsaclsArgs = @($ou, '/I:T', '/G', $ace)" in windows_script
    assert "$dsaclsArgs = @($DomainDn, '/G', $headAce)" in windows_script
    assert "& dsacls @dsaclsArgs" in windows_script
    for line in windows_script.splitlines():
        stripped = line.strip()
        if stripped.startswith("& dsacls"):
            assert "+" not in stripped, f"a command string is built: {line}"
            assert "$" not in stripped.split("@")[0], (
                f"the argument of dsacls is built: {line}"
            )


def test_samba_tool_is_run_with_an_argv_array(samba_script: str) -> None:
    """samba-tool is run with an argument array, never with a command
    string."""
    assert '["samba-tool", "dsacl", "set", "--objectdn", dn, "--sddl"' in samba_script
    assert '["samba-tool", "dsacl", "get", "--objectdn", dn]' in samba_script
    assert 'samba-tool domain exportkeytab "${KEYTAB_PATH}" --principal="${PRINCIPAL}"' in (
        samba_script
    )
    for line in samba_script.splitlines():
        stripped = line.strip()
        if stripped.startswith("samba-tool "):
            assert "+" not in stripped, f"a command string is built: {line}"


def test_the_windows_script_holds_no_guid_of_a_schema_object(
    windows_script: str,
) -> None:
    """No GUID of a schema object is typed in the script.

    The GUIDs of the script are the one of the Default Domain
    Controllers Policy and the one of the right of a password reset,
    and the contract names both.  The GUID of the right is typed as the
    value the directory is CHECKED against: the GUID that the
    script uses is the one the directory answered, and the read one is
    refused unless it is that value.
    """
    found = set(GUID_RE.findall(windows_script))
    assert found == {DC_POLICY_GUID, RESET_PASSWORD_GUID}


def test_the_samba_script_holds_no_guid_at_all(samba_script: str) -> None:
    """The Samba script reads every GUID from the schema at run time."""
    assert GUID_RE.findall(samba_script) == []


def test_the_script_holds_no_private_key(
    windows_script: str, samba_script: str
) -> None:
    """Only the public key of the write key is in the script."""
    for script in (windows_script, samba_script):
        assert f"ssh-ed25519 {KEY_BODY}" in script
        assert "PRIVATE KEY" not in script
        assert "BEGIN OPENSSH" not in script


# ---- the delegation ---------------------------------------------------------


def test_the_delegation_is_exactly_the_list_of_the_contract(
    windows_script: str, samba_script: str
) -> None:
    """The script grants the rights of SPEC-1.4 section 8, and no more."""
    expected = [
        ("userAccountControl", "user"),
        ("msDS-SupportedEncryptionTypes", "user"),
        ("lockoutTime", "user"),
        ("name", "user"),
        ("cn", "user"),
        ("userAccountControl", "computer"),
        ("msDS-SupportedEncryptionTypes", "computer"),
        ("name", "computer"),
        ("cn", "computer"),
        ("member", "group"),
    ]
    assert write.DELEGATED_PROPERTIES == tuple(expected)
    for attribute, klass in expected:
        assert (
            f"@{{ right = 'WP'; objectType = 'property:{attribute}'; "
            f"inherited = '{klass}' }}"
        ) in windows_script
        assert f'("{attribute}", "{klass}")' in samba_script


def test_the_delegation_grants_the_child_rights(
    windows_script: str, samba_script: str
) -> None:
    """The create-child and delete-child rights are granted, per class.

    On Windows the measured dsacls form grants the two rights in ONE
    ace, ``CCDC``, and there is one ace per class of child.
    """
    assert "@{ right = 'CCDC'; objectType = 'user'; inherited = '' }" in windows_script
    assert "@{ right = 'CCDC'; objectType = 'computer'; inherited = '' }" in windows_script
    assert '("create", "user")' in samba_script
    assert '("delete", "user")' in samba_script
    assert '("create", "computer")' in samba_script
    assert '("delete", "computer")' in samba_script


def test_the_head_of_the_domain_gets_the_quota_right(
    windows_script: str, samba_script: str
) -> None:
    """The machine account quota is granted on the head of the domain, and
    it is not inherited."""
    assert "property:ms-DS-MachineAccountQuota" in windows_script
    assert "HEAD_PROPERTY = \"ms-DS-MachineAccountQuota\"" in samba_script
    assert 'wanted = ace(sid, WRITE_PROPERTY, head_guid, "", "")' in samba_script


def test_the_delegation_is_inherited_to_the_subtree(
    windows_script: str, samba_script: str
) -> None:
    """The rights of a delegated location are inherited to its subtree.

    On Windows the inheritance is asked for by the measured flags of
    dsacls: ``/I:S`` for a property right and ``/I:T`` for a right of
    the children.
    """
    assert "'/I:S'" in windows_script
    assert "'/I:T'" in windows_script
    assert '"OICI"' in samba_script


def test_each_ace_is_added_only_when_it_is_missing(
    windows_script: str, samba_script: str
) -> None:
    """An ACE that is already there is reported and not added again."""
    assert "Test-AcePresent" in windows_script
    assert "is present" in windows_script
    assert "is added" in windows_script
    assert "same_ace" in samba_script
    assert "is present" in samba_script
    assert "is added" in samba_script


# ---- the account ------------------------------------------------------------


def test_the_account_is_created_with_a_random_password(
    windows_script: str, samba_script: str
) -> None:
    """The password is generated inside the script and thrown away."""
    assert "New-Object 'System.Byte[]' 32" in windows_script
    assert "-AccountPassword $secure" in windows_script
    assert "It was not shown and it was not stored" in windows_script
    assert (
        'samba-tool user create "${OPS_NAME}" --random-password' in samba_script
    )
    assert "It was not shown and it was not stored" in samba_script


def test_the_account_may_not_be_delegated(
    windows_script: str, samba_script: str
) -> None:
    """The account is sensitive and cannot be delegated."""
    assert "0x100000" in windows_script
    assert "1048576" in samba_script
    assert "may not be delegated" in windows_script
    assert "may not be delegated" in samba_script


def test_the_privileged_groups_of_the_account_are_refused(
    windows_script: str, samba_script: str
) -> None:
    """The transitive groups of the account may hold no privileged group."""
    assert "tokenGroups" in windows_script
    assert "Test-PrivilegedSid" in windows_script
    assert "holds a privileged group" in windows_script
    assert "tokenGroups" in samba_script
    assert "is_privileged_sid" in samba_script
    assert "holds a privileged group" in samba_script
    for rid in (498, 512, 516, 518, 519, 520, 521, 525, 526, 527):
        assert str(rid) in windows_script
        assert str(rid) in samba_script
    for sid in write.PRIVILEGED_BUILTIN_SIDS:
        assert sid in windows_script
        assert sid in samba_script


def test_the_account_waits_for_the_replication(
    windows_script: str, samba_script: str
) -> None:
    """A controller that has not got the account yet waits for it."""
    assert "AddMinutes(10)" in windows_script
    assert "has not reached this controller within 10 minutes" in windows_script
    assert "600" in samba_script
    assert "has not reached this controller within 10 minutes" in samba_script


def test_the_replication_rights_are_refused(
    windows_script: str, samba_script: str
) -> None:
    """The account may hold no right that replicates the directory."""
    assert "Test-NoReplicationRight" in windows_script
    assert "replicates the directory" in windows_script
    assert '"rights"' in samba_script
    assert "replicates the directory" in samba_script


# ---- the files --------------------------------------------------------------


def test_the_helper_is_embedded_and_checked_against_its_hash(
    windows_script: str, samba_script: str, helpers: Path
) -> None:
    """The helper of the package is embedded and it is checked."""
    windows = (helpers / "write.ps1").read_bytes()
    samba = (helpers / "newton-ad-samba-write").read_bytes()
    assert hashlib.sha256(windows).hexdigest() in windows_script
    assert hashlib.sha256(samba).hexdigest() in samba_script
    assert "Get-FileHash -Algorithm SHA256" in windows_script
    assert "sha256sum" in samba_script


def test_the_helper_is_configured_with_the_domain_device(
    windows_script: str, samba_script: str
) -> None:
    """device.txt holds the name of the device that stands for the domain.

    A request names the domain (SPEC-1.4-REQUEST section 1: ``device``
    names the domain), so the helper of every DC answers to the domain
    device's name and not to this controller's own inventory name.
    """
    assert "$DeviceFilePath = 'C:\\ProgramData\\Newton\\ad\\device.txt'" in (
        windows_script
    )
    assert (
        '[System.IO.File]::WriteAllText($DeviceFilePath, $DomainDevice + "`n"'
        in windows_script
    )
    assert "WriteAllText($DeviceFilePath, $Device +" not in windows_script
    assert "DEVICE_FILE='/etc/newton-ad/device.txt'" in samba_script
    assert (
        'printf \'%s\\n\' "${DOMAIN_DEVICE}" > "${WORK_DIR}/device.txt"'
        in samba_script
    )
    assert 'printf \'%s\\n\' "${DEVICE}"' not in samba_script


def test_the_approval_key_is_derived_with_the_domain_device(
    windows_script: str, samba_script: str
) -> None:
    """The salt of the approval key is the domain device's name.

    Every DC of the domain holds the same K (SPEC-1.4-REQUEST section
    1), and the Newton host derives K once, for the device that stands
    for the domain: the derivation on the DC must salt with that name,
    or the key of a second DC never matches the one the host holds.
    """
    assert "Get-ApprovalKeyHex $passphrase $DomainDevice $ApprovalSalt" in windows_script
    assert "Get-ApprovalKeyHex $passphrase $Device" not in windows_script
    assert (
        'approval.py" "${DOMAIN_DEVICE}" "${APPROVAL_KEY_PATH}" "${APPROVAL_SALT}"'
        in samba_script
    )
    assert 'approval.py" "${DEVICE}"' not in samba_script
    # The passphrase is asked for the key of the domain device, the one
    # the owner also types on the Newton host.
    assert "('approval passphrase for ' + $DomainDevice)" in windows_script


def test_the_generated_lines_write_the_domain_device_into_the_device_file(
    helpers: Path, tmp_path: Path
) -> None:
    """What lands in the device file of a second DC is the domain device.

    The line each script carries is run as it is printed, with the
    assignments of a setup that names win-dc1 as the domain device of
    win-dc2.
    """
    windows = write.windows_write_script(approval_salt=None, 
        domain=DOMAIN,
        pubkey=write.validate_public_key(PUBLIC_KEY),
        device="win-dc2",
        host="windc2.win.newton.test",
        ous=[OU],
        domain_device="windc1",
    )
    line = next(
        text
        for text in windows.splitlines()
        if text.startswith("[System.IO.File]::WriteAllText($DeviceFilePath")
    )
    device_file = tmp_path / "device.txt"
    program = "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"$DeviceFilePath = '{device_file}'",
            "$DomainDevice = 'windc1'",
            line,
            "Write-Output 'ok'",
        ]
    )
    path = tmp_path / "win-device.ps1"
    path.write_text(program, encoding="utf-8")
    result = subprocess.run(
        [_pwsh(), "-NoProfile", "-NonInteractive", "-File", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert device_file.read_text(encoding="utf-8") == "windc1\n"

    samba = write.samba_write_script(approval_salt=None, 
        domain="lab.newton.test",
        pubkey=write.validate_public_key(PUBLIC_KEY),
        device="sambadc2",
        host="sambadc2.lab.newton.test",
        ous=["OU=Users,DC=lab,DC=newton,DC=test"],
        domain_device="sambadc1",
    )
    samba_line = next(
        text
        for text in samba.splitlines()
        if text.startswith("printf") and text.endswith('device.txt"')
    )
    work = tmp_path / "work"
    work.mkdir()
    script = "\n".join(
        [
            "DEVICE='sambadc2'",
            "DOMAIN_DEVICE='sambadc1'",
            f"WORK_DIR='{work}'",
            samba_line,
        ]
    )
    script_path = tmp_path / "samba-device.sh"
    script_path.write_text(script, encoding="utf-8")
    run = subprocess.run(
        ["bash", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    assert (work / "device.txt").read_text(encoding="utf-8") == "sambadc1\n"


def test_the_transaction_store_is_protected(
    windows_script: str, samba_script: str
) -> None:
    """The transaction store is protected the way the contract says.

    On Windows SYSTEM and Administrators have full control and the write
    account may read the store, create files in it and write them, but
    it may not delete anything.  On Samba the store is root's alone.
    """
    assert "$TxDir = 'C:\\ProgramData\\Newton\\ad\\tx'" in windows_script
    assert "'Read, CreateFiles, WriteData'" in windows_script
    assert "TX_DIR='/var/lib/newton-ad/tx'" in samba_script
    assert "install -d -m 0700 -o root -g root" in samba_script


def test_the_approval_key_file_is_protected(
    windows_script: str, samba_script: str
) -> None:
    """The key file is readable by SYSTEM, by Administrators and by the
    write account, and by nobody else."""
    assert "$ApprovalKeyPath = 'C:\\ProgramData\\Newton\\ad\\approval.key'" in (
        windows_script
    )
    assert "APPROVAL_KEY_PATH='/etc/newton-ad/approval.key'" in samba_script
    assert "chmod 0600" in samba_script


def test_the_key_is_written_as_64_lowercase_hex(
    windows_script: str, samba_script: str
) -> None:
    """The key file holds 64 lowercase hexadecimal characters and a
    newline."""
    assert "$keyHex + \"`n\"" in windows_script
    assert "stream.write(key.hex() + \"\\n\")" in samba_script


# ---- the login --------------------------------------------------------------


def test_the_windows_login_writes_the_key_and_the_sshd_block(
    windows_script: str,
) -> None:
    """The key file, its access control list and the sshd block."""
    assert (
        "$AuthorizedKeysPath = 'C:\\ProgramData\\Newton\\ad\\write_authorized_keys'"
        in windows_script
    )
    assert "'ReadAndExecute'" in windows_script
    assert "CN=OpenSSH Users,CN=Builtin," in windows_script
    assert "Add-ADGroupMember -Identity $openSshUsers -Members $OpsName" in (
        windows_script
    )
    assert "Match User $($netbios)\\$OpsName" in windows_script
    assert (
        "ForceCommand C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive "
        "-ExecutionPolicy Bypass -File C:\\ProgramData\\Newton\\ad\\write.ps1"
    ) in windows_script
    assert "PermitTTY no" in windows_script
    assert "AllowTcpForwarding no" in windows_script
    assert "PermitTunnel no" in windows_script
    assert "X11Forwarding no" in windows_script
    assert "AllowAgentForwarding no" in windows_script


def test_the_samba_login_writes_the_sudoers_line_last(samba_script: str) -> None:
    """The sudoers line is the last thing the script writes.

    A run that stops before it leaves no sudoers line behind, so a host
    that is not ready never lets the account run the write helper.
    """
    assert "LOGIN_NAME='newton-ops-ssh'" in samba_script
    assert (
        'SUDOERS_LINE=\'newton-ops-ssh ALL=(root) NOPASSWD: '
        '/usr/local/sbin/newton-ad-samba-write ""\''
    ) in samba_script
    assert "visudo -cf" in samba_script
    assert (
        'restrict,command="sudo -n /usr/local/sbin/newton-ad-samba-write" '
        "ssh-ed25519"
    ) in samba_script
    login = _step(samba_script, 6)
    assert login.index("visudo -cf") > login.index("authorized_keys")
    assert login.index("visudo -cf") > login.index("useradd")


def test_the_samba_sudoers_line_is_checked_before_anything_is_installed(
    samba_script: str,
) -> None:
    """visudo checks the sudoers line in the pre-checks, before the first
    install, so a line visudo refuses stops the run with nothing installed.
    The check in step 6 stays; its message says what is in place by then
    (every step before it) and
    that the SSH channel is not enabled, never that nothing was installed."""
    prechecks = _step(samba_script, 0)
    assert 'printf \'%s\\n\' "${SUDOERS_LINE}" > "${WORK_DIR}/sudoers.check"' in prechecks
    assert 'visudo -cf "${WORK_DIR}/sudoers.check"' in prechecks
    check = prechecks.index('visudo -cf "${WORK_DIR}/sudoers.check"')
    refused = prechecks[check:]
    assert "Nothing was installed" in refused[: refused.index("exit 1")]
    start = samba_script.index("Step 0:")
    first_install = min(
        found
        for found in (
            samba_script.find(word, start)
            for word in ("install -", "install_blob ", "systemctl ", "useradd ", "samba-tool user")
        )
        if found >= 0
    )
    assert samba_script.index('visudo -cf "${WORK_DIR}/sudoers.check"') < first_install
    login = _step(samba_script, 6)
    assert "Nothing was installed" not in login
    assert (
        "the newton-ops account and its delegation, the approval key, the helper and "
        "its files, the sweep timer, the keytab, the local login and its authorized_keys "
        "are in place, and no new sudoers line was installed: on a first run the SSH "
        "channel is not enabled; on a rerun the sudoers file of the earlier run is left "
        "as it was"
    ) in login


def test_the_samba_keytab_is_made_and_proved(samba_script: str) -> None:
    """The keytab is made on every controller and it is proved."""
    assert "KEYTAB_PATH='/etc/newton-ad/ops.keytab'" in samba_script
    assert 'samba-tool domain exportkeytab "${KEYTAB_PATH}"' in samba_script
    assert "klist -k" in samba_script
    assert "kinit -k -t" in samba_script
    assert "mktemp -d /run/newton-ad-keytab.XXXXXX" in samba_script
    assert "chmod 0600" in samba_script
    # The script never writes an ops.secret.
    assert "ops.secret" not in samba_script


def test_the_sebatchlogonright_is_granted_on_the_pdc(windows_script: str) -> None:
    """The right is granted on the PDC only, through one GPO, and the
    holders of the right are kept."""
    assert DC_POLICY_GUID in windows_script
    assert "Backup-GPO -Guid $DefaultDcPolicyGuid" in windows_script
    assert "GptTmpl.inf" in windows_script
    assert "SeBatchLogonRight" in windows_script
    assert "gpupdate /target:computer /force" in windows_script
    assert "secedit /export /areas USER_RIGHTS" in windows_script
    assert "versionNumber" in windows_script
    assert "GPT.INI" in windows_script
    batch = _step(windows_script, 6)
    assert "if ($isPdc) {" in batch
    assert batch.index("if ($isPdc) {") < batch.index("gpupdate")


def test_the_inventory_entry_is_printed(
    windows_script: str, samba_script: str
) -> None:
    """The inventory entry names the platform, the domain, the host, the
    user and the key."""
    assert 'platform = "ad-windows-write"' in windows_script
    assert "('ad_domain = \"' + $DomainDevice + '\"')" in windows_script
    assert 'host = "' in windows_script
    assert 'user = "newton-ops@' in windows_script
    assert 'key_file = "' in windows_script
    assert 'platform = "ad-samba-write"' in samba_script
    assert 'ad_domain = "${DOMAIN_DEVICE}"' in samba_script
    assert 'user = "${LOGIN_NAME}"' in samba_script
    assert 'key_file = "' in samba_script
    # The path of the key of this controller is named too.
    assert "$AuthorizedKeysPath" in windows_script
    assert "${KEYFILE}" in samba_script
    # The placeholders the owner fills in are named as such.
    assert (
        "The key_file and known_hosts lines of the entry are placeholders "
        "the owner fills in."
    ) in windows_script
    assert (
        "The key_file and known_hosts lines of the entry are placeholders "
        "the owner fills in."
    ) in samba_script


def test_the_entry_prints_the_guid_of_the_domain_head(
    windows_script: str, samba_script: str, tmp_path: Path
) -> None:
    """The entry carries the objectGUID of the domain head, after ad_domain.

    The maq verb targets the domain head by that guid, and the plan
    refuses to build one when the inventory holds no guid for the head.
    The Windows script reads the guid with the same base read of the
    head that finds the role owner; the Samba script reads it with the
    same ldbsearch the pre-checks use.
    """
    assert (
        "-LDAPFilter '(objectClass=domainDNS)' -Properties fSMORoleOwner, objectGuid"
        in windows_script
    )
    assert 'Write-Host (\'ad_domain_guid = "\' + $DomainHeadGuid + \'"\')' in (
        windows_script
    )
    assert "ldif_value objectGUID" in samba_script
    assert 'ad_domain_guid = "${DOMAIN_GUID}"' in samba_script

    for lines in (
        _windows_entry_lines(windows_script, tmp_path),
        _samba_entry_lines(samba_script, tmp_path),
    ):
        block = _entry_block(lines)
        domain_at = next(
            index for index, line in enumerate(block)
            if line.startswith("ad_domain = ")
        )
        guid_at = next(
            index for index, line in enumerate(block)
            if line.startswith("ad_domain_guid = ")
        )
        assert guid_at == domain_at + 1


def test_the_entry_prints_the_delegated_ous(
    windows_script: str, samba_script: str, tmp_path: Path
) -> None:
    """The entry carries the objectGUID of every delegated location.

    Only an ``ou`` param of an AD recipe is checked against them, so the
    entry has to name them, in the order of the delegated locations.
    """
    assert "delegated_ous = [" in windows_script
    assert "delegated_ous = [" in samba_script

    for lines in (
        _windows_entry_lines(windows_script, tmp_path),
        _samba_entry_lines(samba_script, tmp_path),
    ):
        block = _entry_block(lines)
        assert any(line.startswith("delegated_ous = ") for line in block)
        domain_at = next(
            index for index, line in enumerate(block) if line.startswith("ad_domain = ")
        )
        guid_at = next(
            index
            for index, line in enumerate(block)
            if line.startswith("ad_domain_guid = ")
        )
        delegated_at = next(
            index
            for index, line in enumerate(block)
            if line.startswith("delegated_ous = ")
        )
        assert delegated_at == guid_at + 1


def test_a_delegated_guid_that_is_not_a_guid_stops_the_setup(
    windows_script: str, samba_script: str
) -> None:
    """The guids of the delegated locations are read in the pre-checks.

    A guid that is not a guid stops the setup before step 1, where
    nothing has been changed yet.
    """
    for script in (windows_script, samba_script):
        prechecks = _step(script, 0)
        assert "the objectGUID of a delegated location is not a guid" in prechecks
        assert "objectGUID" in prechecks
    assert "ldif_value objectGUID" in samba_script
    assert "Get-ADObject -Identity $ou -Properties objectGuid" in windows_script


# ---- the domain device of the entry -------------------------------------------


_WIN_ASSIGNMENT_RE = re.compile(r"^\$(?:Device|Domain|DomainDevice|WriteHost|AuthorizedKeysPath) = '[^']*'$")
_SAMBA_ASSIGNMENT_RE = re.compile(r"^(?:DEVICE|DOMAIN|DOMAIN_DEVICE|WRITE_HOST|LOGIN_NAME|KEYFILE)='[^']*'$")


def _windows_entry_lines(script: str, tmp_path: Path) -> list[str]:
    """The lines the Windows script prints for the entry, run as they are."""
    program = "\n".join(
        [
            *[line for line in script.splitlines() if _WIN_ASSIGNMENT_RE.match(line)],
            _step(script, 7),
        ]
    )
    path = tmp_path / "win-entry.ps1"
    path.write_text(program, encoding="utf-8")
    result = subprocess.run(
        [_pwsh(), "-NoProfile", "-NonInteractive", "-File", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.splitlines()


def _samba_entry_lines(script: str, tmp_path: Path) -> list[str]:
    """The lines the Samba script prints for the entry, run as they are."""
    program = "\n".join(
        [
            *[line for line in script.splitlines() if _SAMBA_ASSIGNMENT_RE.match(line)],
            _step(script, 7),
        ]
    )
    path = tmp_path / "samba-entry.sh"
    path.write_text(program, encoding="utf-8")
    result = subprocess.run(
        ["bash", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.splitlines()


def _entry_block(lines: list[str]) -> list[str]:
    """The [devices.<name>] block of the printed lines, nothing else."""
    start = next(
        index for index, line in enumerate(lines) if line.startswith("[devices.")
    )
    block: list[str] = []
    for line in lines[start:]:
        if line.startswith("[") or re.match(r"^[a-z_]+ = ", line):
            block.append(line)
        else:
            break
    return block


def test_the_entry_prints_the_device_as_the_domain_device_by_default(
    windows_script: str, samba_script: str, tmp_path: Path
) -> None:
    """Without --domain-device the entry names its own device.

    The server refuses an ``ad_domain`` that is not an inventory name,
    so the entry may not print the DNS name of the domain there.
    """
    assert 'ad_domain = "windc1"' in _windows_entry_lines(windows_script, tmp_path)
    assert 'ad_domain = "sambadc1"' in _samba_entry_lines(samba_script, tmp_path)


def test_the_entry_prints_the_domain_device_of_the_argument(
    helpers: Path, tmp_path: Path
) -> None:
    """With --domain-device the entry names that device."""
    windows = write.windows_write_script(approval_salt=None, 
        domain=DOMAIN,
        pubkey=write.validate_public_key(PUBLIC_KEY),
        device=DEVICE,
        host=HOST,
        ous=[OU],
        domain_device="dc1",
    )
    samba = write.samba_write_script(approval_salt=None, 
        domain="lab.newton.test",
        pubkey=write.validate_public_key(PUBLIC_KEY),
        device="sambadc1",
        host="sambadc1.lab.newton.test",
        ous=["OU=Users,DC=lab,DC=newton,DC=test"],
        domain_device="dc1",
    )

    assert "$DomainDevice = 'dc1'" in windows
    assert "DOMAIN_DEVICE='dc1'" in samba
    assert 'ad_domain = "dc1"' in _windows_entry_lines(windows, tmp_path)
    assert 'ad_domain = "dc1"' in _samba_entry_lines(samba, tmp_path)


def test_both_entries_tell_the_owner_to_pass_the_domain_device(
    windows_script: str, samba_script: str, tmp_path: Path
) -> None:
    """Both scripts tell the owner how to set up the other DCs.

    The entry of a DC names the device that stands for the domain, and
    the owner of a DC that is not that device has to run the setup
    with --domain-device.  Both scripts say so.
    """
    hint = "On every other DC, run the setup with --domain-device <that name>."

    assert hint in "\n".join(_windows_entry_lines(windows_script, tmp_path))
    assert hint in "\n".join(_samba_entry_lines(samba_script, tmp_path))


def test_a_domain_device_outside_the_grammar_is_refused(
    helpers: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A --domain-device that is not an inventory name is refused.

    It is refused the way a bad --device is: the same pattern, the same
    error, the same exit code.
    """
    with pytest.raises(write.SetupError):
        write.windows_write_script(approval_salt=None, 
            domain=DOMAIN,
            pubkey=write.validate_public_key(PUBLIC_KEY),
            device=DEVICE,
            host=HOST,
            ous=[OU],
            domain_device="Win.newton.test",
        )
    with pytest.raises(write.SetupError):
        write.samba_write_script(approval_salt=None, 
            domain="lab.newton.test",
            pubkey=write.validate_public_key(PUBLIC_KEY),
            device="sambadc1",
            host="sambadc1.lab.newton.test",
            ous=["OU=Users,DC=lab,DC=newton,DC=test"],
            domain_device="Win.newton.test",
        )
    key = tmp_path / "write.pub"
    key.write_text(PUBLIC_KEY + "\n", encoding="utf-8")

    for platform in ("windows", "samba"):
        code = write.main(
            [
                "write",
                platform,
                "--approval-salt",
                "v1",
                "--domain",
                DOMAIN,
                "--pubkey",
                str(key),
                "--device",
                DEVICE,
                "--host",
                HOST,
                "--ou",
                OU,
                "--domain-device",
                "Win.newton.test",
            ]
        )

        assert code == 2
        assert "domain device" in capsys.readouterr().err


def test_the_printed_entries_load_through_the_inventory(
    windows_script: str,
    samba_script: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The entries the two scripts print are entries the server accepts.

    The placeholder lines are filled with the values of the other
    inventory tests, the guid of the domain head with a valid guid, and
    the entries go through the loader of the server, the one the MCP
    reads the inventory with.
    """
    key = tmp_path / "id_ed25519"
    key.write_text("synthetic\n", encoding="utf-8")
    key.chmod(0o600)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("192.0.2.10 ssh-ed25519 synthetic\n", encoding="utf-8")

    guids = {
        "[devices.windc1]": WIN_DOMAIN_GUID,
        "[devices.sambadc1]": SAMBA_DOMAIN_GUID,
    }
    delegated = {
        "[devices.windc1]": WIN_DELEGATED_GUID,
        "[devices.sambadc1]": SAMBA_DELEGATED_GUID,
    }
    blocks = []
    for lines in (
        _windows_entry_lines(windows_script, tmp_path),
        _samba_entry_lines(samba_script, tmp_path),
    ):
        filled = []
        header = next(line for line in _entry_block(lines) if line.startswith("["))
        for line in _entry_block(lines):
            if line.startswith("key_file"):
                line = f'key_file = "{key}"'
            elif line.startswith("known_hosts"):
                line = f'known_hosts = "{known_hosts}"'
            elif line.startswith("ad_domain_guid"):
                line = f'ad_domain_guid = "{guids[header]}"'
            elif line.startswith("delegated_ous"):
                # The guids of the delegated locations are read on the
                # controller, so the printed line is empty here.
                line = f'delegated_ous = ["{delegated[header]}"]'
            filled.append(line)
        blocks.append("\n".join(filled))
    path = tmp_path / "devices.toml"
    path.write_text("\n".join(blocks) + "\n", encoding="utf-8")
    path.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))

    devices = load_inventory()

    assert devices["windc1"].ad_domain == "windc1"
    assert devices["sambadc1"].ad_domain == "sambadc1"
    assert devices["windc1"].ad_domain_guid == WIN_DOMAIN_GUID
    assert devices["sambadc1"].ad_domain_guid == SAMBA_DOMAIN_GUID
    assert inventory.domain_guid(devices, "windc1") == WIN_DOMAIN_GUID
    assert inventory.domain_guid(devices, "sambadc1") == SAMBA_DOMAIN_GUID


# ---- the grammars -----------------------------------------------------------


@pytest.mark.parametrize(
    "ou",
    [
        "OU=Users,DC=win,DC=newton,DC=test",
        "CN=Users,DC=win,DC=newton,DC=test",
        "OU=Staff,OU=Users,DC=win,DC=newton,DC=test",
        "OU=Staff,OU=Users,DC=WIN,DC=NEWTON,DC=TEST",
    ],
)
def test_a_delegated_location_inside_the_domain_is_accepted(ou: str) -> None:
    """A location inside the domain is delegated."""
    assert write.validate_ou(ou, DOMAIN) == ou


@pytest.mark.parametrize(
    "ou",
    [
        "",
        "Users",
        "OU=Users",
        "OU=Users,DC=other,DC=newton,DC=test",
        "OU=Users,DC=win,DC=newton",
        "OU=Users,DC=win,DC=newton,DC=test,DC=extra",
        "XX=Users,DC=win,DC=newton,DC=test",
        "OU=Users,DC=win,DC=newton,DC=test;whoami",
        "OU=Us'ers,DC=win,DC=newton,DC=test",
        "OU=Us$ers,DC=win,DC=newton,DC=test",
        "OU=Users,DC=win,DC=newton,DC=test\n",
        "OU=Us`ers,DC=win,DC=newton,DC=test",
        "OU=Us\\ers,DC=win,DC=newton,DC=test",
        "OU=Us<ers,DC=win,DC=newton,DC=test",
    ],
)
def test_a_delegated_location_outside_the_grammar_is_refused(ou: str) -> None:
    """A location that is not a name inside the domain is refused."""
    with pytest.raises(write.SetupError):
        write.validate_ou(ou, DOMAIN)


def test_the_head_of_the_domain_is_refused() -> None:
    """The head of the domain is not a delegated location."""
    with pytest.raises(write.SetupError) as refusal:
        write.validate_ou(DOMAIN_DN, DOMAIN)
    assert "head of the domain" in str(refusal.value)


def test_the_ou_of_the_domain_controllers_is_refused() -> None:
    """The OU of the domain controllers is not a delegated location.

    A write on the computer objects of that OU is a write on the
    account of a domain controller.
    """
    with pytest.raises(write.SetupError) as refusal:
        write.validate_ou(f"OU=Domain Controllers,{DOMAIN_DN}", DOMAIN)
    assert "domain controllers" in str(refusal.value)


def test_the_same_location_twice_is_refused() -> None:
    """The same location is named once."""
    with pytest.raises(write.SetupError):
        write.validate_ous([OU, OU], DOMAIN)


def test_a_run_without_a_location_is_refused() -> None:
    """At least one location is needed."""
    with pytest.raises(write.SetupError):
        write.validate_ous([], DOMAIN)


# ---- the approval key on this host ------------------------------------------


@pytest.fixture
def ad_inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An inventory with a router, the write entry that stands for a domain
    (windc1) and a second DC of that domain (windc2)."""
    key = tmp_path / "inv-key"
    key.write_text("k\n", encoding="utf-8")
    key.chmod(0o600)
    known = tmp_path / "inv-known_hosts"
    known.write_text("192.0.2.10 ssh-ed25519 AAAA\n", encoding="utf-8")
    blocks = [
        "[devices.router1]\nplatform = \"openwrt\"\nhost = \"192.0.2.1\"\n"
        f"user = \"root\"\nkey_file = \"{key}\"\n",
    ]
    for name, host in (("windc1", "192.0.2.10"), ("windc2", "192.0.2.11")):
        blocks.append(
            f"[devices.{name}]\nplatform = \"ad-windows-write\"\nhost = \"{host}\"\n"
            "user = \"newton-ops@win.newton.test\"\n"
            f"key_file = \"{key}\"\nknown_hosts = \"{known}\"\n"
            "ad_domain = \"windc1\"\ndomain = \"win.newton.test\"\n"
            f"ad_domain_guid = \"{WIN_DOMAIN_GUID}\"\n"
        )
    path = tmp_path / "inv-devices.toml"
    path.write_text("\n".join(blocks), encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    return path



def test_the_approval_key_stores_only_the_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """The file holds the fingerprint of the key and nothing else."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(write, "_getpass", lambda prompt: PASSPHRASE)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = write.main(["approval-key", DEVICE])

    assert code == 0
    path = tmp_path / "state" / "approval-fp" / DEVICE
    salt = _v2_salt(path)
    key = approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE, salt)
    fingerprint = approve.approval_fingerprint(key)
    assert capsys.readouterr().out.splitlines() == [
        fingerprint,
        "make each DC's setup script of this domain with "
        f"--approval-salt {salt.hex()} (newton-ad-setup write windows|samba)",
    ]
    assert path.read_text(encoding="ascii") == f"v2 {salt.hex()} {fingerprint}\n"
    assert key not in path.read_text(encoding="ascii")
    assert PASSPHRASE not in path.read_text(encoding="ascii")
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_the_approval_key_refuses_an_empty_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """An empty passphrase is a refusal and nothing is written."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(write, "_getpass", lambda prompt: "")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = write.main(["approval-key", DEVICE])

    assert code == 2
    assert "must not be empty" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / DEVICE).exists()


@pytest.mark.parametrize("typed", ["elevenchars", "\u00e9" * 11],
                         ids=["ascii", "non-ascii"])
def test_the_approval_key_refuses_a_passphrase_shorter_than_12(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path, typed: str,
) -> None:
    """Eleven characters, typed twice the same, are a refusal and nothing
    is written (counted in characters: eleven two-byte letters too)."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(write, "_getpass", lambda prompt: typed)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = write.main(["approval-key", DEVICE])

    assert code == 2
    assert "shorter than 12 characters" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / DEVICE).exists()


def test_the_approval_key_accepts_a_passphrase_of_12(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ad_inventory: Path,
) -> None:
    """Exactly twelve characters are enough."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(write, "_getpass", lambda prompt: "twelve-chars")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    assert write.main(["approval-key", DEVICE]) == 0
    assert (tmp_path / "state" / "approval-fp" / DEVICE).exists()


def test_the_approval_key_refuses_two_different_passphrases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """Two different passphrases are a refusal and nothing is written."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    answers = iter([PASSPHRASE, PASSPHRASE + " other"])
    monkeypatch.setattr(write, "_getpass", lambda prompt: next(answers))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = write.main(["approval-key", DEVICE])

    assert code == 2
    assert "do not match" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / DEVICE).exists()


def test_the_approval_key_refuses_a_device_that_is_not_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The device name is the name of an inventory device."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))

    code = write.main(["approval-key", "Wind DC1"])

    assert code == 2
    assert "device name" in capsys.readouterr().err


def test_the_approval_key_refuses_a_stdin_that_is_not_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """The passphrase is read from a terminal, never from a pipe."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=True)

    code = write.main(["approval-key", DEVICE])

    assert code == 2
    assert "terminal" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / DEVICE).exists()


# ---- the key parity ---------------------------------------------------------


def _pwsh() -> str:
    """The PowerShell of this machine, when it is there."""
    if PWSH.exists():
        return str(PWSH)
    found = shutil.which("pwsh")
    if found:
        return found
    pytest.skip("pwsh is not on this machine")


def test_the_powershell_code_derives_the_same_key(
    windows_script: str, tmp_path: Path
) -> None:
    """The PowerShell of the script derives the key of ``derive_k``.

    The passphrase and the device are fixed, so the key and the
    fingerprint are the ones of the Newton host.
    """
    program = "\n".join(
        [
            _powershell_function(windows_script, "Get-ApprovalKeyHex"),
            _powershell_function(windows_script, "Get-ApprovalFingerprintHex"),
            f"$key = Get-ApprovalKeyHex '{PASSPHRASE}' '{DEVICE}' '{SALT.hex()}'",
            "Write-Output $key",
            "Write-Output (Get-ApprovalFingerprintHex $key)",
            f"Write-Output (Get-ApprovalKeyHex '{PASSPHRASE}' '{DEVICE}' '')",
        ]
    )
    path = tmp_path / "key.ps1"
    path.write_text(program, encoding="utf-8")

    result = subprocess.run(
        [_pwsh(), "-NoProfile", "-NonInteractive", "-File", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    key = approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE, SALT)
    fingerprint = approve.approval_fingerprint(key)
    v1 = approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE)
    assert result.stdout.split() == [key, fingerprint, v1]


def test_the_python_code_derives_the_same_key(samba_script: str) -> None:
    """The Python of the script derives the key of ``derive_k``."""
    namespace: dict[str, object] = {"__name__": "newton_approval"}
    source = _embedded_python(samba_script, "approval.py")
    exec(compile(source, "approval.py", "exec"), namespace)

    key = namespace["derive"](PASSPHRASE, DEVICE, SALT.hex())  # type: ignore[operator]
    fingerprint = namespace["fingerprint"](key)  # type: ignore[operator]

    assert key.hex() == approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE, SALT)
    assert fingerprint == approve.approval_fingerprint(key.hex())
    # an empty salt is the v1 key of a domain set up before v2
    v1 = namespace["derive"](PASSPHRASE, DEVICE, "")  # type: ignore[operator]
    assert v1.hex() == approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE)


def test_the_two_scripts_ask_the_passphrase_twice(
    windows_script: str, samba_script: str
) -> None:
    """The passphrase is asked twice on the controller, without echo."""
    assert "Read-Host -AsSecureString" in windows_script
    assert windows_script.count("Read-Host -AsSecureString") == 2
    assert "getpass.getpass" in samba_script
    assert samba_script.count("getpass.getpass") == 2
    assert "the approval passphrase must not be empty" in windows_script
    assert "the two approval passphrases do not match" in windows_script
    assert "the approval passphrase must not be empty" in samba_script
    assert "the two approval passphrases do not match" in samba_script


def test_the_marshalled_string_of_the_passphrase_is_cleared(
    windows_script: str,
) -> None:
    """The BSTR of the passphrase is freed right after it is read."""
    assert "SecureStringToBSTR" in windows_script
    assert "ZeroFreeBSTR" in windows_script
    assert windows_script.count("ZeroFreeBSTR") == 2


# ---- the command line -------------------------------------------------------


def test_the_command_prints_the_windows_script(
    tmp_path: Path, helpers: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The write command prints the Windows script."""
    key = tmp_path / "write.pub"
    key.write_text(PUBLIC_KEY + "\n", encoding="utf-8")

    code = write.main(
        [
            "write",
            "windows",
            "--approval-salt",
            "v1",
            "--domain",
            DOMAIN,
            "--pubkey",
            str(key),
            "--device",
            DEVICE,
            "--host",
            HOST,
            "--ou",
            OU,
        ]
    )

    assert code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.startswith("# Newton's Active Directory write setup (Windows).")


def test_the_command_prints_the_samba_script(
    tmp_path: Path, helpers: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The write command prints the Samba script."""
    key = tmp_path / "write.pub"
    key.write_text(PUBLIC_KEY + "\n", encoding="utf-8")

    code = write.main(
        [
            "write",
            "samba",
            "--approval-salt",
            "v1",
            "--domain",
            "lab.newton.test",
            "--pubkey",
            str(key),
            "--device",
            "sambadc1",
            "--host",
            "sambadc1.lab.newton.test",
            "--ou",
            "OU=Users,DC=lab,DC=newton,DC=test",
        ]
    )

    assert code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.startswith("#!/usr/bin/env bash\n")


def test_the_command_refuses_a_location_outside_the_domain(
    tmp_path: Path, helpers: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A location that is not inside the domain is refused."""
    key = tmp_path / "write.pub"
    key.write_text(PUBLIC_KEY + "\n", encoding="utf-8")

    code = write.main(
        [
            "write",
            "windows",
            "--approval-salt",
            "v1",
            "--domain",
            DOMAIN,
            "--pubkey",
            str(key),
            "--device",
            DEVICE,
            "--host",
            HOST,
            "--ou",
            DOMAIN_DN,
        ]
    )

    assert code == 2
    assert "head of the domain" in capsys.readouterr().err


def test_the_command_refuses_a_build_without_the_write_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A build without the write helper says so and installs nothing."""
    monkeypatch.setattr(
        write, "WRITE_HELPER_PATH", tmp_path / "there-is-no-helper.ps1"
    )
    key = tmp_path / "write.pub"
    key.write_text(PUBLIC_KEY + "\n", encoding="utf-8")

    code = write.main(
        [
            "write",
            "windows",
            "--approval-salt",
            "v1",
            "--domain",
            DOMAIN,
            "--pubkey",
            str(key),
            "--device",
            DEVICE,
            "--host",
            HOST,
            "--ou",
            OU,
        ]
    )

    assert code == 2
    assert "the write helper is not in this build" in capsys.readouterr().err


def test_the_wrapper_routes_the_write_command(
    tmp_path: Path, helpers: Path
) -> None:
    """The wrapper in scripts/ hands the write command to the write module."""
    key = tmp_path / "write.pub"
    key.write_text(PUBLIC_KEY + "\n", encoding="utf-8")

    result = subprocess.run(
        [
            str(SCRIPT),
            "write",
            "windows",
            "--approval-salt",
            "v1",
            "--domain",
            DOMAIN,
            "--pubkey",
            str(key),
            "--device",
            DEVICE,
            "--host",
            HOST,
            "--ou",
            OU,
        ],
        capture_output=True,
        text=True,
        check=False,
        env={"PATH": "/usr/bin:/bin", "HOME": "/tmp"},
    )

    assert result.returncode == 0
    assert result.stdout.startswith(
        "# Newton's Active Directory write setup (Windows)."
    )


# ---- the scripts themselves -------------------------------------------------


def test_the_samba_script_is_valid_bash(tmp_path: Path, samba_script: str) -> None:
    """The script is written out and bash parses it."""
    if shutil.which("bash") is None:
        pytest.skip("bash is not on this machine")
    path = tmp_path / "newton-ad-write-setup.sh"
    path.write_text(samba_script, encoding="utf-8")

    result = subprocess.run(
        ["bash", "-n", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr


def test_the_windows_script_parses(tmp_path: Path, windows_script: str) -> None:
    """The script is written out and PowerShell parses it."""
    path = tmp_path / "newton-ad-write-setup.ps1"
    path.write_text(windows_script, encoding="utf-8")

    program = (
        "$errors = $null; $tokens = $null; "
        "$ast = [System.Management.Automation.Language.Parser]::ParseFile("
        f"'{path}', [ref]$tokens, [ref]$errors); "
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 1 }"
    )
    result = subprocess.run(
        [_pwsh(), "-NoProfile", "-NonInteractive", "-Command", program],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_the_embedded_python_of_the_samba_script_parses(samba_script: str) -> None:
    """The two programs the Samba script writes are valid Python."""
    for name in ("approval.py", "ad_write_setup.py"):
        source = _embedded_python(samba_script, name)
        compile(source, name, "exec")


# ---- the skill --------------------------------------------------------------


def test_skill_md_says_every_dc_takes_the_same_passphrase() -> None:
    """The owner types the same passphrase on every DC of the domain.

    The key of the approval is derived from the passphrase and from the
    name of the domain device, so a DC that was set up with another
    passphrase holds another key and refuses every change of the
    domain.  The skill says so, on one line, and the line is not
    wrapped: the owner reads it as it is printed.
    """
    text = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")

    assert "same approval passphrase on every DC" in text
    assert any(
        "same approval passphrase on every DC" in line
        for line in text.splitlines()
    )


# ---- approval-key names an AD domain entry and never overwrites in silence --


def _key_run(
    monkeypatch: pytest.MonkeyPatch, device: str, phrase: str, answer: str | None = None,
    *, v1: bool = False,
) -> int:
    monkeypatch.setattr(write, "_getpass", lambda prompt: phrase)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)
    asked: list[str] = []

    def ask(prompt: str) -> str:
        asked.append(prompt)
        if answer is None:
            raise AssertionError("approval-key asked to replace a fingerprint")
        return answer

    monkeypatch.setattr(write, "_ask", ask, raising=False)
    return write.main(["approval-key", device] + (["--v1"] if v1 else []))


def _fp(phrase: str, device: str, salt: bytes | None = None) -> str:
    return approve.approval_fingerprint(
        approve.derive_k(phrase.encode("utf-8"), device, salt)
    )


def _v2_salt(path: Path) -> bytes:
    """The salt of a v2 fingerprint file (key format v2, 2026-12-10)."""
    match = re.fullmatch(
        r"v2 ([0-9a-f]{32}) ([0-9a-f]{64})\n", path.read_text(encoding="ascii")
    )
    assert match, path.read_text(encoding="ascii")
    return bytes.fromhex(match.group(1))


def test_the_approval_key_refuses_a_router_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """A router's fingerprint is never written by newton-ad-setup:
    the name must be an AD write entry, and the refusal names the router
    command."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "state" / "approval-fp" / "router1"
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_text(f"v1 {_fp('router-pass', 'router1')}\n", encoding="ascii")

    code = _key_run(monkeypatch, "router1", "domain-pass")

    assert code == 2
    err = capsys.readouterr().err
    assert "not an AD write entry" in err
    assert "newton-router-setup router1 approval-key" in err
    assert path.read_text(encoding="ascii") == f"v1 {_fp('router-pass', 'router1')}\n"


def test_the_approval_key_records_a_name_not_yet_in_the_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """A new domain: the key comes first and the entry after the DC
    script printed it (the maintainer 2026-12-10: land with this
    stopgap), so a name the inventory does not hold yet is recorded,
    and the owner is told to add its entry."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))

    code = _key_run(monkeypatch, "newdc", PASSPHRASE)

    assert code == 0
    assert _v2_salt(tmp_path / "state" / "approval-fp" / "newdc")
    assert "not in the inventory yet" in capsys.readouterr().err


def test_the_approval_key_of_a_second_dc_names_the_domain_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """Only the entry that stands for the domain has a fingerprint that
    newton-approve reads: a second DC's name is refused and the domain
    entry is named."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))

    code = _key_run(monkeypatch, "windc2", PASSPHRASE)

    assert code == 2
    assert "approval-key windc1" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / "windc2").exists()


def test_the_approval_key_records_a_name_with_no_inventory_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """No inventory file yet (a host that manages only this new domain):
    no name can clash, so the key is recorded."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("NEWTON_INVENTORY", str(tmp_path / "no-such-devices.toml"))

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE)

    assert code == 0
    assert (tmp_path / "state" / "approval-fp" / DEVICE).exists()
    assert "not in the inventory yet" in capsys.readouterr().err


@pytest.mark.parametrize("shape", ["dangling-link", "under-a-file"])
def test_the_approval_key_refuses_an_inventory_path_that_is_not_simply_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    shape: str,
) -> None:
    """Only a missing file is "no inventory": a dangling link or a path
    through a file is an inventory that cannot be read, so a router's
    name can never slip through (a cross-model review, 2026-12-10)."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    if shape == "dangling-link":
        inventory_path = tmp_path / "devices.toml"
        inventory_path.symlink_to(tmp_path / "gone.toml")
    else:
        plain = tmp_path / "plain"
        plain.write_text("", encoding="utf-8")
        inventory_path = plain / "devices.toml"
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory_path))

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE)

    assert code == 2
    assert "inventory" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / DEVICE).exists()


def test_the_approval_key_refuses_an_inventory_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """An inventory that is there but does not load cannot say whether
    the name is a router's, so nothing is asked or written."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    broken = tmp_path / "devices.toml"
    broken.write_text("[devices.x\n", encoding="utf-8")
    broken.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(broken))

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE)

    assert code == 2
    assert "inventory" in capsys.readouterr().err
    assert not (tmp_path / "state" / "approval-fp" / DEVICE).exists()


def test_the_approval_key_again_with_the_same_passphrase_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    path = tmp_path / "state" / "approval-fp" / DEVICE
    before = path.read_text(encoding="ascii")

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE)

    assert code == 0
    assert path.read_text(encoding="ascii") == before
    salt = _v2_salt(path)
    assert before == f"v2 {salt.hex()} {_fp(PASSPHRASE, DEVICE, salt)}\n"


def test_the_approval_key_keeps_a_v1_file_for_the_same_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """No silent migration: an older v1 key keeps working until the owner
    sets a new passphrase."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "state" / "approval-fp" / DEVICE
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_text(f"v1 {_fp(PASSPHRASE, DEVICE)}\n", encoding="ascii")

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE)

    assert code == 0
    assert path.read_text(encoding="ascii") == f"v1 {_fp(PASSPHRASE, DEVICE)}\n"


def test_two_setups_of_the_same_device_get_different_salts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    salts = []
    for name in ("one", "two"):
        monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / name))
        assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
        salts.append(_v2_salt(tmp_path / name / "approval-fp" / DEVICE))

    assert salts[0] != salts[1]


def test_the_approval_key_asks_before_it_replaces_another_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """A different passphrase never replaces the fingerprint in silence: an
    answer other than replace leaves the recorded one as it was."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    capsys.readouterr()

    path = tmp_path / "state" / "approval-fp" / DEVICE
    before = path.read_text(encoding="ascii")

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE + " typo", answer="no")

    assert code == 2
    assert "nothing was changed" in capsys.readouterr().err
    assert path.read_text(encoding="ascii") == before


def test_the_approval_key_replaces_a_fingerprint_when_the_owner_says_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    path = tmp_path / "state" / "approval-fp" / DEVICE
    old_salt = _v2_salt(path)

    code = _key_run(monkeypatch, DEVICE, "a new passphrase", answer="replace")

    assert code == 0
    # The domain keeps its salt (ruling 2026-12-10): a mistyped first
    # passphrase is fixed on the host alone, as with v1.
    assert path.read_text(encoding="ascii") == (
        f"v2 {old_salt.hex()} {_fp('a new passphrase', DEVICE, old_salt)}\n"
    )


def test_replacing_a_v1_passphrase_keeps_v1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    path = tmp_path / "approval-fp" / DEVICE
    path.parent.mkdir(parents=True)
    path.write_text(f"v1 {_fp(PASSPHRASE, DEVICE)}\n", encoding="ascii")

    code = _key_run(monkeypatch, DEVICE, "a new passphrase", answer="replace")

    assert code == 0
    assert path.read_text(encoding="ascii") == f"v1 {_fp('a new passphrase', DEVICE)}\n"
    assert "--approval-salt v1" in capsys.readouterr().out


def test_v1_records_a_v1_fingerprint_for_a_domain_whose_dcs_hold_v1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """A v1 domain whose fingerprint file was lost: --v1 records it again
    as v1, and no salt record is made."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))

    code = _key_run(monkeypatch, DEVICE, PASSPHRASE, v1=True)

    assert code == 0
    path = tmp_path / "approval-fp" / DEVICE
    assert path.read_text(encoding="ascii") == f"v1 {_fp(PASSPHRASE, DEVICE)}\n"
    assert "--approval-salt v1" in capsys.readouterr().out
    assert not (tmp_path / "approval-salt").exists()


def test_v1_is_refused_where_an_ad_build_recorded_a_salt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """A build server derived K with the recorded salt, so a v1 key would
    never match it (a cross-model review, 2026-12-10)."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    approve.salt_record(DEVICE)

    assert _key_run(monkeypatch, DEVICE, PASSPHRASE, v1=True) == 2
    assert "salt record" in capsys.readouterr().err
    assert not (tmp_path / "approval-fp" / DEVICE).exists()


def test_v1_over_a_v2_fingerprint_asks_before_it_replaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    path = tmp_path / "approval-fp" / DEVICE
    before = path.read_text(encoding="ascii")

    assert _key_run(monkeypatch, DEVICE, PASSPHRASE, answer="no", v1=True) == 2
    assert path.read_text(encoding="ascii") == before

    assert _key_run(monkeypatch, DEVICE, PASSPHRASE, answer="replace", v1=True) == 0
    assert path.read_text(encoding="ascii") == f"v1 {_fp(PASSPHRASE, DEVICE)}\n"


def test_a_damaged_fingerprint_takes_the_build_salt_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """The build's servers derived K with the recorded salt; a damaged
    fingerprint file recorded again keeps that salt."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    build_salt = approve.salt_record(DEVICE)
    path = tmp_path / "approval-fp" / DEVICE
    path.parent.mkdir(parents=True)
    path.write_text("garbage\n", encoding="ascii")

    assert _key_run(monkeypatch, DEVICE, PASSPHRASE, answer="replace") == 0
    assert _v2_salt(path) == build_salt


def test_a_damaged_salt_record_stops_the_approval_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    record = tmp_path / "approval-salt" / DEVICE
    record.parent.mkdir(parents=True)
    record.write_text("garbage\n", encoding="ascii")

    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 2
    assert "salt record" in capsys.readouterr().err
    assert not (tmp_path / "approval-fp" / DEVICE).exists()


# ---- step 3 on the DC never changes the key in silence ------------


def _approval_program(samba_script: str) -> dict[str, object]:
    namespace: dict[str, object] = {"__name__": "newton_approval"}
    source = _embedded_python(samba_script, "approval.py")
    exec(compile(source, "approval.py", "exec"), namespace)
    return namespace


def _run_approval(
    samba_script: str, monkeypatch: pytest.MonkeyPatch, path: Path, phrase: str,
    salt_hex: str = SALT.hex(),
) -> int:
    """approval.py's main with the arguments step 3 gives it: the domain
    device, the key path and the salt (the script's APPROVAL_SALT)."""
    import getpass as getpass_module

    monkeypatch.setattr(getpass_module, "getpass", lambda prompt: phrase)
    program = _approval_program(samba_script)
    return program["main"](["approval.py", DEVICE, str(path), salt_hex])  # type: ignore[operator]


def test_step_3_on_samba_writes_a_new_key(
    samba_script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "approval.key"

    assert _run_approval(samba_script, monkeypatch, path, PASSPHRASE) == 0

    key = approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE, SALT)
    assert path.read_text(encoding="ascii") == key + "\n"
    assert capsys.readouterr().out.strip() == approve.approval_fingerprint(key)


def test_step_3_on_samba_again_with_the_same_passphrase_changes_nothing(
    samba_script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "approval.key"
    assert _run_approval(samba_script, monkeypatch, path, PASSPHRASE) == 0
    path.chmod(0o400)  # a write would fail: the rerun must not write
    capsys.readouterr()

    assert _run_approval(samba_script, monkeypatch, path, PASSPHRASE) == 0

    key = approve.derive_k(PASSPHRASE.encode("utf-8"), DEVICE, SALT)
    assert path.read_text(encoding="ascii") == key + "\n"
    assert capsys.readouterr().out.strip() == approve.approval_fingerprint(key)


def test_step_3_on_samba_refuses_a_different_passphrase_and_keeps_the_key(
    samba_script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A rerun with a mistyped passphrase never replaces the DC's key: every
    later apply would be refused with bad_token."""
    path = tmp_path / "approval.key"
    assert _run_approval(samba_script, monkeypatch, path, PASSPHRASE) == 0
    before = path.read_text(encoding="ascii")
    capsys.readouterr()

    code = _run_approval(samba_script, monkeypatch, path, PASSPHRASE + " typo")

    assert code != 0
    assert path.read_text(encoding="ascii") == before
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "different approval key" in captured.err
    # the account and delegation steps ran before this one
    assert "nothing was changed" not in captured.err.lower()
    assert "the key was not changed and the setup stopped" in captured.err.lower()
    assert "have already run" in captured.err


def test_step_3_on_samba_refuses_to_install_a_passphrase_shorter_than_12(
    samba_script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A key installed for the first time needs 12 characters: eleven
    write nothing."""
    path = tmp_path / "approval.key"

    assert _run_approval(samba_script, monkeypatch, path, "elevenchars") == 1

    assert not path.exists()
    assert "shorter than 12 characters" in capsys.readouterr().err


def test_step_3_on_samba_keeps_working_with_an_older_short_key(
    samba_script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A DC that already holds the key of a short passphrase (set before
    the rule) only compares: the rerun with that passphrase passes."""
    short = "short-pp"
    path = tmp_path / "approval.key"
    key = approve.derive_k(short.encode("utf-8"), DEVICE)
    path.write_text(key + "\n", encoding="ascii")

    # a domain set up before the salt existed: its scripts carry no salt
    assert _run_approval(samba_script, monkeypatch, path, short, "") == 0

    assert path.read_text(encoding="ascii") == key + "\n"
    assert capsys.readouterr().out.strip() == approve.approval_fingerprint(key)


def test_step_3_on_windows_checks_the_length_only_before_a_first_write(
    windows_script: str,
) -> None:
    """The Windows step refuses a short passphrase only when no key is
    installed, before the write; the build variant asks nothing and sets
    no length.  (Static: no PowerShell on the test host runs this step.)"""
    step = _step(windows_script, 3)
    ask = step.index("$passphraseLength = $passphrase.Length")
    guard = step.index(
        "if ($null -eq $installedKey -and $null -ne $passphraseLength "
        "-and $passphraseLength -lt 12) {"
    )
    write_at = step.index("[System.IO.File]::WriteAllText($ApprovalKeyPath")
    assert ask < guard < write_at
    assert "throw 'the approval passphrase is shorter than 12 characters" in step[guard:write_at]


def test_step_3_on_windows_compares_an_installed_key_before_it_writes(
    windows_script: str,
) -> None:
    """The Windows step reads an installed key first: the same key is not
    written again, and a different one stops the script with the key kept.
    (Static: no PowerShell on the test host runs this step.)"""
    step = _step(windows_script, 3)
    check = step.index("Test-Path -LiteralPath $ApprovalKeyPath")
    write_at = step.index("[System.IO.File]::WriteAllText($ApprovalKeyPath")

    assert check < write_at
    assert "this DC already holds a different approval key" in step
    assert "nothing was changed" not in step.lower()
    assert "have already run" in step
    guarded = step[check:write_at]
    assert "throw" in guarded
    assert "-ne $keyHex" in guarded
    # the write runs only when no key was installed
    assert re.search(
        r"if \(\$null -eq \$installedKey\) \{\s*\[System\.IO\.File\]::WriteAllText\(\$ApprovalKeyPath",
        step,
    )


def test_the_bad_token_next_step_names_a_key_the_dc_holds_from_another_passphrase() -> None:
    """A DC whose key came from another passphrase answers bad_token to every
    approval: approving again cannot fix it, so the next step names the DC
    setup with the domain's passphrase and approval-key."""
    from newton_mcp.ad.write import apply as ad_apply

    step = ad_apply.DC_REFUSED_NEXT_STEPS["bad_token"]

    assert "approve the plan again" in step
    assert "every DC" in step
    assert "setup" in step
    assert "approval-key" in step


# ---- an installed Newton names the launcher that runs ----------------


def test_an_installed_approval_key_names_the_router_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """On an installed Newton a bare newton-router-setup is refused by the
    launchers: the hint names the sudo form of the installed launcher."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("NEWTON_HOME", str(tmp_path / "home"))

    assert _key_run(monkeypatch, "router1", "domain-pass") == 2

    err = capsys.readouterr().err
    assert "sudo -u newton /usr/local/bin/newton-router-setup router1 approval-key" in err


def test_an_installed_approval_key_of_a_second_dc_names_the_ad_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("NEWTON_HOME", str(tmp_path / "home"))

    assert _key_run(monkeypatch, "windc2", PASSPHRASE) == 2

    err = capsys.readouterr().err
    assert "sudo -u newton /usr/local/bin/newton-ad-setup approval-key windc1" in err


def test_a_source_tree_approval_key_names_the_scripts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """Outside an install the hints name the source tree's scripts, never
    the installed launcher."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("NEWTON_HOME", raising=False)

    assert _key_run(monkeypatch, "router1", "domain-pass") == 2
    assert _key_run(monkeypatch, "windc2", PASSPHRASE) == 2

    err = capsys.readouterr().err
    assert "scripts/newton-router-setup router1 approval-key" in err
    assert "scripts/newton-ad-setup approval-key windc1" in err
    assert "/usr/local/bin" not in err


# ---- the v2 salt in the DC scripts (the maintainer 2026-12-10: host key first) ---------


def test_the_scripts_carry_the_salt_of_the_domain(
    windows_script: str, samba_script: str
) -> None:
    """The salt the host recorded is baked into both scripts, once."""
    assert windows_script.count(f"$ApprovalSalt = '{SALT.hex()}'") == 1
    assert samba_script.count(f"APPROVAL_SALT='{SALT.hex()}'") == 1
    assert "@@APPROVAL_SALT@@" not in windows_script + samba_script


def test_a_v1_domain_gets_an_empty_salt(helpers: Path) -> None:
    """``approval_salt=None`` is a domain set up before v2: the scripts
    derive the v1 key, so its DCs keep matching the host."""
    windows = write.windows_write_script(
        domain=DOMAIN, pubkey=write.validate_public_key(PUBLIC_KEY),
        device=DEVICE, host=HOST, ous=[OU], approval_salt=None,
    )
    samba = write.samba_write_script(
        domain="lab.newton.test", pubkey=write.validate_public_key(PUBLIC_KEY),
        device="sambadc1", host="sambadc1.lab.newton.test",
        ous=["OU=Users,DC=lab,DC=newton,DC=test"], approval_salt=None,
    )
    assert windows.count("$ApprovalSalt = ''") == 1
    assert samba.count("APPROVAL_SALT=''") == 1


@pytest.mark.parametrize("bad", [b"", bytes(15), bytes(17), "00" * 16])
def test_a_salt_of_another_shape_is_refused(helpers: Path, bad: object) -> None:
    for make in (write.windows_write_script, write.samba_write_script):
        with pytest.raises(write.SetupError, match="salt"):
            make(
                domain=DOMAIN, pubkey=write.validate_public_key(PUBLIC_KEY),
                device=DEVICE, host=HOST, ous=[OU], approval_salt=bad,
            )


@pytest.mark.parametrize("value, salt", [("v1", None), (SALT.hex(), SALT)])
def test_the_write_command_takes_the_approval_salt(
    helpers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], value: str, salt: bytes | None,
) -> None:
    pub = tmp_path / "k.pub"
    pub.write_text(PUBLIC_KEY + "\n", encoding="utf-8")
    got: dict[str, object] = {}

    def fake(**kwargs: object) -> str:
        got.update(kwargs)
        return "script\n"

    monkeypatch.setattr(write, "samba_write_script", fake)
    code = write.main([
        "write", "samba", "--domain", DOMAIN, "--pubkey", str(pub),
        "--device", DEVICE, "--host", HOST, "--ou", OU,
        "--approval-salt", value,
    ])
    assert code == 0
    assert got["approval_salt"] == salt


@pytest.mark.parametrize("value", [None, "", "V1", "00" * 15, "zz" * 16, "00" * 17])
def test_the_write_command_refuses_a_missing_or_bad_salt(
    helpers: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    value: str | None,
) -> None:
    pub = tmp_path / "k.pub"
    pub.write_text(PUBLIC_KEY + "\n", encoding="utf-8")
    argv = ["write", "windows", "--domain", DOMAIN, "--pubkey", str(pub),
            "--device", DEVICE, "--host", HOST, "--ou", OU]
    if value is not None:
        argv += ["--approval-salt", value]
    with pytest.raises(SystemExit) as exit_info:
        write.main(argv)
    assert exit_info.value.code == 2
    assert "approval-salt" in capsys.readouterr().err


def test_the_approval_key_prints_the_salt_to_pass_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """A v2 key prints the --approval-salt value each DC script needs."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    salt = _v2_salt(tmp_path / "approval-fp" / DEVICE)
    out = capsys.readouterr().out
    assert f"--approval-salt {salt.hex()}" in out
    assert _fp(PASSPHRASE, DEVICE, salt) in out


def test_the_approval_key_of_a_v1_domain_says_v1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    path = tmp_path / "approval-fp" / DEVICE
    path.parent.mkdir(parents=True)
    path.write_text(f"v1 {_fp(PASSPHRASE, DEVICE)}\n", encoding="ascii")
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    assert "--approval-salt v1" in capsys.readouterr().out


def test_the_approval_key_of_a_build_domain_keeps_the_build_salt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ad_inventory: Path,
) -> None:
    """An AD build server derived K with the salt the build recorded
    (approval-salt/<device>); the first approval-key of that domain must
    use the same salt, or every apply is refused with bad_token."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path))
    build_salt = approve.salt_record(DEVICE)
    assert _key_run(monkeypatch, DEVICE, PASSPHRASE) == 0
    assert _v2_salt(tmp_path / "approval-fp" / DEVICE) == build_salt
    assert f"--approval-salt {build_salt.hex()}" in capsys.readouterr().out
