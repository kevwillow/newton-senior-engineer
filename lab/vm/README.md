# lab/vm: the smoke scripts

`install-smoke.sh` is TP-10, part A: it runs the **real** Newton installer, the
sudo rules the installer writes, `newton-doctor` and the update path on a
throwaway Debian 13 VM, and prints one line per check.

`samba-helper-smoke.sh` is TP-11, part A: it provisions a throwaway Samba
domain controller, renders the AD write setup of the repository, runs it as
root, and runs the write helper's real undo timer, its sweep timer and its
units on that controller. Its own section is at the end of this file.

Nothing in the repository's test suite runs the installer for real: every test
stubs the users, the groups, the sudoers, the ownership, the hash-locked pip
and the update (`tests/protocol/test_newton_install_perform.py:116-118`). This
script is the missing half: it runs the thing itself, on a machine that is
thrown away afterwards.

It is a **script for a VM**, not a test: it needs root, it needs the network
(it installs packages and builds the venv from the lock file), and it changes
the machine it runs on. It never touches a router, a lab device or a real
Newton install.

## What it proves

The checks are the ones the audit listed as V1-V5 and V8
(an internal audit; its evidence is not in this repository). Each check
prints `PASS <id>` or `FAIL <id> <why>`, the last line is the summary and the
exit status is 0 only when every check passed.

| id | what it proves |
| --- | --- |
| `V1-tools` | the machine has git, sudo, `script`, visudo, useradd and runuser |
| `V1-python` | `/usr/bin/python3` is 3.11 to 3.14, the range the installer accepts |
| `V1-owner` | the `owner` account exists, with a home of its own |
| `V1-owner-sudo` | the owner can authenticate to sudo and reach root |
| `V2-bundle` | the tree comes from a git bundle, not from GitHub |
| `V2-clone` | the bundle is cloned, on the branch the bundle names |
| `V2-tree` | the clone is clean, complete and owned by the owner |
| `V3-install` | the installer exits 0 and prints `Newton installed successfully.` |
| `V3-install-errors` | the installer printed no `ERROR:` line (the hash-locked pip step included) |
| `V3-user` | the `newton` user exists, with the home `/var/lib/newton`, a nologin shell and the group `newton` |
| `V3-modes` | `/opt/newton` root:root 755, `/opt/newton/venv` root:root 755, `/var/lib/newton` newton:newton 700, `/etc/sudoers.d/newton-mcp` root:root 440 |
| `V3-sudoers` | `visudo -c` accepts the sudoers files |
| `V3-launchers` | the launchers and the bootstrap are root:root 0755 |
| `V3-import` | `newton_mcp` is imported from the venv's site-packages, not editable |
| `V3-writable` | nothing under `/opt/newton` is group or other writable |
| `V4-mcp-nopassword` | `sudo -n -u newton /usr/local/bin/newton-mcp` does not ask for a password |
| `V4-mcp-starts` | the server answers an initialize request: it started |
| `V4-mcp-args` | the same command with an argument is refused |
| `V4-approve-password` | `sudo -n -u newton /usr/local/bin/newton-approve` asks for a password |
| `V4-shell-refused` | `sudo -n -u newton /bin/sh -c id` is refused |
| `V4-nopasswd-rules` | the owner has no passwordless rule of its own besides the MCP launcher; **this check needs the install's NOPASSWD rule to exist** (see below) |
| `V5-doctor` | `newton-doctor`, run as the owner, fails nothing and passes every isolation check |
| `V5-guard` | the `managed-settings-guard` check is a PASS, or the documented INCONCLUSIVE of an install that left the guard unset |
| `V5-creds` | the owner cannot read `/var/lib/newton` |
| `V8-update` | the same commit updates through `newton-bootstrap install` and prints `Newton updated successfully.` |
| `V8-block` | the network to PyPI can be blocked |
| `V8-rollback` | an update to a changed commit fails, `/opt/newton` is restored, the server still starts and no `/opt/newton.old` is left |
| `V8-rollback-message` | the failed update says that it restored the previous installation |

## How to run it

Inside the VM, as root, with the git bundle of the tree as the only argument:

```sh
bash /root/install-smoke.sh /root/tp10.bundle
```

The bundle is the only way in: the repository is private, so the VM never
clones from GitHub. On the host that runs the VM:

```sh
git bundle create /tmp/tp10.bundle origin/main
scp /tmp/tp10.bundle install-smoke.sh root@<vm-ip>:/root/
ssh root@<vm-ip> 'bash /root/install-smoke.sh /root/tp10.bundle' | tee TP-10.log
```

The log ends with the summary line:

```text
SUMMARY install-smoke: 28 checks, 28 passed, 0 failed
```

A non-zero exit status means at least one check failed: every `FAIL` line in
the log is a finding for a new packet, not something to fix in the installer.

## How the script runs the things

* **The phases.** Each phase runs only when the step it depends on succeeded:
  the install needs the tree, and the rules, the doctor and the update path
  need the install. The gate is the **result** of that step, never a value
  that step sets: the commit id is set by the tree check, so a phase that
  waited for the commit id would never run the tree check at all, nothing
  would be installed, and every check below it would fail for that one
  reason. A check of a phase that could not run gets a FAIL line that says
  what could not be checked, so every run has the same 28 checks.
* **The owner.** The `owner` account gets a test password that lives in a
  mode-600 file (`/root/.newton-install-smoke-owner.pw`) and is fed to `sudo`
  on stdin. It never appears on a command line and never in the log.
* **The owner's sudo.** The owner may reach root for the install and for
  nothing else: the rule is `owner ALL=(root) /bin/bash`, not a blanket
  `ALL=(ALL) NOPASSWD:ALL`. A blanket rule would make every V4 check
  meaningless, because sudo would let the owner run the launchers as `newton`
  without a password.
* **The installer.** It is run the way the documentation says: from the
  owner's own terminal, with `sudo -i`, in a pty (`script -qec`), because the
  installer refuses a non-interactive install. The answers are `install
  <40-hex>` and an empty line (the install's default: the Claude Code managed
  settings guard stays unset).
* **The doctor.** It refuses to run without a `--router`, so it gets one from
  the documentation range (RFC 5737, `192.0.2.1`): the router check comes out
  INCONCLUSIVE and the isolation checks are the ones that say something. The
  doctor's own lines are in the log with a `doctor| ` prefix, so they cannot
  be mistaken for the `PASS` and `FAIL` lines of the script.
* **The owner's own rules.** The check `V4-nopasswd-rules` reads the owner's
  rules with `sudo -n -l`. That answers *"a password is required"* when the
  owner has no passwordless rule at all, and the check then FAILs with "the
  owner cannot read its own sudo rules". So this check **depends on the
  install's NOPASSWD rule existing**: on an install that wrote no passwordless
  rule for the owner, `sudo -n -l` cannot list anything and the FAIL is the
  honest answer, not a defect of the script.
* **The update path.** `newton-bootstrap install` runs twice from a root
  shell: once with the installed commit, once with a changed commit while TCP
  port 443 is blocked (iptables, or nft when iptables is not there). The
  second run has to fail, and the old tree has to come back.

## The lab test

`lab/tests/test_install_smoke.py` checks the script without running it:
`bash -n`, shellcheck (when it is installed), and the shape of the script: the
`PASS`/`FAIL` lines, the summary, the checks of the audit's steps, the password
that never reaches a command line, and the bundle that keeps the VM away from
GitHub.

It also runs the flow of the script with the steps stubbed out: the tree check
has to run and the install has to follow it, and without a tree neither runs.
That is the check that the phases are gated on the step before them.

```sh
cd lab && ../mcp/.venv/bin/python -m pytest -q -p no:cacheprovider tests/ -k install_smoke
```

`NEWTON_INSTALL_SMOKE_SCRIPT` points the tests at another copy of the script,
so that a test can be run against the script of an older commit:

```sh
cd lab && NEWTON_INSTALL_SMOKE_SCRIPT=/tmp/nd-tp10/install-smoke.sh \
    ../mcp/.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_install_smoke.py
```

## TP-11: the Samba write helper's smoke script

`samba-helper-smoke.sh` is TP-11, part A. It provisions a throwaway Samba
domain controller (`LAB.TEST`), renders the AD write setup of the
repository from `newton_mcp.ad.setupgen_write`, runs that setup as root, and
then runs the write helper's **real** undo timer, its **real** sweep timer
and its units on that controller.

Nothing in the repository's test suite runs systemd on them: the undo of a
transaction is armed with `systemd-run --on-active`
(`mcp/newton_mcp/ad/collector/newton-ad-samba-write:2047-2068`) and the
sweep timer and its service come from the setup
(`mcp/newton_mcp/ad/setupgen_write.py:3030-3053`), and
`grep -rn systemd-analyze mcp/tests` finds nothing. This script is the
missing half: it runs the things themselves, on a machine that is thrown
away afterwards.

It is a **script for a VM**, not a test: it needs root, it needs the network
(it installs packages and builds a wheel from the tree), and it changes the
machine it runs on. It never touches a router, a lab device or a real
Newton install.

### What it proves

| id | what it proves |
| --- | --- |
| `S1-tools` | the machine has samba-tool, kinit, the systemd tools, python3, ssh-keygen, ldbsearch, ldbmodify and the rest |
| `S2-tree` | the tree comes from a git bundle, not from GitHub, and holds the wheel and the write helper |
| `S3-wheel` | the wheel of the MCP package is in a venv, imports, and carries the write helper the setup embeds |
| `S4-host` | the name of the machine and the names of the realm resolve, and the realm of the KDC is written down |
| `S5-domain` | the throwaway domain is provisioned, `samba-ad-dc` answers, and the delegated location and the throwaway user are there |
| `S6-setup` | the setup of the write path ran as root: the helper, the approval key, the device name, the keytab and the `newton-ops` account are in place |
| `S7-units` | `systemd-analyze verify` accepts the sweep service and the sweep timer, and the timer is enabled and listed |
| `S8-read` | one read request on stdin to `/usr/local/sbin/newton-ad-samba-write` answers with the code `ok` |
| `S9-modes` | `/var/lib/newton-ad/tx` is root:root 700, `/etc/newton-ad` is root:root 755, `/run/newton-ad` is root:root 700 |
| `S10-apply` | an apply on the throwaway user is accepted, the window is the shortest the helper accepts, the timer of the undo is listed and the record reads `armed` |
| `S11-undo` | the undo timer ran, the record reads `undone` and the value of the user is back |
| `S12-sweep` | after a reboot the persistent sweep timer fires and the sweep service succeeds |

### How to run it

Inside the VM, as root, with the git bundle of the tree as the only
argument:

```sh
bash /root/samba-helper-smoke.sh /root/tp11.bundle
```

The machine is then rebooted, and the one phase that needs a boot of its own
runs after it:

```sh
bash /root/samba-helper-smoke.sh --after-reboot
```

The script installs a unit (`newton-samba-helper-smoke.service`) that runs
that phase at every boot, so the evidence of the sweep is in the journal of
the unit even when nobody runs the script a second time:

```sh
journalctl -u newton-samba-helper-smoke.service -b
```

On the host that runs the VM:

```sh
git bundle create /tmp/tp11.bundle origin/main
scp /tmp/tp11.bundle samba-helper-smoke.sh root@<vm-ip>:/root/
ssh root@<vm-ip> 'bash /root/samba-helper-smoke.sh /root/tp11.bundle' | tee TP-11-part1.log
ssh root@<vm-ip> 'reboot' ; sleep 60
ssh root@<vm-ip> 'bash /root/samba-helper-smoke.sh --after-reboot' | tee TP-11-part2.log
```

Each run ends with its own summary line, and a non-zero exit status means
at least one check failed: every `FAIL` line in the log is a finding for a
new packet, not something to fix in the helper.

### How the script runs the things

* **The phases.** Each phase runs only when the step it depends on
  succeeded, and the gate is the **result** of that step, never a value
  that step sets: the transaction id is set by the apply, so a phase that
  waited for it would never run the apply at all. A check of a phase that
  could not run gets a FAIL line that says what could not be checked.
* **The admin password.** `samba-tool domain provision` ignores the password
  on its stdin and sets the admin password of the domain at random (it says
  so in its own log: "Administrator password will be set randomly!"). The
  run therefore passes **no** password at all, on any command line or on
  stdin, and nobody needs that one, because the domain controller is thrown
  away at the end of the run.
* **The machine name.** The short name of the machine is `dc1` and the
  domain is `LAB.TEST`, whose NetBIOS name is `LAB`: samba-tool refuses to
  provision a machine whose short name is the NetBIOS name of the domain.
  The helper binds to `ldap://dc1.lab.test`, which is the short name of the
  machine in the domain of the realm, and the KDC of `krb5.conf` is that
  name too.
* **The package's smb.conf.** The samba package starts `smbd`, `nmbd` and
  `winbind`, and it ships an `smb.conf` whose server role is `standalone
  server`: a provision refuses that one. The three services are stopped and
  disabled, and the `smb.conf` of the package goes aside as
  `smb.conf.pkg-default`. A provision that fails leaves an `smb.conf` of its
  own behind, and the retry reads that one, so it goes away first.
* **The approval passphrase.** The setup asks for it twice, on a terminal.
  The run has no terminal at all (`setsid` gives the setup a session of its
  own), so `getpass` reads it from stdin, out of a mode-600 file that holds
  the two lines it asks for. It is never echoed and never reaches a command
  line, and the reasons the script prints go through a filter that drops
  the lines that may hold a secret.
* **The token.** The apply request is built the way the vector of the
  contract builds it (`mcp/tests/ad/write/make_vector.py`): the digest and
  the token come from `newton_mcp.ad.write.request`, and the key is the one
  the setup made (`/etc/newton-ad/approval.key`, mode 600). The helper's own
  digest is compared with the digest of the contract in the same run, so
  the two cannot drift.
* **The undo.** The sweep timer is stopped for the transaction under test,
  so the undo that is proved is the one of the one-shot timer of the helper
  (`systemd-run --on-active=120s`), not the one of the sweep. The window is
  the shortest the helper accepts (`WINDOW_MIN_S = 120`), so the run waits
  for the timer.
* **The reboot.** A script cannot survive its own reboot, so the sweep of
  the persistent timer is a phase of its own: the full run stops before the
  boot and the `--after-reboot` run holds the check of the sweep. The two
  runs have two summary lines and two exit statuses.

### The lab test

`lab/tests/test_samba_helper_smoke.py` checks the script without running it:
`bash -n`, shellcheck (when it is installed), and the shape of the script:
the `PASS`/`FAIL` lines, the summary, the checks of the spec's steps, the
secrets that never reach a command line, the window of the undo (compared
with the `WINDOW_MIN_S` of the helper itself), and the bundle that keeps the
VM away from GitHub.

It also runs the flow of the script with the steps stubbed out: every phase
runs when the step before it succeeded, and a failed step stops the phases
below it. And it runs the provision with `samba-tool`, `systemctl`, `mv` and
`rm` stubbed out: the three services of the package are stopped and disabled
and its `smb.conf` goes aside before samba-tool runs, and the `smb.conf` a
failed provision leaves behind goes away before the retry.

```sh
cd lab && ../mcp/.venv/bin/python -m pytest -q -p no:cacheprovider tests/ -k samba_helper_smoke
```

`NEWTON_SAMBA_HELPER_SMOKE_SCRIPT` points the tests at another copy of the
script, so that a test can be run against the script of an older commit.

### What is not in this script

F5, the Rocky 9 clone of Apollo 9007 and
`/usr/bin/python3 -I -m py_compile newton-ad-samba-write`, is a run of its
own on a Rocky VM, not a phase of this one: this script runs on Debian 13.

