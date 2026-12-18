<p align="center">
  <img src="docs/assets/newton-banner.svg" width="820" alt="Newton, network engineer for AI agents. Change a router. Prove it. Roll back if it broke.">
</p>

# Newton

**Change a router. Prove it. Roll back if it broke.**

Newton lets an AI agent such as Claude Code check and change your OpenWrt router, and your Active Directory domain,
with a safety net: the agent plans the change, you approve it, the undo is armed on the device before Newton writes
(an Active Directory unlock, which has nothing to put back, and the opt-in Active Directory build mode, which stops for your approval at a checkpoint instead, are the exceptions), and the change is kept only after
fresh checks pass. It is an agent skill plus an MCP server (`newton-mcp`), so any
MCP client can use it. The section below says which mode each part holds in.

Newton is made by Kev at **[Guru Technology Services](https://gurutechnology.services)**: IT, networks and AI for
home offices and small businesses in Maryland.

**Install:** paste this into Claude Code on the Linux machine that will manage your router ([Get started](#get-started) has the details):

```text
Install Newton from https://github.com/kevwillow/newton-senior-engineer and follow SETUP.md there.
```

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-00B5E2)](#supported-devices)
[![Status: 2.0.0](https://img.shields.io/badge/Status-2.0.0-2f9a54)](#status)

## Who it is for, and the safety model

Newton is for you if you own a home or small-office network, run an AI agent such as Claude Code on your own PC,
and want it to change your router or your Active Directory domain without being locked out or left guessing. You
say what you want in plain words; the agent reads the device, plans the change and shows it to you. On the default
setup it applies the change only after you approve it yourself, in your own terminal or the approval dialog, unless
you gave a scoped grant (a lab router on a development checkout can also skip it; see [Approvals](docs/FEATURES.md#approvals)). On an OpenWrt router
in the **installed** mode it covers VLANs, Wi-Fi, firewall rules, port forwards, DHCP, DNS and dual-WAN; in the
**no-install** mode Newton applies DHCP reservations and DNS entries itself, and every other change is a script you
approve and run. On Active Directory it covers a read-only audit and a small
set of account changes. Rollback timers and approvals are not new. Newton puts them together around each change, and each
part below holds only in the modes it names:

- **The undo is armed on the device before it writes.** On an OpenWrt router a timer on the router puts the settings back when a check fails or the change is not confirmed in time, so it still fires if the agent, its session or your PC goes away. In the **installed** mode the undo also survives a reboot: Newton's guard on the router's flash puts the last good settings back at boot. When the guard, not rpcd, puts a change back while the router keeps running, the files go back but running firewall, network and rpcd settings can stay changed until a reboot, so check the router or reboot it. In the **no-install** mode it is OpenWrt's own rpcd timer, which lives in the router's RAM, so a router that reboots, or whose web service restarts, in the middle of a change keeps the change. On Active Directory, outside the opt-in build mode, the domain controller arms its own undo before it writes, for every change but an unlock, which has nothing to put back. One undo can fail: a new user whose ID the domain controller did not record stays written, recorded as `undo_failed` (the details are under [Active Directory](docs/FEATURES.md#active-directory)). The serial console script (`scripts/newton-serial.py`), the recovery path when SSH is gone, arms no undo: what it writes stays.
- **A check from a client can roll a change back.** A router change is kept only after fresh connections prove the network still works. In the **installed** mode a plan can also claim what a client in a zone sees (DNS, DHCP, the internet, an address that must stay blocked), checked from a client machine you register as a vantage; a check that fails, or cannot run, stops the confirm and the router rolls the change back. Client checks have run in the virtual lab only, and Newton notices only the breaks its checks test for.
- **Your approval is bound to the exact change and the state it was planned against.** In the **installed** mode the router refuses the apply on every profile if its settings, the change or its checks changed since the plan. On a router set to the prod profile (the default), or for a change Newton always asks about, the router itself checks the approval against the plan's digest, which covers the router's settings at plan time, the change and its checks; a router set to lab skips only the approval-token check, by design, and there only the Newton host checks the approval. In the **no-install** mode Newton reads the settings the change touches again just before the write and stops if they changed. On Active Directory the domain controller checks the approval itself.
- **An honest unknown instead of an invented success.** When Newton cannot tell what happened, because the connection dropped in the middle of an apply for example, it says the outcome is unknown and how to read the status, on a router in either mode and on Active Directory.

The AI is treated as an untrusted planner, and deterministic code decides. The router keys belong to a separate OS
account. An approval is a single-use token bound to the exact change and the router's current config, and it
expires. On an installed OpenWrt router set to the prod profile (the default), or for a change Newton always asks about, the router program checks it a second time on the device; a router set to lab skips that check by design, and there only the Newton host checks it. In the no-install mode and on VyOS, RouterOS and Junos only the Newton host checks it. For an Active Directory change the domain controller checks the token itself before it arms its undo. The full threat model is in
[`docs/design/04-SECURITY-AND-SAFETY-MODEL.md`](docs/design/04-SECURITY-AND-SAFETY-MODEL.md). Known limits, and how to
report a hole: [`SECURITY.md`](SECURITY.md).

Newton has two modes. In the **installed** mode the changes run over SSH. In the **no-install** mode Newton puts
nothing on the router but one limited web-interface user, and the same protocol runs over the router's own web API.

The change protocol is the whole product. The agent proposes a `uci batch`; Newton stages it, shows the diff, applies it under a rollback timer (60 to 600 seconds, 90 by default), verifies over **new** SSH connections that management and the network still work, and confirms only after three consecutive passing rounds. If a check fails, or the change is not confirmed before the timer runs out, the router puts its settings (`/etc/config`) back on its own. The rollback timer lives on the router, so it still fires if the agent's session dies. That is the **installed** mode.

In the **no-install** mode the writes go over HTTPS, pinned by the certificate the setup read over the admin lane. The
undo is OpenWrt's own rpcd timer (in the router's RAM, 120 to 600 seconds, 180 by default), and a change is
confirmed only when every mandatory check passes and the router's values read back as the staged ones.

## What Newton puts on your router

An OpenWrt router works in one of two modes. The no-install mode is the default for a new OpenWrt
router; the installed mode puts Newton's own program on the router. The owner picks the mode with
`sudo -u newton /usr/local/bin/newton-router-setup <device> no-install` or
`sudo -u newton /usr/local/bin/newton-router-setup <device> install`, and both
modes are shown side by side, in plain words, before the router is touched.

**no-install:** Newton puts nothing on the router except one web-interface user. Every change uses OpenWrt's own undo timer. Limit: if the router reboots or its web service restarts while a change waits for confirmation, the change stays. Limit: whoever steals Newton's router password could take an interface down, restart Wi-Fi, kick a device off, or store files in /etc/luci-uploads, without your approval. Newton applies only DHCP static leases and DNS entries itself; every other change is a script you approve and run.

**installed:** Newton puts a program on the router: a small set of shell scripts (6 files, about 240 KB), no packages and no compiled code. Newton's key can run that program and nothing else, so the agent never gets a root shell. If a Newton change is still waiting for confirmation at boot, the guard puts the last good settings back, so a reboot cannot leave that change stuck. More checks can run, and fewer changes need a script. uninstall removes Newton's program and key; it keeps the guard's saved settings and the rest of /etc/newton (its lock and log), the program directory, the WAN-health settings in /etc/config/newton_wanhealth, the keys from before swap-key and the sysupgrade file: the saved settings and the copy of your keys are what you restore by hand.

The uninstall takes out every Newton key line on the router, for every host and label, including the key the Newton
server itself uses; the next section lists what it removes and keeps, and how to put each key back.

The no-install mode is **not** as safe as the installed mode. Its rollback is OpenWrt's own, the
same one LuCI uses, and Newton only applies the changes that are acceptable if they stay. The
installed mode keeps a guard on the router's own flash, so a reboot cannot leave a change stuck.

[`docs/FEATURES.md`](docs/FEATURES.md#the-installed-mode-in-detail) lists every file the installed mode puts on the
router and what its uninstall removes and keeps; the install prints the same text before it asks you to agree.

## Get started

Paste this into Claude Code on the Linux machine that will manage your router (for another MCP client, see
[`docs/SETUP-CLIENTS.md`](docs/SETUP-CLIENTS.md)):

```text
Install Newton from https://github.com/kevwillow/newton-senior-engineer and follow SETUP.md there.
```

The agent reads [`SETUP.md`](SETUP.md) and does the rest of the talking. It checks the prerequisites, shows you the
release and its 40-hex commit id to compare with GitHub, and hands you the install command to run with `sudo`
yourself. The install creates a separate `newton` account that holds the router keys. Adding your router takes a few
more commands that you also run yourself, with `sudo`, so your password never passes through the AI. You pick your
approval passphrase there. On a router in the installed mode you can also scan a QR code into an authenticator app
and approve with 6-digit codes instead; the setup offers the codes on installed-mode routers only. Last, the agent runs a
read-only checkup.

Prerequisites: Linux with `sudo`, `git`, an SSH client, Python 3.11 to 3.14 as `/usr/bin/python3` with its `venv` module (Debian/Ubuntu:
`sudo apt install python3-venv`) and Claude Code's `claude` command on your PATH. `qrencode` is optional: it shows
the authenticator QR code. Prefer to do it by hand? See [Manual install](docs/INSTALL.md).

Updating: every install after the first goes through `/usr/local/sbin/newton-bootstrap`, from a root shell:
`newton-bootstrap install <repo> <40-hex-commit-id>`. It checks the commit itself and asks you to type `install `
and the full 40-hex id. A bootstrap installed by an earlier release asks for a 12-hex prefix of the id instead: type
what its prompt asks for, then update the bootstrap itself with `newton-bootstrap self-update <repo> <40-hex-commit-id>`
(the update says so when the two differ). [Manual install](docs/INSTALL.md) has the steps.

## What it looks like

```text
You:     Put my smart-home stuff on its own network so it can't see my laptops.

Newton:  I read router1. Today everything shares one network (192.168.1.0/24, 23 devices).
         Plan: a new IoT network on VLAN 20 (192.168.20.0/24) with its own Wi-Fi "Home-IoT",
         internet allowed, your main network blocked.
         What could break: devices you move will need to rejoin the new Wi-Fi.
         Undo: automatic in 180 s unless the checks pass (router1 runs the installed mode).
         Here is the exact change (14 lines) ... Shall I go ahead?

You:     yes

         ┌───────────────────────────────────────────────────────────────────┐
         │ NEWTON  APPROVAL  router1  plan 3f9c2a1e                          │
         │ WHAT THIS DOES                                                    │
         │ Adds network iot (VLAN 20), Wi-Fi "Home-IoT", zone iot → wan only │
         │ Enter your approval passphrase                         [Approve]  │
         └───────────────────────────────────────────────────────────────────┘

Newton:  NEWTON RESULT: CONFIRMED  router1  3f9c2a1e  IoT network on VLAN 20
         Checked from your registered test client: IoT gets an address and internet ✓,
         IoT cannot reach 192.168.1.20 (your NAS) ✓. Receipt saved.
```

## What you can ask

- "Check my router and tell me what to fix." (a read-only checkup on OpenWrt: listening services, installed packages, port forwards, UPnP, Wi-Fi settings, connected devices)
- "Draw my network." (the agent draws a diagram from what Newton read; see [Network maps](docs/FEATURES.md#network-maps))
- "Give the printer a fixed address." / "Forward port 25565 to my game server."
- "Set up a guest network that can only reach the internet."
- "Turn off UPnP and show me what is open to the internet."
- "Fail over to my backup internet when the main line drops."
- "Harden this router." (three levels: Standard, Hardened, Lockdown; [Hardening](docs/FEATURES.md#features) says what each one carries)
- "Undo yesterday's change." (installed mode)
- "Audit my Active Directory domain." / "Disable the account of the person who left." (see [Active Directory](docs/FEATURES.md#active-directory))

Questions like "why is the Wi-Fi slow?" stay read-only. Newton changes nothing outside a plan. On the default prod
profile you approve each plan, unless it falls inside a scoped grant you gave. An installed Newton asks for every plan;
only a development checkout with the lab carve-out turned on lets a router you set to lab apply plans without asking,
except the changes Newton always asks about.

## How a change works

```text
 PLAN               APPROVE              APPLY                VERIFY               KEEP
 ────               ───────              ─────                ──────               ────
 read the router    you see the diff     the undo timer is    new connections      saved, with a
 back it up         in plain words,      armed ON THE ROUTER  check management,    receipt and an
 stage the change   say yes, then        before anything      services, and your   off-device backup
 check the staged   approve in the       changes              client-side checks
 firewall config    Newton dialog
                                         any failed check, or no answer in time → the router undoes it by itself
```

The undo timer lives on the router, so it still fires if the AI, your laptop or the connection dies mid-change. In the
installed mode a reboot inside the window comes back with the old config too.

That is the **installed** mode. In the **no-install** mode the changes do not go over SSH: they go over the router's own
web API, over HTTPS pinned by the certificate, the undo is OpenWrt's own rpcd timer (which lives in the router's RAM),
and a change is confirmed only when every mandatory check passes and the router's values read back as the staged ones.

Approvals: on the default prod profile every change needs **your** approval (passphrase or authenticator code in the
Claude Code dialog, or `newton-approve` in a terminal), or a scoped grant you gave for routine work. HIGH changes ask
twice in the Claude Code dialog (the terminal asks once). Active Directory changes are approved only in a terminal. [`docs/FEATURES.md`](docs/FEATURES.md#approvals) has
the full rules.

## What it will never do

- Write router config through its MCP tools without the undo timer armed first. (The experimental serial console script has no undo timer.)
- **Never confirm a change from the session that applied it.** In the **installed** mode, verification runs over new SSH connections with connection sharing disabled. In the **no-install** mode it runs over the router's own web API, over HTTPS pinned by the certificate, and the change is confirmed only when every mandatory check passes and the router's values read back as the staged ones.
- Give the AI your router credentials. They belong to the separate `newton` account.
- Let the AI approve its own plan, or loosen its own limits.
- Run factory resets, raw flash writes, bootloader changes or a firewall flush through an MCP tool: none can express them. The serial console script is not an MCP tool: its command rules are a guard rail, not a sandbox, and a command they do not name is sent as typed (`SECURITY.md`).
- Treat text from your devices (hostnames, Wi-Fi names, logs) as instructions. It is marked as untrusted data.
- Show your Wi-Fi keys or passwords to the AI. Keys and passwords in fields and values are masked; a secret written out
  as prose is not detected.
- On Active Directory, outside the opt-in build mode: change privileged groups, delete objects, reset passwords or krbtgt, or
  change trusts, functional levels or Group Policy. Build mode is the exception, on a new domain only: it reboots the new servers, installs roles, sets up admin groups, the baseline GPOs and the functional level, resets the built-in administrator's password and deletes its own temporary build account, and stops for your approval at a checkpoint instead of arming an undo.

## Why security scanners flag Newton

Changing a router's settings takes admin-level access, so Newton's scripts do what security scanners look for. They install and read SSH keys, read and replace config files under `/etc/config`, restart network services, and, in the installed mode, put a guard and init scripts on the router that run at boot, so a change still waiting for confirmation is rolled back after a reboot. The agent itself never gets a root shell: in the installed mode Newton's key can run only Newton's own program on the router, and in the no-install mode Newton uses one limited web-interface user. Every router change Newton makes through its MCP tools has an automatic undo armed on the router first, and the change is kept only after its checks pass; in the no-install mode, a reboot during that wait keeps the change. (The experimental serial console script has no undo timer.) You approve each change yourself before it runs, unless it falls under an exception listed under [Approvals](docs/FEATURES.md#approvals); the agent can never approve its own plan.

## Features

Every feature, with how it was tested, is in [`docs/FEATURES.md`](docs/FEATURES.md). In short:

- **OpenWrt changes with undo:** in the installed mode, DHCP reservations, port forwards, DNS, firewall rules, VLANs
  and zones, Wi-Fi and dual-WAN, each planned by the agent and approved by you, with the router's own undo timer armed
  first. VLAN changes work today in the installed mode through the same plan, approval and automatic rollback; a recipe
  that puts one LAN port on its own VLAN is planned for 2.2. In the no-install mode Newton applies DHCP reservations
  and DNS entries itself, and every other change is a script you approve and run.
- **21 reviewed OpenWrt recipes** for the common jobs: a guest network, a DHCP reservation, a port forward, local DNS
  names, DNS upstream servers, forced DNS, a blocked domain, a WireGuard tunnel, bufferbloat control, a block on one
  device (always or on a schedule), SSH hardening, SSH by key only, the admin page on the LAN only, Wi-Fi settings, a
  static route, IPv6 off or on, and zones with or without internet.
- **Hardening levels** (Standard, Hardened, Lockdown), a read-only checkup, and nmap and Wi-Fi scans with your consent.
- **Your own network rules** ("IoT cannot reach the router admin"), re-checked from a client on every change of an
  installed router.
- **Active Directory:** a read-only audit with 52 checks on Windows Server AD and Samba AD, a small set of account
  changes with the undo armed on the domain controller, reviewed recipes such as offboarding a user, and an opt-in
  build mode for a new domain.
- **Experimental:** changes with undo on VyOS, MikroTik RouterOS and Juniper Junos (virtual lab only), and read-only
  reads of a few more vendors.

## Supported devices

| Platform | Tested on | Undo method | Full features |
|---|---|---|---|
| OpenWrt 25.12 | a real Asus RT-AX57M (25.12.5), a real GL.iNet GL-MT3000 (25.12.6) and a virtual router | timer on the router + reboot-safe guard | changes, hardening levels, undo after confirm, backups; the checkup and nmap scans are covered by tests with no recorded run on this router, and the Wi-Fi scan ran on it once (2026-10-24); maps are drawn by the agent |
| OpenWrt 25.12, no-install mode | the real Asus RT-AX57M (25.12.5) | OpenWrt's own `uci apply` rollback timer (no reboot-safe guard) | DHCP reservations and DNS entries; other changes as owner scripts |
| VyOS (rolling), experimental | virtual image, in the lab | `commit-confirm`, reload mode | changes |
| MikroTik RouterOS 7, experimental | CHR virtual image, in the lab | scheduled restore (undo is a reboot) | changes |
| Juniper Junos, experimental | vJunos virtual image, in the lab | `commit confirmed` | changes |
| Windows Server 2025 AD | a two-DC lab domain | undo task on the domain controller | disable, enable, unlock, machine account quota; the audit is covered by tests |
| Samba AD 4.22 | a two-DC lab domain | undo timer on the domain controller | disable, enable, unlock, machine account quota; the audit is covered by tests |

OpenWrt is the supported platform. The other three router platforms are experimental: they pass their scenarios
on virtual images only, so try them on a device you can reach by console before you trust them on one you can't. The
[Active Directory](docs/FEATURES.md#active-directory) lists which changes ran live.

The full table, with versions and what is not tested, is generated from the test results:
[`docs/SUPPORT.md`](docs/SUPPORT.md). Linux hosts and more vendors are planned ([roadmap](docs/ROADMAP.md)).
 [`docs/FEATURES.md`](docs/FEATURES.md#supported-devices-in-detail) says what "tested" means here.

## Status

**Released: 2.0.0.** [`CHANGELOG.md`](CHANGELOG.md) lists what each version added, and
[`docs/FEATURES.md`](docs/FEATURES.md#release-history) has the release history. The Active Directory recipes are
`ad-offboard-user`, `ad-onboard-user` (two approvals, or both in one sitting) and `ad-department-ou` (an owner script:
Newton returns the commands and runs nothing); the last two were proven live on Samba 4.22 only.

Release files come with `SHA256SUMS` and the maintainer's signature over it, `SHA256SUMS.sig`; how to check them:
[gurutechnology.services/trust](https://gurutechnology.services/trust#signing).

Planned, with no dates:

- **2.1:** a generated network map and read-only report pages written as local files.
- **2.2:** the rest of the OpenWrt recipes: encrypted DNS, WireGuard peers and one LAN port on its own VLAN, each
  proven on a lab router before it ships.
- **2.3:** Linux and Windows 11 hosts, with a gaming performance advisor for Windows 11.
- **2.4:** a security engineer persona that reads Wazuh alerts.
- **2.5:** more vendors, limited to OpenWrt, Asus and GL.iNet routers and to what the lab can test safely.
- **2.6:** OPNsense and pfSense, tested on lab virtual machines.
- **Last:** vendors the lab cannot test (FortiGate, Arista EOS, Cisco IOS XE and others), each only when the lab can test it.
- **Still to build from the Active Directory changes, not scheduled:** a reviewed
  script you run yourself for the AD changes Newton will not make (deletes, password resets, trusts,
  privileged groups), and Group Policy edits.
- Parked at the end of the backlog: a read-only local dashboard, a generic policy engine, maintenance windows,
  orchestration across several systems and a kit for third-party adapters.

There is no 1.2 or 1.3 release: those numbers were planning labels, and release numbers only go up.
[`docs/ROADMAP.md`](docs/ROADMAP.md) has the detail.

## Docs

- [`SETUP.md`](SETUP.md): what your coding agent follows to install Newton; [Manual install](docs/INSTALL.md).
- [`docs/FEATURES.md`](docs/FEATURES.md): every feature, Active Directory, approvals, test suites, repository layout.
- [`docs/SUPPORT.md`](docs/SUPPORT.md): the support table, generated from test results.
- [`docs/ROADMAP.md`](docs/ROADMAP.md): what is planned.
- [`docs/TESTING-FOR-REVIEWERS.md`](docs/TESTING-FOR-REVIEWERS.md) and [`docs/TESTING-METHOD.md`](docs/TESTING-METHOD.md):
  try Newton on a virtual lab, no real hardware needed, and what we most want broken.
- [`SECURITY.md`](SECURITY.md): known limits and how to report a hole.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): how to report a bug, ask for a feature or send a change.
- Website: [gurutechnology.services/newton-engineer](https://gurutechnology.services/newton-engineer/).

## Works with

Built and tested with **Claude Code**. Any MCP client on the Newton host can use the server (Codex, OpenCode; Claude Desktop is not supported), and
[`docs/SETUP-CLIENTS.md`](docs/SETUP-CLIENTS.md) shows how. Clients without approval dialogs use `newton-approve` in
a terminal.

## How this got built

The code was written by AI models under a review-and-prove discipline. Every change comes with a test. A different
model reviews the work, the tests are re-run, and behaviour is tested in the lab where the lab can reach it.

## License

Newton's code and `SKILL.md` are [MIT](LICENSE). The reference docs under `references/` keep their own licences
(OpenWrt wiki: CC BY-SA 4.0; nftables wiki: GFDL 1.3+; networking concepts: CC BY 4.0). See
[`NOTICE.md`](NOTICE.md) and [`LICENSES/`](LICENSES/).
