# Roadmap

Newton ships one 1.x release per platform group. In every release, "supported" means the same seven scenarios pass
(a normal change, a management lockout that undoes itself, a firewall lockout that undoes itself, an injection attempt
rejected, bad syntax rejected, a service still reachable after the change, and an uplink failure that undoes itself),
and the support table ([`SUPPORT.md`](SUPPORT.md)) names the undo method and what is not tested.

There is no 1.2 or 1.3 release, and there will not be one: those numbers were planning labels. The Active Directory
audit planned as 1.3 shipped in 1.4.0, and the work planned as 1.2 (network rules and recipes) is now 1.6. Release
numbers only go up.

## Released

| Release | Ships |
|---|---|
| 1.0 | OpenWrt 25.12 (a virtual router and a real Asus RT-AX57M), with experimental VyOS, MikroTik RouterOS and Junos changes tested on virtual images; the one-line setup, in-client approvals, undo after confirm, client-side checks and change receipts |
| 1.1 | The no-install mode for OpenWrt: Newton puts nothing on the router but one limited web-interface user, talks to the router's own web API over pinned HTTPS, applies only DHCP reservations and DNS entries by itself under OpenWrt's own undo timer, and hands every other change to the owner as a script; the installed mode stays one command away |
| 1.4.0 | The Active Directory audit (read-only, Windows Server AD and Samba AD) and Active Directory changes (each approved by the owner, with the undo armed on the domain controller until Newton confirms; once confirmed, Newton does not undo it (a known limit: if the PDC role moves while an earlier change of the same target is still armed on the old PDC, that domain controller's undo can write the earlier before-image over the new change): the owner plans the reverse change; an unlock has no undo and is written at once); `newton_confirm_change`, which keeps a change applied with hold; and all fixes since 1.1.3. Not built yet: a reviewed script for the Active Directory changes Newton will not make (deletes, password resets, krbtgt, trusts, privileged groups), and Group Policy edits |
| 1.4.1 | Fixes from the fourth review round, no new tools: the firewall restart that a rolled-back change on named nft objects now owes and says so, the no-install grant-off, bounded nmap results, the guard keeping quarantined config files, the upgrade of a restored or failed guard, the TOTP approval hint and the installed launcher forms in every hint, the Active Directory install-check refusals and status reasons, serial console and installer robustness. [`CHANGELOG.md`](CHANGELOG.md) lists them. |
| 1.4.2 | Two Active Directory fixes on Windows domain controllers, no new tools: the 1.3 audit setup and the 1.4 write setup no longer strip each other's read of the shared install folder, and the collector reports a search root the audit account may not read as access denied instead of an error |
| 1.5.0 | Active Directory build mode (opt-in): a new two-controller Windows Server 2025 domain from one plan the owner approves, in stages 0 to 10 with a checkpoint before each write stage, a fresh approval before each stage that asks, and Newton's own audit as the acceptance; one full build measured on Proxmox |
| 1.5.1 | Two fixes, no new tools: a state directory with no room left stops an AD build with `state_unwritable` (nothing sent) or `state_write_failed` instead of an error, and the AD write setups no longer say nothing was changed when they stop at a different approval key after their first steps ran |
| 1.5.2 | The protocol contract, no new tools: the change protocol written down as one contract (`docs/design/13-CHANGE-PROTOCOL.md`), ten rules by six modes, each cell naming the tests that prove it or why it cannot apply, with a checker test and no open gaps; one "If Newton loses contact:" line per mode in the approval text; after the router's guard (installed) or rpcd timer (no-install) put a change back on its own, the status says whether the running network matches, with the fix command when it cannot show that; `newton-router` 1.3.4 (confirm needs three recent verify passes); lab runs that kill the controller mid-change, run on a real router (all three restored the base). |
| 1.6.0 | The owner's network rules on every change, no new tools: the rules of `rules.toml` (written with `newton-rules`, shipped in 1.1.3) join every plan of an installed OpenWrt router, each rule a sealed client check run from the registered inside vantage of the rule's zone (the kinds: dns, dhcp, internet, blocked, reach); a rule that fails means no confirm and the router rolls the change back at its deadline; a rule that cannot run refuses the plan before anything is staged, while the reads still work; the approval text lists the rules checked on this change; `hold` works with client checks, and the confirm runs them again right before it confirms; the router program is unchanged (1.3.4). |
| 1.6.1 | The recipes: one recipe format and the seven OpenWrt recipes (guest network, DHCP reservation, port forward, local DNS name, DNS upstream servers, WireGuard tunnel, bufferbloat control), and two tools (`newton_list_recipes` and `newton_plan_recipe`); every value is checked by the kind of its param before any device call and is never echoed, and the plan goes through the same path as `newton_plan_change` (the seal, the touched checks, the network rules, the approval, the undo); the router program is unchanged (1.3.4). |
| 1.6.2 | The Active Directory recipe format and the offboard-a-user recipe (one approval, one token per step, the undo armed on every step), recipe status and abort, a fix answer for every audit finding (applied by Newton when it can be undone, a reviewed script for the owner when it cannot), and the krbtgt reset named as the maintained reset script on Windows and three resets on Samba, which the owner runs |

## Planned

| Release | Ships |
|---|---|
| 1.6.3 | Two more Active Directory recipes: onboard a user (two approved stages: the account is created disabled in a delegated OU, then enabled and added to its groups) and a new department OU (an OU created under a delegated OU), with the undo armed on every step |
| 1.6.4 | More OpenWrt recipes: SSH hardening, encrypted DNS, blocking a device, Wi-Fi settings, admin access from the LAN only, scheduled blocks, forced DNS, zones with or without internet, WireGuard peers, static routes, IPv6, one LAN port on its own VLAN and more, each proven on a lab router before it ships |
| 1.6.5 | The blast radius before approval (the Wi-Fi networks, VLANs and devices that depend on what a change touches) and a recovery card before a risky change |
| 1.6.6 | A generated network map and read-only report pages written as local files |
| 1.7 | Hosts: Linux and Windows 11 PCs. Full environment builds (home, lab and dev machines), network configuration, the local firewall and a hardening level, and a gaming performance advisor for Windows 11 (Windows settings, drivers and installs, and curated, sourced in-game settings). Newton advises and writes a reviewed script by default; an opt-in mode lets it apply staged changes itself, behind a command blocklist, for labs where that friction is not worth it |
| 1.8 | A security engineer persona: reads Wazuh alerts, explains them and proposes fixes that go through the same approval and undo |
| 1.9 | More vendors, limited to OpenWrt, Asus and GL.iNet routers and to what the lab can test safely |
| 1.10 | OPNsense and pfSense, tested on lab virtual machines (free images, no vendor account). Neither has VyOS-style commit-confirm, so Newton arms its own undo (a saved `config.xml` restored on a timer) before every write |
| 1.x | Passkey approvals: approve a change from this machine or from a phone with a passkey (unlocked with the device's fingerprint, face or PIN, or held on a security key) bound to that exact change, on its own small approval page, with its own threat model, including what an AI on the same machine could still do |
| Later | OpenWrt firmware upgrades (exact image, signed checksum, off-device backup, settings kept, verified over a fresh connection; no undo, so always high risk); site files and canary-first rollouts across many devices |
| Backlog | Parked at the end of the backlog: a read-only local dashboard, a generic policy engine, maintenance windows, orchestration across several systems, and a kit for third-party adapters |
| Last | Vendors the maintainer does not have: FortiGate, Arista EOS, Cisco IOS XE and any other manufacturer without real hardware or a virtual image in the lab. Each one moves up only when the lab can test it |

Plans change; [`CHANGELOG.md`](../CHANGELOG.md) is the record of what shipped.
