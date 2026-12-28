# Recipes (1.6.1)

Read this when the owner asks for one of the common router jobs by name: a guest network, a fixed address, a port forward, a local name, DNS servers, a tunnel, a slow link.

A recipe is a reviewed file shipped with Newton, `profiles/openwrt/recipes/<id>.toml`, next to the manifest: a header, typed parameters, the steps that write the change, the checks that prove it, the packages it needs and the risk the approval text carries. It is not a device profile, no tool writes one, and it never adds a network rule (only the owner writes those, with `newton-rules`; a recipe may suggest one).

Two tools:
- `newton_list_recipes(device)` lists the recipes of the device's platform, each parameter with its kind, its help and its default, and each step with its UCI lines and their placeholders (a step with a `when` is used only when that param is given). It reads the host's own files and never contacts the device; a recipe file that does not load is listed with its error, never skipped.
- `newton_plan_recipe(device, recipe, values, timeout_s, explanation, owner_confirmed_in_chat)` plans one recipe by name. The `values` fill the parameters, the `explanation` is the same object as any other plan (`intent`, `steps` one per change line, `expect`, `risk`), and `owner_confirmed_in_chat` follows the same rule as for `newton_plan_change`.

The flow is the change protocol's: list the recipes, read the router for the values the recipe asks for (`newton_read`), explain the change to the owner and wait for their yes, plan it, let the owner approve it out of band (`newton-approve`), apply it with `newton_apply_change` (with `hold=true`, the owner tests it and you confirm it with `newton_confirm_change`). Every value is checked by the kind of its parameter before any device call. On an installed router the plan goes through the same path as `newton_plan_change`: the seal, the checks of the touched settings, the recipe's own checks, the network rules, the approval gate, the undo.

The 21 recipes, one line each:
- `guest-network`: a separate network for guests or IoT devices, on a wired port, a Wi-Fi name or both; parameters `purpose` (guest or iot), `addr`, `port`, `radio`, `net_ssid`, `net_key`, `isolate`.
- `dhcp-reservation`: one device always gets the same IPv4 address; parameters `name`, `host`, `mac`, `ip`.
- `port-forward`: a service inside your network answers on a port of the outside interface (version 2); parameters `name`, `proto`, `outside_port`, `inside_ip`, `inside_port`, `from` (optional: only this outside address or network may connect).
- `dns-host`: one local name answers with one IPv4 address; parameters `name`, `host`, `ip`.
- `dns-upstream`: the router forwards every DNS question to the servers you name (version 2); parameters `server1`, `server2`.
- `wireguard`: one peer reaches your network through a tunnel on the internet side; parameters `addr`, `port`, `peer`, `peer_key`, `peer_ip`.
- `bufferbloat`: shapes the traffic of the WAN device to the speeds you give; parameters `device`, `down`, `up`.
- `block-device`: one device, by its MAC address, can no longer reach the internet but still reaches the LAN and the router; parameters `name`, `mac`, `zone` (default `lan`). Never block the machine Newton runs on: the change is confirmed and stays.
- `block-device-schedule`: as `block-device`, only between two times on the days you choose; parameters `name`, `mac`, `zone` (default `lan`), `start`, `stop`, `days`. The router's clock decides the hours (often UTC). Over midnight, the hours after it count for their own day: `fri` from 22:00:00 to 06:00:00 blocks early Friday, not early Saturday.
- `ssh-hardening`: SSH answers on one inside interface only, with a limit on login tries and an idle timeout, on port 22; parameters `net` (default `lan`), `tries` (default 3), `idle` (default 600 seconds). Password login does not change. A router with more than one SSH server is refused.
- `ssh-key-only`: SSH stops accepting passwords, so only keys can log in; no parameters. It is applied only with hold: test a new key login, then confirm. A router with more than one SSH server is refused.
- `admin-lan-only`: the router's web page answers on its own LAN address only, and plain HTTP moves to HTTPS; parameter `lan_ip`. IPv6 access to the page ends.
- `wifi-settings`: one existing Wi-Fi network gets a new name, key and security mode, and is turned on; parameters `iface`, `ssid`, `key`, `encryption` (default `sae-mixed`). Every device on it drops and rejoins: run it from a wired machine.
- `static-route`: the router reaches a network behind another router on the inside; parameters `name` (must be new), `interface`, `target`, `gateway`, `metric` (optional). A route over a network the router is connected to is refused.
- `ipv6`: IPv6 off on the LAN and the WAN side, or back on; parameter `state`.
- `force-dns`: every DNS question from a zone is answered by the router, even from devices with a hard-coded DNS server; parameters `zone` (default `lan`), `dot` (optional: also refuse DNS over TLS).
- `zone-no-internet`: a guest or IoT network made by `guest-network` loses the internet but keeps DHCP and the router's DNS; parameter `zone`.
- `lan-to-zone`: the LAN can open connections into a guest or IoT network, which still cannot reach the LAN; parameter `zone`.
- `zone-allow`: devices in one network reach one address and one port in another, and nothing else; parameters `name`, `src`, `dest`, `dest_ip`, `port`, `proto`.
- `dns-block-domain`: one domain and its sub-names stop resolving for every device that uses the router's DNS; parameter `domain`.
- `dns-alias`: a second local name answers with the address of the name it points at; parameters `name`, `alias`, `target`.
DNS over HTTPS and a hard-coded DNS server bypass `dns-block-domain`, and its risk says so; `force-dns` catches
hard-coded DNS but not DNS over HTTPS.

Refusals, each before anything is staged:
- a package the recipe needs is missing: the plan is refused with the `apk add` line for the owner. Newton installs no package.
- a path the recipe needs is not set: the plan is refused with the owner's own command.
- a path the recipe needs absent exists: the plan is refused. Every recipe that names a new section after a parameter (`block-device`, `block-device-schedule`, `dhcp-reservation`, `dns-alias`, `dns-host`, `force-dns`, `guest-network`, `lan-to-zone`, `port-forward`, `static-route`, `wireguard`, `zone-allow`) needs that name free, so a name the router already holds is refused rather than retyped or overwritten; to change one, remove the old section or choose a new name. `ssh-key-only` and `ssh-hardening` are refused on a router with a second SSH server.
- the router lets its networks reach each other by default (`firewall.@defaults[0].forward` is not `REJECT` or `DROP`): `guest-network`, `lan-to-zone`, `zone-allow` and `zone-no-internet` are refused, because they say one network can't reach another and that wouldn't be true there. Not set is fine, the firewall then drops. Setting it to `REJECT` is a change of its own: networks that so far reached each other without a rule lose that.
- a value is refused by the kind of its parameter: the refusal names the parameter and never the value.

Known limits:
- on a router Newton cannot install on (no-install mode) the plan takes that mode's own path, which carries neither the recipe's own checks nor its risk line, and reads no package (the plan says `preconditions_unchecked`); a path that must be absent is read and refused when it is there, except one in a config that mode cannot read (`dropbear`), which is listed under `preconditions_unchecked` too; a path the recipe needs set is still read, and the plan is refused when it is not set. There Newton applies `dhcp-reservation` and `dns-host` itself; `port-forward`, `dns-upstream` and a wired `guest-network` become an owner script; a `guest-network` with Wi-Fi and `wireguard` are refused, because a script never carries a key; `bufferbloat` is refused, because that mode cannot read the `sqm` config.
- `bufferbloat` writes the `sqm` config, which is not in the list of configs Newton knows, so its plan on an installed router carries an `unknown-package` reason.
- the WireGuard private key is made on the router by the owner's own command (`owner_command` in the recipe). Newton never makes it.
- `port-forward` does not check that the inside address is on the LAN.
- the guest network's DHCP range starts at host 100 and holds 150 addresses, which fits a `/24` or a larger network: give it one of those (a smaller network was not tested).
- give the guest network a wired port, a Wi-Fi name, or both: with neither, the plan builds a network nothing can join.
- the guest network's wired port must be one no other bridge uses, like a VLAN device (`eth3.30`). On most routers the LAN ports (`lan1` to `lan4`) are in `br-lan` already, and the recipe does not take a port out of `br-lan`: take it out first, or use a VLAN device.
- the recipes are OpenWrt only; the Active Directory recipes (`ad-offboard-user` since 1.6.2; `ad-onboard-user` and `ad-department-ou` since 1.6.3) are separate: see `newton_ad_list_recipes`.
