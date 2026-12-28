"""The rule that keeps a static route from cutting a router off.

A static route whose target is the same network as one the router is
connected to makes netifd REPLACE the kernel's connected route for that
network.  The rollback deletes the static route again, and nothing puts
the connected route back, so the router stays unreachable after the
config came back (measured twice on the lab router).  A route over the
address Newton reaches the router from can never pass a verify round:
every round comes from that address.

So a plan that touches a ``route`` or ``route6`` section is refused when
its target:

1. equals or lies inside a network the router is connected to (a more
   specific route for an on-link host replaces the connected route for
   that host, which includes a controller on the LAN);
2. lies inside ``fe80::/10`` (link-local is connected on every
   interface and the interface dump does not list it);
3. holds the address Newton reaches the router from, unless it is the
   default route (a default route never beats a more specific one) or a
   connected network that holds that address is more specific than the
   target, because longest-prefix match then keeps Newton reachable
   through the connected route.

A target that only CONTAINS a connected network (a supernet) is allowed:
longest-prefix match keeps the connected route, and netifd replaces only
a route with the same prefix.  The ``metric``, ``table``, ``type`` and
``interface`` options do not exempt a route.

A WireGuard peer with ``route_allowed_ips`` on makes one route per
``allowed_ips`` entry, so a plan that touches such a peer is judged by the
same rules.  Two things differ: the tunnel's own network does not count
against its peers (those addresses already go through the tunnel), and
deleting a peer or turning its routes off is never refused, because
taking access away must stay possible.  A peer the plan does not touch is
not judged, even when the plan restarts its tunnel.

One test is skipped for a peer: rule 3, the address Newton reaches the
router from, when the peer was there before the plan with the same type, it
is the only section of the network config the plan touches, and the plan
names nothing on it but ``persistent_keepalive`` and ``description``.  Its
ranges and switches are then what they were.  The keepalive it ends up with
must also be absent or a number from 0 to 65535: WireGuard reads a whole
tunnel's config in one go, so another value stops the tunnel at its next
start.  The config is all that is read:
it does not show that a route was live.

This module is pure apart from ``local_address_toward``.  Every refusal
text names only addresses and networks this module normalised and the
section token the diff already validated, never text the router sent.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Any, Mapping, Sequence, Union

from . import policy
from .network_replay import Touched, bare, words

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


ROUTE_CONNECTED = (
    "refused: the route network.{section} targets {target}, which is or lies "
    "inside {connected}, a network the router is connected to; a static route "
    "there replaces the router's own route to that network and a rollback does "
    "not bring it back, so the router can stay unreachable; nothing planned"
)
ROUTE_LINK_LOCAL = (
    "refused: the route network.{section} targets {target}, which lies inside "
    "fe80::/10, the link-local network every interface of the router is "
    "connected to; a static route there replaces the router's own route to "
    "that network and a rollback does not bring it back, so the router can "
    "stay unreachable; nothing planned"
)
ROUTE_CONTROLLER = (
    "refused: the route network.{section} targets {target}, which holds "
    "{controller}, the address Newton reaches the router from; the change "
    "would cut Newton off and could never pass a verify round; nothing planned"
)
PEER_CONNECTED = (
    "refused: the WireGuard peer network.{section} has route_allowed_ips on and "
    "allows {target}, which is or lies inside {connected}, a network the router "
    "is connected to; that route replaces the router's own route to that network "
    "and a rollback does not bring it back, so the router can stay unreachable; "
    "nothing planned"
)
PEER_LINK_LOCAL = (
    "refused: the WireGuard peer network.{section} has route_allowed_ips on and "
    "allows {target}, which lies inside fe80::/10, the link-local network every "
    "interface of the router is connected to; nothing planned"
)
PEER_CONTROLLER = (
    "refused: the WireGuard peer network.{section} has route_allowed_ips on and "
    "allows {target}, which holds {controller}, the address Newton reaches the "
    "router from; the change would cut Newton off and could never pass a verify "
    "round; nothing planned"
)
PEER_UNREADABLE = (
    "refused: Newton could not read the allowed_ips or route_allowed_ips of the "
    "WireGuard peer network.{section}, to check the routes it makes; nothing planned"
)
ROUTE_TARGET_UNREADABLE = (
    "refused: the route network.{section} has no target Newton can read as an "
    "{family} network; nothing planned"
)
ROUTE_CONNECTED_UNREADABLE = (
    "refused: Newton could not read the router's connected networks to check a "
    "route change; nothing planned"
)
ROUTE_UNREADABLE_CHANGE = (
    "refused: the change has a line in the network config that Newton cannot "
    "check, because the line does not parse or the secret masker hid part of "
    "it (the new name in a rename, for example), so Newton cannot check the "
    "change for a route that would cut the router off; nothing planned"
)
ROUTE_CONFIG_UNREADABLE = (
    "refused: Newton could not read the router's network config, to check the "
    "change for a route that would cut the router off; nothing planned"
)
ROUTE_NOT_FOLLOWED = (
    "refused: Newton cannot work out what the network config will hold after "
    "this change, so it cannot check it for a route that would cut the router "
    "off; split the change into smaller ones; nothing planned"
)
ROUTE_CONTROLLER_UNREADABLE = (
    "refused: Newton could not learn the address it reaches the router from, "
    "to check a route change; nothing planned"
)

_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")


class RouteGuardError(Exception):
    """A refusal; the message is the text to show as it is."""


@dataclass(frozen=True)
class RouteSection:
    """One route section as it will hold after the change."""

    section: str
    kind: str                  # "route" | "route6"
    target: str | None
    netmask: str | None


@dataclass(frozen=True)
class PeerRoutes:
    """The routes one WireGuard peer makes after the change."""

    section: str
    tunnel: str | None         # the interface the peer belongs to
    allowed: tuple[str, ...]
    # True skips the test on Newton's own address: see the module text
    ranges_unchanged: bool = False


def _family(kind: str) -> str:
    return "IPv6" if kind == "route6" else "IPv4"


def _unreadable(section: str, kind: str) -> RouteGuardError:
    return RouteGuardError(
        ROUTE_TARGET_UNREADABLE.format(section=section, family=_family(kind))
    )


_PEER_TYPE = "wireguard_"
# what OpenWrt's config_get_bool reads as on; anything else is off here,
# because both options default to off
_UCI_ON = frozenset({"1", "on", "true", "yes", "enabled"})


# the options that change no route and nothing about the tunnel
_NO_ROUTE_OPTIONS = frozenset({"persistent_keepalive", "description"})


def _keepalive_taken(value: Any) -> bool:
    """True for no keepalive, or one text of ASCII digits from 0 to 65535."""
    if value is None:
        return True
    if not (isinstance(value, str) and value.isascii() and value.isdigit()):
        return False
    # the length first: int() raises on a very long text
    digits = value.lstrip("0") or "0"
    return len(digits) <= 5 and int(digits) <= 65535


def peer_routes(
    section: str,
    kind: str | None,
    options: Mapping[str, Any],
    before_type: str | None = None,
    named: frozenset[str] | None = None,
    alone: bool | None = None,
) -> PeerRoutes | None:
    """The routes of one section, or None when it is no peer or makes none.

    The router compares the whole text of a switch, so ``0 1`` is not on.
    Newton reads such a value the careful way round: any word that is on
    turns the routes on, and only the exact text turns the peer off.

    ``before_type`` is the type the same section had before the plan,
    ``named`` what the plan names on it, and ``alone`` whether it is the
    only network section the plan touches.  Any of them not known means no
    test is skipped.
    """
    if kind is None or not kind.startswith(_PEER_TYPE):
        return None
    if not _UCI_ON.intersection(words(options, "route_allowed_ips")):
        return None
    disabled = options.get("disabled")
    if isinstance(disabled, str) and disabled in _UCI_ON:
        return None
    allowed = tuple(words(options, "allowed_ips"))
    if not allowed:
        return None
    unchanged = (
        before_type == kind
        and named is not None
        and named <= _NO_ROUTE_OPTIONS
        and alone is True
        and _keepalive_taken(options.get("persistent_keepalive"))
    )
    return PeerRoutes(section, kind[len(_PEER_TYPE):], allowed, unchanged)


# ---- the sections a plan touches ---------------------------------------------


def _text(options: Mapping[str, Any], option: str) -> str | None:
    value = options.get(option)
    return value if isinstance(value, str) else None


def touched_routes(touched: Sequence[Touched]) -> list[RouteSection]:
    """The routes to judge: as they will be, or as they were when they go away."""
    found = []
    for section in touched:
        for state in (section.after, section.before):
            if state is not None and state.type in ("route", "route6"):
                netmask = _text(state.options, "netmask") if state.type == "route" else None
                found.append(
                    RouteSection(section.label, state.type, _text(state.options, "target"), netmask)
                )
                break
    return found


def touched_peers(touched: Sequence[Touched]) -> list[PeerRoutes]:
    """The peers that make routes after the change; a deleted one makes none."""
    found = []
    for section in touched:
        if section.after is not None:
            peer = peer_routes(
                section.label,
                section.after.type,
                section.after.options,
                None if section.before is None else section.before.type,
                section.named,
                section.alone,
            )
            if peer is not None:
                found.append(peer)
    return found


def touched_networks(touched: Sequence[Touched]) -> list[Network]:
    """The networks the plan's interfaces hold after the change."""
    found: list[Network] = []
    for section in touched:
        if section.after is not None and section.after.type in ("interface", "alias"):
            options = section.after.options
            netmask = words(options, "netmask")
            found += interface_networks(
                words(options, "ipaddr"), netmask[0] if netmask else None, words(options, "ip6addr")
            )
    return found


def unreadable_network_change(diff: str) -> bool:
    """True when a diff line in the ``network`` config cannot be parsed.

    A line policy cannot parse (a section name over the length cap, say)
    never reaches the replay, so a route hidden in one would go
    unchecked.  The plan is refused instead.  So is a rename whose
    destination is not a name Newton can read, because the secret masker
    replaced it with a placeholder.
    """
    for line in diff.splitlines():
        change = policy.parse_diff_line(line)
        if change is None:
            continue
        if not change.parsed:
            text = change.line
            if text[:1] in policy.OP_CHARS:
                text = text[1:]
            if text.startswith("network."):
                return True
            continue
        if change.config != "network" or change.op != "@":
            continue
        destination = bare(change.value)
        name_re = (
            policy.OPTION_NAME_RE
            if change.option is not None
            else policy.SECTION_NAME_RE
        )
        if not name_re.fullmatch(destination):
            return True
    return False


def interface_networks(
    addresses: Sequence[str], netmask: str | None, v6_addresses: Sequence[str]
) -> list[Network]:
    """The networks an interface's address options give it (unreadable ones skipped)."""
    found: list[Network] = []
    for text in addresses:
        text = text.strip()
        try:
            if "/" in text:
                found.append(ipaddress.IPv4Network(text, strict=False))
            elif netmask and netmask.strip():
                found.append(
                    ipaddress.IPv4Network(
                        f"{text}/{_ipv4_netmask_prefix(netmask.strip())}",
                        strict=False,
                    )
                )
        except ValueError:
            continue
    for text in v6_addresses:
        text = text.strip()
        try:
            found.append(
                ipaddress.IPv6Network(
                    text if "/" in text else f"{text}/128", strict=False
                )
            )
        except ValueError:
            continue
    return found


# ---- the values --------------------------------------------------------------


def _ipv4_netmask_prefix(text: str) -> int:
    mask = int(ipaddress.IPv4Address(text))
    inverse = (~mask) & 0xFFFFFFFF
    if inverse & (inverse + 1):
        raise ValueError("a netmask is a run of one bits")
    return 32 - inverse.bit_length()


def target_network(rs: RouteSection) -> Network:
    """The network a route section targets; a RouteGuardError when unreadable."""
    target = (rs.target or "").strip()
    if not target or "%" in target:
        raise _unreadable(rs.section, rs.kind)
    netmask = rs.netmask.strip() if rs.netmask is not None else None
    try:
        if rs.kind == "route6":
            if ":" not in target:
                raise ValueError("not an IPv6 target")
            return ipaddress.IPv6Network(
                target if "/" in target else f"{target}/128", strict=False
            )
        if ":" in target:
            raise ValueError("not an IPv4 target")
        if netmask:
            if "/" in target:
                # two prefix lengths: Newton does not guess which one wins
                raise ValueError("a prefix and a netmask")
            return ipaddress.IPv4Network(
                f"{target}/{_ipv4_netmask_prefix(netmask)}", strict=False
            )
        return ipaddress.IPv4Network(
            target if "/" in target else f"{target}/32", strict=False
        )
    except ValueError:
        raise _unreadable(rs.section, rs.kind) from None


def _row_network(address: Any, mask: Any) -> Network | None:
    """The network one dump row gives, or None when Newton cannot read it.

    A string mask is read as a number only when it is one to three ASCII
    digits: a Unicode digit or a longer digit string makes ``int()`` raise,
    and the text of that error can quote the router's own bytes, so such a
    mask is unreadable like a mask of the wrong type.
    """
    if not isinstance(address, str) or isinstance(mask, bool):
        return None
    if isinstance(mask, str):
        if not (mask.isascii() and mask.isdigit() and len(mask) <= 3):
            return None
        mask = int(mask)
    if not isinstance(mask, int):
        return None
    try:
        return ipaddress.ip_network(f"{address}/{mask}", strict=False)
    except ValueError:
        return None


def connected_networks(dump: Any, without: str | None = None) -> list[Network]:
    """The networks the router is connected to, from ``network.interface dump``.

    A dump whose ``interface`` list is empty is refused like any other
    answer Newton cannot read: a router always holds at least the loopback
    interface.  Interfaces that hold no address row still give ``[]``.
    ``without`` names one interface whose networks are left out.
    """
    interfaces = dump.get("interface") if isinstance(dump, Mapping) else None
    if not isinstance(interfaces, list) or not interfaces:
        raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
    found: list[Network] = []
    # the dump is router data, so a row Newton cannot read is refused, not skipped
    for entry in interfaces:
        if not isinstance(entry, Mapping):
            raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
        if without is not None and entry.get("interface") == without:
            continue
        for key in ("ipv4-address", "ipv6-address", "ipv6-prefix-assignment"):
            rows = entry.get(key)
            if rows is None:
                continue
            if not isinstance(rows, list):
                raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
            for row in rows:
                if not isinstance(row, Mapping):
                    raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
                net = _row_network(row.get("address"), row.get("mask"))
                if net is None:
                    raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
                found.append(net)
                if key != "ipv6-prefix-assignment":
                    continue
                local = row.get("local-address")
                if local is None:
                    continue
                if not isinstance(local, Mapping):
                    raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
                local_net = _row_network(local.get("address"), local.get("mask"))
                if local_net is None:
                    raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
                found.append(local_net)
    return found


def controller_from_hello(text: str) -> Address:
    """The address in the ``from=`` field of the router program's hello line."""
    lines = [line for line in text.splitlines() if line.startswith("hello ")]
    if len(lines) != 1:
        raise RouteGuardError(ROUTE_CONTROLLER_UNREADABLE)
    values = [
        token[len("from="):]
        for token in lines[0].split()
        if token.startswith("from=")
    ]
    if len(values) != 1:
        raise RouteGuardError(ROUTE_CONTROLLER_UNREADABLE)
    try:
        address = ipaddress.ip_address(values[0])
    except ValueError:
        raise RouteGuardError(ROUTE_CONTROLLER_UNREADABLE) from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def local_address_toward(host: str) -> Address:
    """This machine's address on the path to ``host`` (no packet is sent).

    Known limit: behind NAT this is the local address, not the one the
    router sees, and a host this machine has no route to (a proxy command,
    a name that does not resolve) raises the unreadable refusal.  Neither
    lets a route through.
    """
    sock: socket.socket | None = None
    try:
        info = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
        family, kind, proto, _canon, sockaddr = info[0]
        sock = socket.socket(family, kind, proto)
        sock.connect((sockaddr[0], 9))
        address = ipaddress.ip_address(str(sock.getsockname()[0]).split("%", 1)[0])
    except (OSError, ValueError, IndexError):
        raise RouteGuardError(ROUTE_CONTROLLER_UNREADABLE) from None
    finally:
        if sock is not None:
            sock.close()
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


# ---- the rule ------------------------------------------------------------------


def _cuts_controller(
    target: Network, connected: Sequence[Network], controller: Address
) -> bool:
    """True when a route to *target* takes the controller's address away."""
    return (
        target.prefixlen > 0
        and controller.version == target.version
        and controller in target
        and not any(
            net.version == target.version
            and controller in net
            and net.prefixlen > target.prefixlen
            for net in connected
        )
    )


def check(
    routes: Sequence[RouteSection],
    connected: Sequence[Network],
    controller: Address,
) -> None:
    """Refuse the first route that breaks a rule; return when none does."""
    for rs in routes:
        target = target_network(rs)
        for net in connected:
            if net.version == target.version and target.subnet_of(net):
                raise RouteGuardError(
                    ROUTE_CONNECTED.format(
                        section=rs.section, target=str(target), connected=str(net)
                    )
                )
        if target.version == 6 and target.subnet_of(_LINK_LOCAL):
            raise RouteGuardError(
                ROUTE_LINK_LOCAL.format(section=rs.section, target=str(target))
            )
        if _cuts_controller(target, connected, controller):
            raise RouteGuardError(
                ROUTE_CONTROLLER.format(
                    section=rs.section,
                    target=str(target),
                    controller=str(controller),
                )
            )


def check_peers(
    peers: Sequence[PeerRoutes],
    dump: Any,
    staged: Sequence[Network],
    controller: Address,
) -> None:
    """Refuse the first peer whose routes break a rule.

    ``dump`` is the router's interface dump and ``staged`` the networks
    the same plan gives an interface.
    """
    for peer in peers:
        everything = [*connected_networks(dump), *staged]
        others = [*connected_networks(dump, without=peer.tunnel), *staged]
        own = [net for net in everything if net not in others]
        for text in peer.allowed:
            try:
                target = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise RouteGuardError(
                    PEER_UNREADABLE.format(section=peer.section)
                ) from None
            for net in others:
                if net.version == target.version and target.subnet_of(net):
                    raise RouteGuardError(PEER_CONNECTED.format(
                        section=peer.section, target=str(target), connected=str(net)))
            if target.version == 6 and target.subnet_of(_LINK_LOCAL):
                raise RouteGuardError(PEER_LINK_LOCAL.format(
                    section=peer.section, target=str(target)))
            if any(net.version == target.version and target.subnet_of(net) for net in own):
                # those addresses already go through this tunnel
                continue
            if peer.ranges_unchanged:
                continue
            if _cuts_controller(target, everything, controller):
                raise RouteGuardError(PEER_CONTROLLER.format(
                    section=peer.section, target=str(target), controller=str(controller)))
