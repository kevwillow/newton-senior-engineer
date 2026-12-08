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

This module is pure apart from ``local_address_toward``.  Every refusal
text names only addresses and networks this module normalised and the
section token the diff already validated, never text the router sent.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence, Union

from . import policy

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
ROUTE_CONTROLLER_UNREADABLE = (
    "refused: Newton could not learn the address it reaches the router from, "
    "to check a route change; nothing planned"
)

# the name uci gives a section that was created without one
_GENERATED_NAME = re.compile(r"cfg[0-9a-f]{6}")

_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")


class RouteGuardError(Exception):
    """A refusal; the message is the text to show as it is."""


class CommittedUnreadable(Exception):
    """The router's committed value of a route option could not be read."""


@dataclass(frozen=True)
class RouteSection:
    """One route section as it will hold after the change."""

    section: str
    kind: str                  # "route" | "route6"
    target: str | None
    netmask: str | None


def _family(kind: str) -> str:
    return "IPv6" if kind == "route6" else "IPv4"


def _unreadable(section: str, kind: str) -> RouteGuardError:
    return RouteGuardError(
        ROUTE_TARGET_UNREADABLE.format(section=section, family=_family(kind))
    )


# ---- which sections are routes -----------------------------------------------


def route_groups(
    diff: str,
    section_facts: Mapping[tuple[str, str], tuple[str | None, str | None]] | None,
) -> list[policy.SectionGroup]:
    """The ``network`` section groups of a diff that are routes.

    A group whose type is not known but whose change sets a ``target`` is
    kept too: a section Newton cannot type is not trusted to be harmless.
    So is an untyped section with a uci-generated name (``cfg`` and six
    hex digits) whatever it changes: the router program prints a fact for
    every changed section, so this only matters if a fact were dropped,
    and a generated name is how an existing anonymous route is addressed.
    """
    changes = []
    for line in diff.splitlines():
        change = policy.parse_diff_line(line)
        if change is not None and change.parsed:
            changes.append(change)
    groups = policy._groups(changes, section_facts)
    found: list[policy.SectionGroup] = []
    for group in groups.values():
        if group.config != "network":
            continue
        kind = group.resolved_type()
        if kind in ("route", "route6"):
            found.append(group)
        elif kind is None and group.option_state("target")[0] == "set":
            found.append(group)
        elif kind is None and _GENERATED_NAME.fullmatch(group.section):
            found.append(group)
    return found


def unreadable_network_change(diff: str) -> bool:
    """True when a diff line in the ``network`` config cannot be parsed.

    A line policy cannot parse (a section name over the length cap, say)
    is dropped by ``route_groups``, so a route hidden in one would go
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
        destination = change.value or ""
        if len(destination) >= 2 and destination[0] == "'" and destination[-1] == "'":
            destination = destination[1:-1]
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


def interface_groups(
    diff: str,
    section_facts: Mapping[tuple[str, str], tuple[str | None, str | None]] | None,
) -> list[policy.SectionGroup]:
    """The ``network`` interface groups whose address options the diff sets."""
    changes = []
    for line in diff.splitlines():
        change = policy.parse_diff_line(line)
        if change is not None and change.parsed:
            changes.append(change)
    found = []
    for group in policy._groups(changes, section_facts).values():
        if group.config != "network" or group.deleted:
            continue
        if group.resolved_type() != "interface":
            continue
        if any(
            group.option_state(o)[0] == "set" for o in ("ipaddr", "netmask", "ip6addr")
        ):
            found.append(group)
    return found


def group_kind(group: policy.SectionGroup, staged_target: str | None) -> str:
    """``route`` or ``route6`` for a group; a type-less one goes by its target."""
    kind = group.resolved_type()
    if kind in ("route", "route6"):
        return kind
    return "route6" if staged_target is not None and ":" in staged_target else "route"


def build_section(
    group: policy.SectionGroup,
    committed: Callable[[str], str | None],
) -> RouteSection:
    """The route section as it holds after the change.

    ``committed(option)`` gives the value the router holds now, or None
    when it holds none; it is called only for an option the diff does not
    settle.  For a deleted section every value is the committed one.
    """

    def committed_value(option: str) -> str | None:
        try:
            return committed(option)
        except CommittedUnreadable:
            kind = group.resolved_type()
            raise _unreadable(
                group.section, kind if kind == "route6" else "route"
            ) from None

    def value_of(option: str) -> str | None:
        if group.deleted:
            return committed_value(option)
        state, value = group.option_state(option)
        if state == "set":
            if value is None:
                # an option renamed into place: its value is not in the diff
                raise _unreadable(group.section, group_kind(group, None))
            return value
        if state in ("deleted", "absent"):
            return None
        return committed_value(option)

    target = value_of("target")
    kind = group_kind(group, target)
    netmask = value_of("netmask") if kind == "route" else None
    return RouteSection(group.section, kind, target, netmask)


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


def connected_networks(dump: Any) -> list[Network]:
    """The networks the router is connected to, from ``network.interface dump``.

    A dump whose ``interface`` list is empty is refused like any other
    answer Newton cannot read: a router always holds at least the loopback
    interface.  Interfaces that hold no address row still give ``[]``.
    """
    interfaces = dump.get("interface") if isinstance(dump, Mapping) else None
    if not isinstance(interfaces, list) or not interfaces:
        raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
    found: list[Network] = []
    # the dump is router data, so a row Newton cannot read is refused, not skipped
    for entry in interfaces:
        if not isinstance(entry, Mapping):
            raise RouteGuardError(ROUTE_CONNECTED_UNREADABLE)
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
        if (
            target.prefixlen > 0
            and controller.version == target.version
            and controller in target
            and not any(
                net.version == target.version
                and controller in net
                and net.prefixlen > target.prefixlen
                for net in connected
            )
        ):
            raise RouteGuardError(
                ROUTE_CONTROLLER.format(
                    section=rs.section,
                    target=str(target),
                    controller=str(controller),
                )
            )
