"""The blast radius: what on the router depends on the sections a plan touches (release 1.6.6).

Design: docs/plans/2026-12-07-1.6.6-blast-radius-DRAFT.md, sections 1.1, 2, 3 and 4 (the maintainer's rulings at its end); the
read shapes are the measured ones in mcp/tests/blast_measured.py (Pulsar, 2026-12-12).

The module is pure. ``parse_reads`` takes the router's read answers as text (already out of the envelope; None for a
read that failed or that the access mode cannot make) and never raises: an answer it cannot parse is a failed read.
``trace`` takes the parsed reads and the touched sections and returns fixed Newton lines; it never raises either.

Router text is data (design 2.3):
* only the options in ``KEPT_OPTIONS`` are kept; a secret option is never kept;
* every router value reaches a line through ``_id``/``_port`` (an identifier that must match its pattern whole, else
  ``<unreadable name>``) or ``_q`` (free text, cut to 32 characters, quoted, every quote, backslash, control or format
  character written as an escape), so a line holds no quote or line break that Newton did not write;
* ``_line`` escapes any control or format character left on a finished line and cuts it, as a backstop;
* a failed read prints ``unknown`` with Newton's reason, never ``none`` or ``0``; any failed read puts "may be
  incomplete" in the header, and Newton's own connection is then never reported as "not on".
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from . import policy

#: The options the rules use; everything else in a ``uci show`` answer is dropped while parsing.
KEPT_OPTIONS = frozenset({
    "name", "type", "device", "ports", "vlan", "vid", "interface", "network", "ssid", "disabled", "mode",
    "src", "dest", "ipaddr", "netmask", "proto", "mac", "ignore", "port",
})

IDENT_RE = re.compile(r"[A-Za-z0-9_.@:\[\]-]{1,64}")
#: a bridge-vlan port (DSA: ``lan2``, ``lan2:t``, ``lan2:u*``) or a switch_vlan port (``6t``)
PORT_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}(?::[ut]?\*?)?")
_SECTION_LINE_RE = re.compile(r"([a-z0-9_-]{1,32})\.([A-Za-z0-9_@\[\]-]{1,80})=([A-Za-z0-9_-]{1,64})")
_OPTION_LINE_RE = re.compile(r"([a-z0-9_-]{1,32})\.([A-Za-z0-9_@\[\]-]{1,80})\.([A-Za-z0-9_]{1,64})=(.*)")
_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
_TIME_RE = re.compile(r"[0-9]{2}:[0-9]{2}")

NAME_CAP = 8          # names (or lines) per list, then "and N more"
SECTION_CAP = 12      # touched sections traced, then "and N more sections not traced"
TEXT_CAP = 32         # characters of an SSID or a hostname
LINE_CAP = 240        # characters of one line
BLOCK_CAP = 60        # lines of the whole block

TRACED_CONFIGS = ("network", "wireless", "dhcp", "firewall")
#: a Linux interface name, the only thing that goes into an ``iwinfo IFNAME assoclist`` read
IFNAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
NOINSTALL_WIFI_REASON = "not shown (no-install access cannot read the Wi-Fi status)"
TRACE_FAILED = "What depends on this change: unknown (Newton could not trace it); the risk reasons above still apply."
UNREADABLE = "<unreadable name>"


# ---- text --------------------------------------------------------------------------------------------------------

def _esc(ch: str) -> str:
    return f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}"


def _q(text: Any) -> str:
    """Router free text: cut, then every quote, backslash, control, format or separator character (blank aside)
    escaped, then quoted. The result holds no quote but its own two."""
    text = text if isinstance(text, str) else ""
    cut = text[:TEXT_CAP]
    body = "".join(_esc(ch) if ch in "'\\" or (ch != " " and unicodedata.category(ch)[0] in "CZ") else ch
                   for ch in cut)
    return "'" + body + ("...'" if len(text) > TEXT_CAP else "'")


def _bare(text: Any) -> str:
    return text if isinstance(text, str) and IDENT_RE.fullmatch(text) else UNREADABLE


def _id(text: Any) -> str:
    bare = _bare(text)
    return bare if bare == UNREADABLE else f"'{bare}'"


def _port(text: str) -> str:
    return f"'{text}'" if PORT_RE.fullmatch(text) else UNREADABLE


def _line(text: str) -> str:
    """The backstop: no control, format or separator character (blank aside) survives on a line; the line is cut."""
    text = "".join(_esc(ch) if ch != " " and unicodedata.category(ch)[0] in "CZ" else ch for ch in text)
    return text if len(text) <= LINE_CAP else text[:LINE_CAP - 3] + "..."


def _capped(items: list[str], sep: str = ", ") -> str:
    more = len(items) - NAME_CAP
    return sep.join(items[:NAME_CAP]) + (f" and {more} more" if more > 0 else "")


# ---- parsing (raises ValueError on anything that is not the measured shape; parse_reads catches it) -------------

@dataclass
class Section:
    name: str
    type: str
    options: dict[str, str | list[str]] = field(default_factory=dict)

    def get(self, option: str) -> str:
        value = self.options.get(option)
        return " ".join(value) if isinstance(value, list) else (value or "")

    def items(self, option: str) -> list[str]:
        """A list option, or a blank-separated option, as its members (uci splits both the same way)."""
        value = self.options.get(option)
        if isinstance(value, list):
            return [v for v in value if v]
        return [v for v in (value or "").split() if v]


def _unquote(raw: str) -> str | list[str] | None:
    """uci's quoting: each value is one or more '...' pieces joined by \\' (a quote), values split by one blank.

    Anything else is not uci's output: None."""
    values: list[str] = []
    cur: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        if raw[i] != "'":
            return None
        end = raw.find("'", i + 1)
        if end < 0:
            return None
        cur.append(raw[i + 1:end])
        i = end + 1
        if raw.startswith("\\'", i):
            cur.append("'")
            i += 2
            if i >= n or raw[i] != "'":
                return None
            continue
        values.append("".join(cur))
        cur = []
        if i < n:
            if raw[i] != " " or i + 1 >= n:
                return None
            i += 1
    if not values:
        return None
    return values[0] if len(values) == 1 else values


def parse_uci_show(text: str, config: str, keep: frozenset[str] = KEPT_OPTIONS) -> dict[str, Section]:
    """``uci show CONFIG`` (or one section of it) as sections in their order; only the ``keep`` options are kept.

    A line that is neither a section line nor an option line with uci's quoting is a value that spans lines (or not
    uci's output at all): the whole answer is refused, so such a value can never forge a line of its own."""
    sections: dict[str, Section] = {}
    for line in text.splitlines():
        if not line:
            continue
        m = _SECTION_LINE_RE.fullmatch(line)
        if m:
            if m.group(1) == config:
                sections[m.group(2)] = Section(m.group(2), m.group(3))
            continue
        m = _OPTION_LINE_RE.fullmatch(line)
        if not m:
            raise ValueError("not uci show output")
        value = _unquote(m.group(4))
        if value is None:
            raise ValueError("a value spans lines")
        if m.group(1) != config or m.group(3) not in keep:
            continue
        section = sections.get(m.group(2))
        if section is not None:
            section.options[m.group(3)] = value
    return sections


def parse_leases(text: str) -> list[tuple[str, str, str]]:
    """``cat /tmp/dhcp.leases``: (mac lower case, ip, hostname or '') per line."""
    leases = []
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 4 or not _MAC_RE.fullmatch(parts[1]):
            raise ValueError("not a lease line")
        ipaddress.ip_address(parts[2])          # ValueError: not a lease line
        leases.append((parts[1].lower(), parts[2], "" if parts[3] == "*" else parts[3]))
    return leases


def parse_assoclist(text: str) -> int:
    """``iwinfo IFNAME assoclist``: one station per line that starts with its MAC; other lines are indented."""
    count = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        if _MAC_RE.fullmatch(line[:17]) and (len(line) == 17 or line[17] == " "):
            count += 1
        elif not line[0].isspace():
            raise ValueError("not an assoclist")
    return count


def _json(text: str) -> Any:
    if len(text) > 1_000_000:
        raise ValueError("too large")
    return json.loads(text)


def wireless_ifnames(text: str) -> dict[str, Any]:
    """``network.wireless status``: {"section": {name: ifname}, "pair": {(radio, ssid): ifname or None}}.

    A (radio, ssid) pair two interfaces share maps to None (ambiguous). The key is never read."""
    data = _json(text)
    if not isinstance(data, Mapping):
        raise ValueError("not an object")
    by_section: dict[str, str] = {}
    by_pair: dict[tuple[str, str], str | None] = {}
    for radio, body in data.items():
        if not isinstance(body, Mapping) or not isinstance(body.get("interfaces", []), list):
            raise ValueError("not wireless status")
        for iface in body.get("interfaces", []):
            if not isinstance(iface, Mapping):
                raise ValueError("not wireless status")
            cfg = iface.get("config")
            ifname, section = iface.get("ifname"), iface.get("section")
            name = cfg.get("ssid") if isinstance(cfg, Mapping) else None
            if not (isinstance(ifname, str) and IDENT_RE.fullmatch(ifname)):
                continue
            if isinstance(section, str):
                by_section[section] = ifname
            if isinstance(name, str) and name:
                pair = (str(radio), name)
                by_pair[pair] = None if pair in by_pair else ifname
    return {"section": by_section, "pair": by_pair}


def interface_state(text: str) -> dict[str, dict[str, Any]]:
    """``network.interface dump``: interface -> {up, l3_device, nets (IPv4), nets6 (IPv6, for the controller only)}."""
    data = _json(text)
    if not isinstance(data, Mapping) or not isinstance(data.get("interface"), list) or not data["interface"]:
        raise ValueError("not an interface dump")
    out: dict[str, dict[str, Any]] = {}
    for entry in data["interface"]:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("interface"), str):
            raise ValueError("not an interface dump")
        nets: list[Any] = []
        nets6: list[Any] = []
        for key, family, bucket in (("ipv4-address", ipaddress.IPv4Interface, nets),
                                    ("ipv6-address", ipaddress.IPv6Interface, nets6)):
            addrs = entry.get(key) or []
            if not isinstance(addrs, list):
                raise ValueError("not an interface dump")
            for addr in addrs:
                if not isinstance(addr, Mapping):
                    continue
                a, m = addr.get("address"), addr.get("mask")
                if not isinstance(a, str) or isinstance(m, bool) or not isinstance(m, int) or "%" in a:
                    continue
                try:
                    net = ipaddress.ip_interface(f"{a}/{m}")
                except ValueError:
                    continue
                if isinstance(net, family):
                    bucket.append(net)
        assigns = entry.get("ipv6-prefix-assignment") or []
        if not isinstance(assigns, list):
            raise ValueError("not an interface dump")
        for assign in assigns:
            # the prefix the router hands out on this interface (where a ULA client sits); route_guard reads it too
            if isinstance(assign, Mapping) and isinstance(assign.get("address"), str) \
                    and isinstance(assign.get("mask"), int) and not isinstance(assign.get("mask"), bool):
                try:
                    net = ipaddress.ip_interface(f"{assign['address']}/{assign['mask']}")
                except ValueError:
                    continue
                if isinstance(net, ipaddress.IPv6Interface):
                    nets6.append(net)
        l3 = entry.get("l3_device")
        out[entry["interface"]] = {"up": entry.get("up") is True, "l3_device": l3 if isinstance(l3, str) else None,
                                   "nets": nets, "nets6": nets6}
    return out


# ---- the facts ---------------------------------------------------------------------------------------------------

#: Newton's own reasons, by read; the router's words never reach a line.
REASONS = {
    "network": "Newton could not read the network config",
    "wireless": "Newton could not read the Wi-Fi config",
    "dhcp": "Newton could not read the DHCP config",
    "firewall": "Newton could not read the firewall config",
    "interfaces": "Newton could not read the interface state",
    "wireless_status": "Newton could not read the Wi-Fi status",
    "leases": "Newton could not read the DHCP leases",
    "touched": "Newton could not read the section",
}


@dataclass
class Reads:
    """The parsed reads; a field is None when its read failed, ``why[read name]`` holds Newton's reason."""

    configs: dict[str, dict[str, Section] | None]
    interfaces: dict[str, dict[str, Any]] | None = None
    ifnames: dict[str, Any] | None = None
    connected: dict[str, int | None] = field(default_factory=dict)
    leases: list[tuple[str, str, str]] | None = None
    why: dict[str, str] = field(default_factory=dict)

    def config(self, name: str) -> dict[str, Section] | None:
        return self.configs.get(name)

    def failed(self) -> bool:
        return (any(self.configs.get(c) is None for c in TRACED_CONFIGS) or self.interfaces is None
                or self.ifnames is None or self.leases is None or any(v is None for v in self.connected.values()))


def parse_reads(raw: Mapping[str, str | None], assoclists: Mapping[str, str | None] | None = None,
                why: Mapping[str, str] | None = None) -> Reads:
    """Parse every read; a None answer or one that does not parse is a failed read (never an exception).

    ``raw`` keys: the configs, "interfaces", "wireless_status", "leases". ``assoclists``: ifname -> answer.
    ``why``: Newton's reason for a read it did not make (for example the access mode cannot)."""
    reasons = dict(why or {})

    def attempt(name: str, fn: Callable[..., Any], *args: Any) -> Any:
        text = raw.get(name)
        if not isinstance(text, str):
            reasons.setdefault(name, REASONS[name])
            return None
        try:
            return fn(text, *args)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            reasons[name] = REASONS[name]
            return None

    configs = {c: attempt(c, parse_uci_show, c) for c in TRACED_CONFIGS}
    connected: dict[str, int | None] = {}
    for ifname, text in (assoclists or {}).items():
        try:
            connected[ifname] = parse_assoclist(text) if isinstance(text, str) else None
        except ValueError:
            connected[ifname] = None
    return Reads(configs=configs, interfaces=attempt("interfaces", interface_state),
                 ifnames=attempt("wireless_status", wireless_ifnames), connected=connected,
                 leases=attempt("leases", parse_leases), why=reasons)


@dataclass
class Touched:
    """One touched section: its config, real name, type, whether the batch creates it, the staged option values
    (None = deleted) and the committed section read by its own name (None when the read failed or it is new)."""

    config: str
    section: str
    type: str | None
    is_new: bool = False
    staged: dict[str, Any] = field(default_factory=dict)
    committed: Section | None = None
    after_unknown: set[str] = field(default_factory=set)   # options whose value after the change Newton cannot tell
    deleted: bool = False                                  # the change deletes the whole section

    def staged_items(self, option: str) -> list[str] | None:
        if option not in self.staged:
            return None
        value = self.staged[option]
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value if v]
        return [v for v in str(value).split() if v]


# ---- the rules -------------------------------------------------------------------------------------------------

class _Block:
    def __init__(self, reads: Reads) -> None:
        self.reads = reads
        self.lines: list[str] = []
        self.incomplete = reads.failed()
        self.ifaces: set[str] = set()          # interfaces the change reaches
        self.reach_unknown = False             # a touched section's dependents could not be read

    def add(self, text: str) -> None:
        self.lines.append(_line(text))

    def each(self, items: list[Any], indent: str, what: str, fn: Callable[[Any], None],
             reach: bool = False) -> None:
        """``fn`` for the first NAME_CAP items, then an "and N more" line; ``reach``: the items left out may lead to
        interfaces the change reaches, so Newton's own connection can no longer be called "not on"."""
        for item in items[:NAME_CAP]:
            fn(item)
        if len(items) > NAME_CAP:
            self.add(f"{indent}and {len(items) - NAME_CAP} more {what}")
            if reach:
                self.reach_unknown = True

    def unknown(self, what: str, read: str) -> str:
        self.incomplete = True
        return f"{what}: unknown ({self.reads.why.get(read, REASONS.get(read, 'Newton could not read it'))})"

    # rule 1: an interface and what hangs off it
    def interface(self, iface: str, indent: str, zones: bool = True) -> None:
        self.ifaces.add(iface)
        state = (self.reads.interfaces or {}).get(iface)
        if self.reads.interfaces is None:
            self.add(indent + self.unknown(f"interface {_id(iface)}", "interfaces"))
        elif state is None:
            self.add(f"{indent}interface {_id(iface)}: not up (no runtime state)")
        else:
            addrs = _capped([str(n) for n in state["nets"]]) or "no IPv4 address"
            dev = state["l3_device"]
            dev_text = f" (device {_id(dev)})" if dev else ""
            self.add(f"{indent}interface {_id(iface)}{dev_text}: {'up' if state['up'] else 'down'}, {addrs}")
        sub = indent + "  "
        if zones:
            self.zones_of(iface, sub)
        self.wifi_on(iface, sub)
        self.pool_and_devices(iface, state, sub)
        net = self.reads.config("network")
        if net is None:
            self.add(sub + self.unknown("static routes over it", "network"))
        else:
            routes = [s for s in net.values() if s.type in ("route", "route6") and s.get("interface") == iface]
            if routes:
                self.add(f"{sub}static routes over it: {len(routes)}")

    def zones_of(self, iface: str, indent: str) -> None:
        fw = self.reads.config("firewall")
        if fw is None:
            self.add(indent + self.unknown("firewall zones", "firewall"))
            return
        zones = [z.get("name") for z in fw.values() if z.type == "zone" and iface in z.items("network")]
        self.each(zones, indent, "zones", lambda z: self.zone_counts(z, indent))

    def zone_counts(self, zname: str, indent: str) -> None:
        fw = self.reads.config("firewall")
        if fw is None:
            self.add(indent + self.unknown(f"firewall zone {_id(zname)}", "firewall"))
            return
        if not zname:
            self.incomplete = True
            self.add(f"{indent}firewall zone {UNREADABLE}: counts unknown (the zone has no name)")
            return

        def count(kind: str) -> int:
            return sum(1 for s in fw.values() if s.type == kind
                       and (zname in (s.get("src"), s.get("dest")) or "*" in (s.get("src"), s.get("dest"))))
        self.add(f"{indent}firewall zone {_id(zname)}: {count('forwarding')} forwardings, {count('rule')} rules, "
                 f"{count('redirect')} port forwards")

    def wifi_on(self, iface: str, indent: str) -> None:
        wl = self.reads.config("wireless")
        if wl is None:
            self.add(indent + self.unknown(f"Wi-Fi networks on {_id(iface)}", "wireless"))
            return
        nets = [s for s in wl.values() if s.type == "wifi-iface" and iface in s.items("network")
                and s.get("disabled") != "1"]
        if nets:
            self.add(f"{indent}Wi-Fi networks on {_id(iface)}: " + _capped([self.ssid_text(s) for s in nets], "; "))

    def ssid_text(self, s: Section) -> str:
        return f"{_q(s.get('ssid'))} ({_id(s.get('device'))}), {self.connected(s)}"

    def connected(self, s: Section) -> str:
        if self.reads.ifnames is None:
            self.incomplete = True
            return "connected now: " + self.reads.why.get("wireless_status", "unknown")
        ifname = self.reads.ifnames["section"].get(s.name) or self.reads.ifnames["pair"].get(
            (s.get("device"), s.get("ssid")))
        count = self.reads.connected.get(ifname) if ifname else None
        if count is None:
            self.incomplete = True
            return "connected now: unknown"
        return f"{count} connected now"

    def pool_and_devices(self, iface: str, state: Mapping[str, Any] | None, indent: str) -> None:
        dhcp = self.reads.config("dhcp")
        if dhcp is None:
            self.add(indent + self.unknown("DHCP pool", "dhcp"))
        else:
            pools = [s for s in dhcp.values() if s.type == "dhcp" and s.get("interface") == iface]
            self.each(pools, indent, "DHCP pools", lambda pool: self.add(
                f"{indent}DHCP pool {_id(pool.name)}" + (": off" if pool.get("ignore") == "1" else "")))
        if self.reads.leases is None:
            self.add(indent + self.unknown("devices", "leases") + "; the list above may be incomplete")
            return
        if self.reads.interfaces is None:
            self.add(indent + self.unknown("devices", "interfaces"))
            return
        if state is None or not state["nets"]:
            self.incomplete = True
            self.add(f"{indent}devices: unknown (no address on {_id(iface)} to match leases against)")
            return
        hits = [(mac, host) for mac, ip, host in self.reads.leases
                if any(ipaddress.ip_address(ip) in n.network for n in state["nets"])]
        names = [_q(host) if host else _id(mac) for mac, host in hits]
        self.add(f"{indent}devices with a lease: {len(hits)}" + (f" ({_capped(names)})" if hits else ""))

    def interfaces_on_device(self, devnames: Iterable[str], indent: str) -> list[str]:
        net = self.reads.config("network")
        if net is None:
            self.reach_unknown = True
            self.add(indent + self.unknown("the interfaces on it", "network"))
            return []
        wanted = {d for d in devnames if d}
        return [s.name for s in net.values() if s.type == "interface" and s.get("device") in wanted]

    def trace_device(self, devname: str, indent: str) -> None:
        """Every interface on a device, on its VLAN devices (``br-lan.30``) and on the bridges that hold it."""
        net = self.reads.config("network")
        names = {devname}
        if net is not None:
            bridges = [s.get("name") for s in net.values() if s.type == "device" and s.get("name")
                       and devname in [p.split(":")[0] for p in s.items("ports")]]
            self.each(bridges, indent, "bridges", lambda br: self.add(f"{indent}a port of the bridge {_id(br)}"))
            for base in [devname] + bridges:
                names.add(base)
                names |= {s.get("device") for s in net.values() if s.type == "interface"
                          and s.get("device").startswith(base + ".")}
        ifaces = self.interfaces_on_device(sorted(names), indent)
        self.ifaces |= set(ifaces)
        self.each(ifaces, indent, "interfaces", lambda i: self.interface(i, indent))

    def switch_vlan(self, sec: Section, t: Touched | None, indent: str) -> None:
        vid = sec.get("vid") or sec.get("vlan")
        now, after = _ports(sec, t)
        self.add(f"{indent}switch VLAN {_id(vid)} on {_id(sec.get('device'))}")
        self.add(f"{indent}  ports now: {now}; after the change: {after}")
        net = self.reads.config("network")
        if net is None:
            self.reach_unknown = True
            self.add(indent + "  " + self.unknown("the interfaces on it", "network"))
            return
        if not re.fullmatch(r"[0-9]{1,4}", vid):
            self.reach_unknown = True
            self.add(f"{indent}  the interfaces on it: unknown (the VLAN has no readable id)")
            self.incomplete = True
            return
        pat = re.compile(r"eth[0-9]+\." + vid)
        devs = {s.get("device") for s in net.values() if s.type == "interface" and pat.fullmatch(s.get("device"))}
        devs |= {p.split(":")[0] for s in net.values() if s.type == "device"
                 for p in s.items("ports") if pat.fullmatch(p.split(":")[0])}
        self.each(sorted(devs), indent + "  ", "devices", lambda d: self.trace_device(d, indent + "  "), reach=True)


def _ports(section: Section | None, t: Touched | None, option: str = "ports") -> tuple[str, str]:
    now = (_capped([_port(p) for p in section.items(option)], " ") or "none") if section else "unknown"
    after_items = t.staged_items(option) if t is not None else None
    if t is not None and t.deleted:
        return now, "deleted with the section"
    if t is not None and option in t.after_unknown:
        return now, "unknown"
    after = "unchanged" if after_items is None else (_capped([_port(p) for p in after_items], " ") or "none")
    return now, after


def touched_groups(diff: str, section_facts: Mapping[tuple[str, str], tuple[str | None, str | None]] | None
                   ) -> list[policy.SectionGroup]:
    """The staged diff's sections, grouped the way the policy groups them (a renamed section under its old name)."""
    changes = [c for c in (policy.parse_diff_line(line) for line in diff.splitlines()) if c is not None and c.parsed]
    return list(policy._groups(changes, section_facts).values())


def make_touched(group: policy.SectionGroup, committed: Section | None, is_new: bool | None = None) -> Touched:
    """One group as a Touched. Only KEPT_OPTIONS are kept (never a key). A list change (``+=``, ``-=``) is applied
    over the committed list; over a section Newton could not read, its "after" is unknown. ``is_new`` overrides the
    diff's reading: a ``config.name=type`` line also re-states the type of a section the router already holds."""
    new = group.is_new if is_new is None else is_new
    staged: dict[str, Any] = {}
    after_unknown: set[str] = set()
    for change in group.changes:
        opt = change.option
        if opt is not None and change.op == "@":
            # an option renamed: its old name and its new one no longer hold what they held
            for name in (opt, change.value):
                if name in KEPT_OPTIONS:
                    staged.pop(name, None)
                    after_unknown.add(name)
            continue
        if opt is None or opt not in KEPT_OPTIONS:
            continue
        if change.op == "" and change.value is None:
            # the policy's stand-in for a value it cannot read (the target of a rename): unknown, never deleted
            staged.pop(opt, None)
            after_unknown.add(opt)
        elif change.op == "":
            staged[opt] = change.value
            after_unknown.discard(opt)
        elif change.op == "-" and change.value is None:
            staged[opt] = None
            after_unknown.discard(opt)
        elif change.op in ("+", "-") and opt not in after_unknown:
            if opt in staged:
                base = [v for v in (staged[opt] if isinstance(staged[opt], list) else str(staged[opt] or "").split())]
            elif new:
                base = []
            elif committed is not None:
                base = committed.items(opt)
            else:
                after_unknown.add(opt)
                continue
            staged[opt] = base + [change.value] if change.op == "+" else [v for v in base if v != change.value]
    return Touched(group.config, group.section, group.resolved_type(), is_new=new, staged=staged,
                   committed=committed, after_unknown=after_unknown, deleted=group.deleted)


def trace(touched: list[Touched], reads: Reads, read_at: str, controller: str | None = None) -> list[str]:
    """The block's lines; never raises. ``read_at`` is the HH:MM of the reads; ``controller`` Newton's own address
    as the router sees it (route_guard.controller_from_hello), or None when unknown."""
    try:
        return _trace(touched, reads, read_at, controller)
    except Exception:  # noqa: BLE001 - design section 4: the blast radius never blocks a plan
        return [TRACE_FAILED]


def _trace(touched: list[Touched], reads: Reads, read_at: str, controller: str | None) -> list[str]:
    traced = [t for t in touched if t.config in TRACED_CONFIGS]
    if not traced:
        return ["What depends on this change: nothing Newton tracks (only network, Wi-Fi, DHCP and firewall "
                "sections are traced)."]
    b = _Block(reads)
    for t in traced[:SECTION_CAP]:
        _one(b, t)
    if len(b.lines) > BLOCK_CAP:
        dropped = len(b.lines) - BLOCK_CAP
        b.lines = b.lines[:BLOCK_CAP] + [f"  and {dropped} more lines not shown"]
        b.incomplete = True
    if len(traced) > SECTION_CAP:
        b.add(f"  and {len(traced) - SECTION_CAP} more sections not traced")
        b.incomplete = b.reach_unknown = True
    if controller is None:
        b.incomplete = True
    b.add("  " + _controller_line(controller, b, reads))
    when = read_at if _TIME_RE.fullmatch(read_at or "") else "an unknown time"
    header = (f"What depends on this change (read from the router at {when}; names in quotes are the router's)"
              + ("; the list below may be incomplete:" if b.incomplete else ":"))
    return [header] + b.lines


def _one(b: _Block, t: Touched) -> None:
    reads = b.reads
    sec = t.committed
    typ = t.type or (sec.type if sec else None)
    head = f"  {_bare(t.config)}.{_bare(t.section)}"
    if t.is_new:
        joins = (t.staged_items("network") or []) + (t.staged_items("interface") or [])
        dev = (t.staged_items("device") or [""])[0]
        b.add(f"{head}: new {_id(typ or 'section')}: nothing depends on it yet"
              + (f"; it joins {_capped([_id(j) for j in joins])}" if joins else "")
              + (f"; on the device {_id(dev)}" if dev else ""))
        b.ifaces |= set(joins)
        b.each(joins, "    ", "interfaces", lambda j: b.interface(j, "    "))
        if dev and t.config == "network" and typ in ("bridge-vlan", "interface", "device"):
            if typ == "bridge-vlan":
                b.add(f"    a new VLAN on {_id(dev)} can change how the bridge forwards every port")
            b.trace_device(dev, "    ")
        return
    if sec is None and not (typ == "interface" and t.config == "network"):
        b.reach_unknown = True
        b.add(f"{head}: " + b.unknown(f"the {_id(typ or 'section')} itself", "touched"))
        return
    if t.config == "network" and typ == "interface":
        b.add(f"{head}: interface {_id(t.section)}")
        b.interface(t.section, "    ")
    elif t.config == "network" and typ == "device":
        name = sec.get("name")
        b.add(f"{head}: {_id(sec.get('type') or 'device')} device {_id(name)}")
        if "ports" in sec.options or "ports" in t.staged:
            now, after = _ports(sec, t)
            b.add(f"    ports now: {now}; after the change: {after}")
        if not name:
            b.reach_unknown = True
            b.add("    " + b.unknown("what uses it (the device has no name)", "touched"))
            return
        b.trace_device(name, "    ")
    elif t.config == "network" and typ == "bridge-vlan":
        dev, vid = sec.get("device"), sec.get("vlan")
        now, after = _ports(sec, t)
        b.add(f"{head}: VLAN {_id(vid)} on {_id(dev)}")
        b.add(f"    ports now: {now}; after the change: {after}")
        if not (dev and vid):
            b.reach_unknown = True
        ifaces = b.interfaces_on_device([f"{dev}.{vid}"] if dev and vid else [], "    ")
        b.ifaces |= set(ifaces)
        b.each(ifaces, "    ", "interfaces", lambda i: b.interface(i, "    "))
    elif t.config == "network" and typ == "switch_vlan":
        b.add(f"{head}: a switch VLAN")
        b.switch_vlan(sec, t, "    ")
    elif t.config == "network" and typ in ("switch", "switch_port"):
        sw = sec.get("name") if typ == "switch" else sec.get("device")
        b.add(f"{head}: the switch {_id(sw)}" + (f", port {_id(sec.get('port'))}" if typ == "switch_port" else ""))
        net = reads.config("network")
        if net is None:
            b.reach_unknown = True
            b.add("    " + b.unknown("its VLANs", "network"))
            return
        vlans = [s for s in net.values() if s.type == "switch_vlan" and s.get("device") == sw]
        b.each(vlans, "    ", "switch VLANs", lambda v: b.switch_vlan(v, None, "    "), reach=True)
    elif t.config == "firewall" and typ == "zone":
        zname = sec.get("name")
        b.add(f"{head}: firewall zone {_id(zname)}")
        b.zone_counts(zname, "    ")
        b.ifaces |= set(sec.items("network"))
        b.each(sec.items("network"), "    ", "interfaces", lambda i: b.interface(i, "    ", zones=False))
    elif t.config == "wireless" and typ == "wifi-device":
        b.add(f"{head}: the radio {_id(t.section)}")
        wl = reads.config("wireless")
        if wl is None:
            b.reach_unknown = True
            b.add("    " + b.unknown("Wi-Fi networks on this radio", "wireless"))
            return
        mine = [s for s in wl.values() if s.type == "wifi-iface" and s.get("device") == t.section
                and s.get("disabled") != "1"]
        for s in mine:
            b.ifaces |= set(s.items("network"))
        if not mine:
            b.add("    Wi-Fi networks on this radio: none enabled")
            return
        b.add("    Wi-Fi networks on this radio: " + _capped(
            [f"{_q(s.get('ssid'))} (network {_capped([_id(n) for n in s.items('network')]) or 'none'}), "
             f"{b.connected(s)}" for s in mine], "; "))
        _other_radios(b, wl, t.section, {s.get("ssid") for s in mine})
    elif t.config == "wireless" and typ == "wifi-iface":
        b.add(f"{head}: the Wi-Fi network {_q(sec.get('ssid'))} on {_id(sec.get('device'))} "
              f"(network {_capped([_id(n) for n in sec.items('network')]) or 'none'}), {b.connected(sec)}")
        b.ifaces |= set(sec.items("network"))
        wl = reads.config("wireless")
        if wl is not None:
            _other_radios(b, wl, sec.get("device"), {sec.get("ssid")})
    elif t.config == "dhcp" and typ == "dhcp":
        iface = sec.get("interface")
        b.add(f"{head}: the DHCP pool for {_id(iface)}")
        b.ifaces.add(iface)
        b.pool_and_devices(iface, (reads.interfaces or {}).get(iface), "    ")
    elif t.config == "dhcp" and typ == "host":
        macs = [m.lower() for m in sec.items("mac")]
        active = None if reads.leases is None else any(m in macs for m, _i, _h in reads.leases)
        if active is None:
            b.incomplete = True
        state = "unknown" if active is None else ("active" if active else "not active")
        who = _q(sec.get("name")) if sec.get("name") else (_capped([_id(m) for m in macs]) or UNREADABLE)
        b.add(f"{head}: the static lease {who}; a lease for it now: {state}")
    else:
        b.reach_unknown = True
        b.add(f"{head}: {_id(typ or 'section')} (not traced)")


def _other_radios(b: _Block, wl: Mapping[str, Section], radio: str, ssids: set[str]) -> None:
    ssids = {s for s in ssids if s}
    others = sorted({s.get("device") for s in wl.values() if s.type == "wifi-iface" and s.get("device") != radio
                     and s.get("disabled") != "1" and s.get("ssid") in ssids})
    b.each(others, "    ", "radios", lambda o: b.add(
        f"    other radios carry the same name: {_id(o)} (devices may move there; Newton cannot tell)"))


def _controller_line(controller: str | None, b: _Block, reads: Reads) -> str:
    unknown = "Newton's own connection: unknown (Newton could not tell which interface it reaches the router over)"
    if controller is None or reads.interfaces is None:
        return unknown
    try:
        addr = ipaddress.ip_address(controller)
    except ValueError:
        return unknown
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    best: tuple[int, str] | None = None
    for iface, state in reads.interfaces.items():
        if not state["up"]:
            continue
        for net in state["nets"] + state["nets6"]:
            if addr.version == net.version and addr in net.network and (best is None or net.network.prefixlen > best[0]):
                best = (net.network.prefixlen, iface)
    if best is None:
        b.incomplete = True
        return "Newton's own connection: not on any interface the router reports (it may come through a route)"
    iface = best[1]
    over = f"Newton reaches the router over {_id(iface)}"
    if iface in b.ifaces:
        return f"Newton's own connection: ON an interface this change reaches ({over})."
    if b.reach_unknown or b.incomplete:
        return f"Newton's own connection: unknown whether this change reaches it ({over}; Newton could not trace or list all of what it reaches)."
    return f"Newton's own connection: not on an interface this change reaches ({over})."
