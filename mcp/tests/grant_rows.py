"""Every ordinary change an easy grant covers, and what the router says about it.

Not a test module.  Each row is one batch a grant covers today, with the
``section`` lines the router really prints for it, as ``newton_plan_change``
stores them.  ``device/openwrt/newton-router/tests/test_grant_rows.py`` runs
the router's seal over ``ops`` and fails when a line here is not what the
router prints.

``ops`` are the operations of the router tests' ``Scenario``; a new section is
``("newsec", config, (type, {options}), name)``.  ``committed`` below is the
config the router holds before the change.
"""

from __future__ import annotations

from typing import Any, NamedTuple

#: config -> [(type, name or None for anonymous, options)]
COMMITTED: dict[str, list[tuple[str, str | None, dict[str, str]]]] = {
    "dhcp": [
        ("dnsmasq", None, {"domainneeded": "1"}),
        ("host", None, {"name": "pc", "ip": "192.0.2.5"}),
        ("domain", None, {"name": "files.example.test", "ip": "192.0.2.6"}),
        ("dhcp", "lan", {"interface": "lan"}),
    ],
    "system": [("system", None, {"hostname": "OpenWrt"}), ("timeserver", "ntp", {})],
    "wireless": [("wifi-iface", None, {"ssid": "newton-test", "key": "invented-key-1"})],
}

#: the leash of a change the router has nothing against, by profile
LEASHES: dict[str, list[str]] = {"lab": [], "prod": ["profile-prod -"]}


class Fault(NamedTuple):
    """A change a grant must not cover: it turns an existing section into another kind."""

    name: str
    batch: str
    ops: list[tuple[Any, ...]]
    sections: list[str]
    sections_was: list[str]
    leash: list[str]


#: the two faults, as the router reports them on a lab device
FAULTS: list[Fault] = [
    Fault("dnsmasq-made-a-domain", "set dhcp.@dnsmasq[0]=domain",
          [("retype", "dhcp", "@dnsmasq[0]", "domain")],
          ["dhcp @dnsmasq[0] dnsmasq -"], ["dhcp @dnsmasq[0] dnsmasq"],
          ["section-unidentified dhcp.@dnsmasq[0]"]),
    Fault("pool-made-a-reservation", "set dhcp.lan=host",
          [("retype", "dhcp", "lan", "host")],
          ["dhcp lan host -"], ["dhcp lan dhcp"], []),
]


class Row(NamedTuple):
    name: str
    grant_class: str
    batch: str
    ops: list[tuple[Any, ...]]
    sections: list[str]


_HOST_OPTIONS = {
    "name": "nas",
    "mac": "02:00:00:00:00:01",
    "ip": "192.0.2.20",
    "hostname": "nas",
    "dns": "1",
    "leasetime": "12h",
    "tag": "lab",
}
_DNSMASQ_OPTIONS = {
    "server": "192.0.2.53",
    "address": "192.0.2.54",
    "local": "lan.example.test",
    "domain": "example.test",
}


def _new(config: str, section_type: str, name: str, options: dict[str, str]) -> tuple[Any, ...]:
    return ("newsec", config, (section_type, dict(options)), name)


def _rows() -> list[Row]:
    rows: list[Row] = []

    def add(name: str, grant_class: str, lines: list[str], ops: list[tuple[Any, ...]], sections: list[str]) -> None:
        rows.append(Row(name, grant_class, "\n".join(lines), ops, sections))

    # ---- dhcp-reservations ----
    add("host-new-alone", "dhcp-reservations", ["set dhcp.nas=host"],
        [_new("dhcp", "host", "nas", {})], ["dhcp nas host -"])
    for option, value in _HOST_OPTIONS.items():
        shown = value if option == "name" else "-"
        add(f"host-new-{option}", "dhcp-reservations",
            ["set dhcp.nas=host", f"set dhcp.nas.{option}='{value}'"],
            [_new("dhcp", "host", "nas", {option: value})], [f"dhcp nas host {shown}"])
    # an `add` line: uci names the new section by its cfg id
    add("host-add-alone", "dhcp-reservations", ["add dhcp host"],
        [_new("dhcp", "host", "cfg0a1b2c", {})], ["dhcp cfg0a1b2c host -"])
    add("host-add-options", "dhcp-reservations",
        ["add dhcp host"] + [f"set dhcp.@host[-1].{o}='{v}'" for o, v in _HOST_OPTIONS.items()],
        [_new("dhcp", "host", "cfg0a1b2c", _HOST_OPTIONS)], ["dhcp cfg0a1b2c host nas"])
    add("host-existing", "dhcp-reservations", ["set dhcp.@host[0].ip='192.0.2.9'"],
        [("set", "dhcp", "@host[0]", "ip", "192.0.2.9")], ["dhcp @host[0] host pc"])

    # ---- dns ----
    for option, value in _DNSMASQ_OPTIONS.items():
        for verb, line, kind in (
            ("set", f"set dhcp.@dnsmasq[0].{option}='{value}'", "set"),
            ("add-list", f"add_list dhcp.@dnsmasq[0].{option}='{value}'", "addlist"),
            ("plus", f"set dhcp.@dnsmasq[0].{option}+='{value}'", "addlist"),
        ):
            add(f"dnsmasq-{option}-{verb}", "dns", [line],
                [(kind, "dhcp", "@dnsmasq[0]", option, value)], ["dhcp @dnsmasq[0] dnsmasq -"])
    record = {"name": "nas.example.test", "ip": "192.0.2.20"}
    sets = [f"set dhcp.nas.{o}='{v}'" for o, v in record.items()]
    add("domain-new", "dns", ["set dhcp.nas=domain", *sets],
        [_new("dhcp", "domain", "nas", record)], ["dhcp nas domain nas.example.test"])
    add("domain-add", "dns", ["add dhcp domain", *(f"set dhcp.@domain[-1].{o}='{v}'" for o, v in record.items())],
        [_new("dhcp", "domain", "cfg0d4e5f", record)], ["dhcp cfg0d4e5f domain nas.example.test"])
    add("domain-existing-ip", "dns", ["set dhcp.@domain[0].ip='192.0.2.7'"],
        [("set", "dhcp", "@domain[0]", "ip", "192.0.2.7")], ["dhcp @domain[0] domain files.example.test"])
    add("domain-existing-name", "dns", ["set dhcp.@domain[0].name='box.example.test'"],
        [("set", "dhcp", "@domain[0]", "name", "box.example.test")], ["dhcp @domain[0] domain box.example.test"])

    # ---- hostname ----
    add("hostname", "hostname", ["set system.@system[0].hostname='R2'"],
        [("set", "system", "@system[0]", "hostname", "R2")], ["system @system[0] system -"])
    add("hostname-any-section", "hostname", ["set system.ntp.hostname='R2'"],
        [("set", "system", "ntp", "hostname", "R2")], ["system ntp timeserver -"])

    # ---- wifi-name-key ----
    for option, value in (("ssid", "home2"), ("key", "invented-key-2")):
        add(f"wifi-{option}", "wifi-name-key", [f"set wireless.@wifi-iface[0].{option}='{value}'"],
            [("set", "wireless", "@wifi-iface[0]", option, value)], ["wireless @wifi-iface[0] wifi-iface -"])
    return rows


ROWS: list[Row] = _rows()


def diff_of(row: Row) -> str:
    """The ``uci changes`` lines of a row, as the router prints them after the plan."""
    lines: list[str] = []
    for op in row.ops:
        if op[0] == "newsec":
            _, config, (section_type, options), name = op
            lines.append(f"{config}.{name}={section_type}")
            lines.extend(f"{config}.{name}.{option}='{value}'" for option, value in options.items())
        else:
            kind, config, section, option, value = op
            sign = "+" if kind == "addlist" else ""
            lines.append(f"{config}.{section}.{option}{sign}='{value}'")
    return "\n".join(lines)
