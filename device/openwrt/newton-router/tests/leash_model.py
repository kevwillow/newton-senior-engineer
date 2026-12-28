#!/usr/bin/env python3
"""test-side uci simulator and an independent model of design 5.2; copied from a reference check.

A scenario is a committed config (dict of configs -> list of Sec) and a list of operations; the simulator produces
  (a) the router's staged list (`uci changes` with the rename and reorder marks), (b) the staged and committed `uci show` views of the touched sections, (c) the expected set of leash
codes computed by the model from the STRUCTURED data (not from the text).

Two ways uci can name an existing anonymous section in that list are simulated:
  mode "index": `@zone[1]` (the committed index; the staged lookup of that token then follows the STAGED indexes, as real uci would)
  mode "id":    `cfg03dc81` (the internal id); `uci show` prints `@zone[1]` for it
"""
import copy
import re

KNOWN = {"dhcp", "dropbear", "firewall", "luci", "network", "rpcd", "system", "uhttpd", "upnpd", "wireless", "https-dns-proxy", "newton_wanhealth"}
MGMT_CONFIGS = {"dropbear", "rpcd", "uhttpd"}
OFF = {"0", "off", "false", "no", "disabled"}

_uid = [0]


def switched_on(value):
    """fw4's reading of a switch: not set, or one of four words. A list is not a switch."""
    return value is None or (not isinstance(value, list) and str(value) in ("1", "on", "true", "yes"))


def lets_in(value):
    """fw4 takes any beginning of a word and leaves a section with an unknown one out."""
    return str(value).upper() not in ("DROP", "REJECT")


def devices(sec):
    return as_list(sec.opts.get("device")) + as_list(sec.opts.get("ifname"))


def only_basics(protos, ports):
    """Ping, or DNS and DHCP: fw4 looks at the ports only when the protocol is tcp or udp."""
    if protos and set(protos) <= {"icmp", "icmpv6", "ipv6-icmp"}:
        return True
    return set(protos) <= {"tcp", "udp", "tcpudp"} and bool(ports) and set(ports) <= {"53", "67", "68", "547", "546", "67-68", "546-547"}


class Sec:
    def __init__(self, typ, _name=None, **opts):
        self.type = typ
        self.name = _name         # section name; None for anonymous (an option called `name` goes in opts)
        self.opts = dict(opts)
        self.uid = None

    def copy(self):
        s = Sec(self.type, self.name)
        s.opts = copy.deepcopy(self.opts)
        s.uid = self.uid
        return s


def printed_names(secs):
    """the name `uci show` prints for each section: the section name, or @type[idx] for anonymous ones"""
    counts = {}
    out = []
    for s in secs:
        if s.name:
            out.append(s.name)
        else:
            i = counts.get(s.type, 0)
            counts[s.type] = i + 1
            out.append(f"@{s.type}[{i}]")
    return out


def quote(v):
    return "'" + str(v).replace("'", "'\\''") + "'"


def show_lines(cfg, printed, sec):
    lines = [f"{cfg}.{printed}={sec.type}"]
    for k, v in sec.opts.items():
        if isinstance(v, list):
            lines.append(f"{cfg}.{printed}.{k}=" + " ".join(quote(x) for x in v))
        else:
            lines.append(f"{cfg}.{printed}.{k}={quote(v)}")
    return lines


def as_list(v):
    if v is None:
        return []
    if isinstance(v, list):
        return list(v)
    return str(v).split()


def slash_exempt(v):
    v = str(v)
    if "/" not in v:
        return True
    if re.fullmatch(r"[0-9A-Fa-f.:]+/[0-9]{1,3}", v):
        return True
    if re.match(r"https?://", v):
        return True
    if re.fullmatch(r"[0-9]+/(second|minute|hour|day)", v):
        return True
    return False


class Scenario:
    def __init__(self, committed, ops, profile="lab", zones=None, mode="index"):
        self.committed = {c: [s.copy() for s in secs] for c, secs in committed.items()}
        for c, secs in self.committed.items():
            for i, s in enumerate(secs):
                s.uid = "cfg%06x" % ((hash((c, s.type, i)) & 0xFFFFFF) if False else (0x03dc81 + 0x1000 * list(self.committed).index(c) + 7 * i))
        self.ops = ops
        self.profile = profile
        self.zones = zones or {"mgmt-interface": "lan", "mgmt-zone": "lan", "wan-zone": ["wan"]}
        self.mode = mode

    # ---- token used in the staged list for a section of the COMMITTED config ----------------------------------------------
    def ctoken(self, cfg, sec):
        if sec.name:
            return sec.name
        if self.mode == "id":
            return sec.uid
        return printed_names(self.committed[cfg])[self.committed[cfg].index(sec)] if sec in self.committed[cfg] else None

    def resolve(self, cfg, ref):
        """a scenario reference (@type[idx] w.r.t. the committed config, or a name) -> committed Sec"""
        secs = self.committed.get(cfg, [])
        for s, p in zip(secs, printed_names(secs)):
            if p == ref:
                return s
        return None

    # ---- simulator --------------------------------------------------------------------------------------------------
    def build(self):
        staged = {c: [s.copy() for s in secs] for c, secs in self.committed.items()}
        changes = []
        events = []   # structured events; section identity by uid or new name
        touched = []  # (cfg, query token)

        def st_find(cfg, uid_or_name):
            for s in staged.get(cfg, []):
                if (s.uid and s.uid == uid_or_name) or (s.name and s.name == uid_or_name and not s.uid) or (s.uid is None and s.name == uid_or_name):
                    return s
            return None

        for op in self.ops:
            kind = op[0]
            if kind == "raw":
                changes.append(op[1])
                events.append(("raw", op[1]))
                continue
            cfg = op[1]
            staged.setdefault(cfg, [])
            if kind == "newsec":
                sec, name = op[2].copy(), op[3]
                sec.name = name
                sec.uid = None
                staged[cfg].append(sec)
                changes.append(f"{cfg}.{name}={sec.type}")
                for k, v in sec.opts.items():
                    if isinstance(v, list):
                        for x in v:
                            changes.append(f"{cfg}.{name}.{k}+={quote(x)}")
                    else:
                        changes.append(f"{cfg}.{name}.{k}={quote(v)}")
                events.append(("newsec", cfg, sec, name))
                touched.append((cfg, name))
                continue
            ref = op[2]
            csec = self.resolve(cfg, ref)
            assert csec is not None, (op, "reference not in the committed config")
            tok = self.ctoken(cfg, csec)
            via_new = op[-1] == "new"   # emit the line under the section's CURRENT (renamed) staged name
            ident = csec.uid if csec.uid else csec.name
            ssec = None
            for s in staged[cfg]:
                if s.uid == csec.uid and s.type == csec.type and (s.name == csec.name or s.name is None or csec.name is None or True):
                    ssec = s
                    break
            assert ssec is not None, (op, "section already gone from the staged config")
            if via_new and ssec.name:
                tok = ssec.name
            if kind == "set":
                opt, val = op[3], op[4]
                ssec.opts[opt] = val
                changes.append(f"{cfg}.{tok}.{opt}={quote(val)}")
                events.append(("set", cfg, csec, opt, val))
            elif kind == "delopt":
                opt = op[3]
                ssec.opts.pop(opt, None)
                changes.append(f"-{cfg}.{tok}.{opt}")
                events.append(("delopt", cfg, csec, opt))
            elif kind == "addlist":
                opt, val = op[3], op[4]
                cur = as_list(ssec.opts.get(opt))
                cur.append(val)
                ssec.opts[opt] = cur
                changes.append(f"{cfg}.{tok}.{opt}+={quote(val)}")
                events.append(("addlist", cfg, csec, opt, val))
            elif kind == "dellist":
                opt, val = op[3], op[4]
                cur = [x for x in as_list(ssec.opts.get(opt)) if x != val]
                if cur:
                    ssec.opts[opt] = cur
                else:
                    ssec.opts.pop(opt, None)
                changes.append(f"{cfg}.{tok}.{opt}-={quote(val)}")
                events.append(("dellist", cfg, csec, opt, val))
            elif kind == "delsec":
                staged[cfg] = [s for s in staged[cfg] if s is not ssec]
                changes.append(f"-{cfg}.{tok}")
                events.append(("delsec", cfg, csec))
            elif kind == "renamesec":
                new = op[3]
                ssec.name = new
                changes.append(f"@{cfg}.{tok}={new}")
                events.append(("renamesec", cfg, csec, new))
                touched.append((cfg, new))
            elif kind == "renameopt":
                opt, newopt = op[3], op[4]
                val = ssec.opts.pop(opt)
                ssec.opts[newopt] = val
                changes.append(f"@{cfg}.{tok}.{opt}={newopt}")
                events.append(("renameopt", cfg, csec, opt, newopt))
            elif kind == "reorder":
                changes.append(f"^{cfg}.{tok}={op[3]}")
                events.append(("reorder", cfg, csec, op[3]))
            elif kind == "retype":
                ssec.type = op[3]
                changes.append(f"{cfg}.{tok}={op[3]}")
                events.append(("retype", cfg, csec, op[3]))
            else:
                raise ValueError(kind)
            touched.append((cfg, tok))
        # views: for every touched (cfg, token) the program asks both views by that token
        staged_view, committed_view = {}, {}
        for cfg, tok in dict.fromkeys(touched):
            # committed lookup by token
            csecs = self.committed.get(cfg, [])
            cp = printed_names(csecs)
            for s, p in zip(csecs, cp):
                if self.ctoken(cfg, s) == tok:
                    committed_view[f"{cfg}.{tok}"] = show_lines(cfg, p, s)
            # staged lookup by token: id mode follows the id, index mode follows the STAGED index
            ssecs = staged.get(cfg, [])
            sp = printed_names(ssecs)
            for s, p in zip(ssecs, sp):
                if self.mode == "id":
                    hit = (s.uid == tok) or (s.name == tok and s.name)
                else:
                    hit = (p == tok) or (s.name == tok and s.name)
                if hit:
                    staged_view[f"{cfg}.{tok}"] = show_lines(cfg, p, s)
        full = {}
        for cfg in ("firewall", "network"):
            secs = self.committed.get(cfg, [])
            full[cfg] = [line for sec, printed in zip(secs, printed_names(secs)) for line in show_lines(cfg, printed, sec)]
        return dict(changes=changes, staged=staged_view, committed=committed_view, full_firewall=full["firewall"], full_network=full["network"], events=events, staged_cfg=staged)

    # ---- the model (design 5.2), written over the structured data ----------------------------------------------------
    def expected(self):
        b = self.build()
        zones = self.zones
        mgmt_if, mgmt_zone = zones["mgmt-interface"], zones["mgmt-zone"]
        wan_zones = set(zones["wan-zone"])
        codes = set()
        if self.profile == "prod":
            codes.add("profile-prod")
        staged = b["staged_cfg"]

        # group events by the committed section (or the new section name)
        groups = {}
        order = []
        for ev in b["events"]:
            if ev[0] == "raw":
                codes.add("unparsed-change")
                continue
            cfg = ev[1]
            if ev[0] == "newsec":
                key = (cfg, "new:" + ev[3])
            else:
                key = (cfg, ev[2].uid or ev[2].name)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(ev)
        for cfg in {k[0] for k in groups}:
            if cfg in MGMT_CONFIGS:
                codes.add("mgmt-config")
            if cfg == "ucitrack":
                codes.add("exec-config")
            if cfg not in KNOWN:
                codes.add("unknown-package")
        wan_nets = {"wan", "wan6"}
        for s in self.committed.get("firewall", []):
            if s.type == "zone" and s.opts.get("name") in wan_zones:
                wan_nets |= set(as_list(s.opts.get("network")))
        defaults_open = any(
            s.type == "defaults" and any(s.opts.get(o) is not None and lets_in(s.opts[o]) for o in ("input", "forward"))
            for view in (self.committed, staged) for s in view.get("firewall", [])
        )
        special = wan_nets | {mgmt_if}
        renamed = {s.uid: s.name for s in staged.get("network", []) if s.uid}
        port_of = {}   # interface name -> its devices, before and after the change
        for view in (self.committed, staged):
            for s in view.get("network", []):
                if s.type == "interface":
                    for name in {s.name, renamed.get(s.uid)}:
                        port_of.setdefault(name, set()).update(devices(s))
        special_ports = {d for name in special for d in port_of.get(name, ())}

        def taken(device):
            return device in special_ports or (device.startswith("@") and device[1:] in special)

        for key in order:
            cfg = key[0]
            evs = groups[key]
            first = evs[0]
            if first[0] == "newsec":
                cs = None
                ss = first[2]
            else:
                cs = first[2]
                ss = None
                for s in staged.get(cfg, []):
                    if s.uid == cs.uid:
                        ss = s
            typ = (ss.type if ss else None) or (cs.type if cs else None)
            is_new = ss is not None and cs is None
            is_deleted = cs is not None and ss is None

            def sval(o):
                return ss.opts.get(o) if ss else None

            def cval(o):
                return cs.opts.get(o) if cs else None

            opts_changed = []  # (option, kind, value)
            section_level = []
            for ev in evs:
                k = ev[0]
                if k == "newsec":
                    section_level.append(k)
                    for o, v in ev[2].opts.items():
                        for x in (v if isinstance(v, list) else [v]):
                            opts_changed.append((o, "set", x))
                elif k in ("set", "addlist"):
                    opts_changed.append((ev[3], "set", ev[4]))
                elif k == "dellist":
                    opts_changed.append((ev[3], "dellist", ev[4]))
                elif k == "delopt":
                    opts_changed.append((ev[3], "del", cval(ev[3])))
                elif k == "renameopt":
                    opts_changed.append((ev[3], "del", cval(ev[3])))
                    opts_changed.append((ev[4], "set", sval(ev[4])))
                elif k in ("delsec", "renamesec", "reorder", "retype"):
                    section_level.append(k)
            for (o, kind, v) in opts_changed:
                if (cfg == "dhcp" and o in ("dhcpscript", "leasetrigger", "extraconftext")) or (cfg == "system" and o == "log_file") or (cfg == "network" and o == "pppd_options"):
                    codes.add("exec-option")
                if v is not None and not slash_exempt(v):
                    codes.add("path-option")
                if cfg == "upnpd" and o in ("enabled", "enable_upnp", "enable_natpmp") and kind == "set" and str(v) not in OFF:
                    codes.add("upnp-on")
            if is_deleted:
                for o, v in cs.opts.items():
                    for x in (v if isinstance(v, list) else [v]):
                        if not slash_exempt(x):
                            codes.add("path-option")
            staged_name = ss.name if ss and ss.name else None
            committed_name = cs.name if cs and cs.name else None
            # a section whose staged type differs from its committed type is
            # judged by both types (the router's leash does the same)
            judged = [typ]
            if ss is not None and cs is not None and ss.type != cs.type:
                judged.append(cs.type)
            for typ in judged:
                if cfg == "system" and typ == "timeserver" and ss is not None and sval("enable_server") is not None and str(sval("enable_server")) not in OFF and not as_list(sval("interface")):
                    codes.add("ntp-server-open")
                if cfg == "network":
                    if typ is None:
                        codes.add("section-unidentified")
                    if typ == "interface" and mgmt_if in (staged_name, committed_name):
                        codes.add("mgmt-interface")
                    if typ in ("device", "bridge-vlan", "switch", "switch_vlan", "switch_port"):
                        codes.add("bridge-member")
                    if typ in ("route", "route6") and (sval("interface") == mgmt_if or cval("interface") == mgmt_if):
                        codes.add("mgmt-route")
                    # another interface on the device of the internet or the management network
                    if typ == "interface" and ss is not None:
                        if any(o.startswith("zone") for (o, _, _) in opts_changed):
                            codes.add("zone-exposure")   # netifd tells fw4 this zone for the interface
                        new = set(devices(ss))
                        if cs is not None and staged_name == committed_name:
                            new -= set(devices(cs))
                        elif committed_name in wan_nets:
                            codes.add("zone-exposure")
                        if staged_name in wan_nets:
                            others = {d for s in staged["network"] if s.type == "interface" and s.name not in wan_nets for d in devices(s)}
                            if new & others or any(d.startswith("@") and d[1:] not in wan_nets for d in new):
                                codes.add("zone-exposure")
                        elif mgmt_if not in (staged_name, committed_name) and any(taken(d) for d in new):
                            codes.add("zone-exposure")
                if cfg != "firewall":
                    continue
                if typ is None:
                    codes.add("section-unidentified")
                    continue
                names = [n for n in (sval("name"), cval("name")) if n]
                if typ == "zone":
                    nets = as_list(sval("network")) + as_list(cval("network"))
                    if not names:
                        codes.add("section-unidentified")
                    is_mgmt = mgmt_zone in names or mgmt_if in nets
                    is_wan = any(n in wan_zones for n in names)
                    if is_mgmt:
                        codes.add("mgmt-zone")
                    if is_wan:
                        exempt_all = not section_level
                        for (o, kind, v) in opts_changed:
                            ok = (o in ("input", "forward") and kind == "set" and str(v).upper() in ("DROP", "REJECT")) or \
                                 (o in ("output", "log", "log_limit", "mtu_fix", "masq", "masq6") and kind == "set")
                            if not ok:
                                exempt_all = False
                        if not exempt_all:
                            codes.add("wan-zone")
                    if not is_mgmt and not is_wan:
                        fire = "reorder" in section_level
                        for (o, kind, v) in opts_changed:
                            if o in ("input", "forward") and ((kind == "set" and lets_in(v)) or kind == "del"):
                                fire = True
                            if o in ("device", "subnet", "family", "extra", "extra_src", "extra_dest"):
                                fire = True
                        if is_new and ss is not None and ("input" not in ss.opts or "forward" not in ss.opts):
                            fire = True
                        gained = set(as_list(sval("network"))) - set(as_list(cval("network")))
                        lost = set(as_list(cval("network"))) - set(as_list(sval("network")))
                        if gained & wan_nets or any(net.startswith("!") or any(taken(d) for d in port_of.get(net, ())) for net in gained):
                            fire = True
                        listed = any(ev[0] == "addlist" and ev[3] == "enabled" for ev in evs)
                        works = ss is not None and not listed and switched_on(sval("enabled"))
                        worked = cs is not None and switched_on(cval("enabled"))
                        if cs is not None and works and not worked and (lets_in(sval("input")) or lets_in(sval("forward"))):
                            fire = True
                        if worked and defaults_open and (lost or not works):
                            fire = True
                        if fire:
                            codes.add("zone-exposure")
                elif typ == "forwarding":
                    srcs = [x for x in (sval("src"), cval("src")) if x]
                    dests = [x for x in (sval("dest"), cval("dest")) if x]
                    if mgmt_zone in srcs or mgmt_zone in dests or "*" in dests:
                        codes.add("forwarding-mgmt")
                    if any(s in wan_zones or s == "*" for s in srcs):
                        codes.add("wan-forwarding")
                elif typ == "redirect":
                    srcs = [x for x in (sval("src"), cval("src")) if x]
                    if not srcs or any(s in wan_zones or s == "*" for s in srcs):
                        codes.add("wan-redirect")
                    elif ss is not None and sval("src") not in (None, mgmt_zone) and switched_on(sval("enabled")) and not str(sval("target") or "").upper().startswith("S"):
                        matters = is_new or section_level or {o for (o, _, _) in opts_changed} - {"name", "log", "log_limit"}
                        ports = as_list(sval("dest_port")) or as_list(sval("src_dport"))
                        if matters and (sval("dest_ip") is not None or not only_basics(as_list(sval("proto")), ports)):
                            codes.add("zone-exposure")
                elif typ == "rule":
                    srcs = [x for x in (sval("src"), cval("src")) if x]
                    if any(s in wan_zones or s == "*" for s in srcs):
                        target = cval("target") if is_deleted else sval("target")
                        fire = target is None or lets_in(target)
                        for ev in evs:
                            if ev[0] in ("delsec", "reorder"):
                                fire = True
                            if ev[0] == "set" and ev[3] == "enabled" and str(ev[4]) not in ("1", "on", "true", "yes"):
                                fire = True
                            if ev[0] == "addlist" and ev[3] == "enabled":
                                fire = True
                        blocked = cval("src") in {"*", *wan_zones} and cval("target") is not None and not lets_in(cval("target")) and switched_on(cval("enabled"))
                        if blocked and {o for (o, _, _) in opts_changed} - {"target", "enabled", "name", "log", "log_limit"}:
                            fire = True
                        if fire:
                            codes.add("wan-rule")
                    elif ss is not None and sval("src") not in (None, mgmt_zone) and lets_in(sval("target")) and switched_on(sval("enabled")):
                        to_router = sval("dest") is None and not only_basics(as_list(sval("proto")), as_list(sval("dest_port")))
                        matters = is_new or "reorder" in section_level or {o for (o, _, _) in opts_changed} - {"name", "log", "log_limit"}
                        if matters and (sval("dest") in (mgmt_zone, "*") or to_router):
                            codes.add("zone-exposure")
                elif typ == "defaults":
                    for (o, kind, v) in opts_changed:
                        if o in ("input", "forward") and kind == "set" and lets_in(v):
                            codes.add("defaults-accept")
                elif typ == "include":
                    codes.add("exec-include")
                else:
                    codes.add("firewall-type")
        return codes
