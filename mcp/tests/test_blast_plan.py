"""1.6.6 blast radius P3: the staged diff becomes the touched sections the rules trace."""

from __future__ import annotations

from newton_mcp import blast as b

BRIDGE = b.parse_uci_show("network.cfg030f15=device\nnetwork.cfg030f15.name='br-lan'\nnetwork.cfg030f15.type='bridge'\n"
                          "network.cfg030f15.ports='lan1' 'lan2' 'lan3'\n", "network")["cfg030f15"]
FACTS = {("network", "cfg030f15"): ("device", "br-lan"), ("wireless", "guest"): ("wifi-iface", "guest")}


def _by_section(diff: str, committed: dict | None = None) -> dict[str, b.Touched]:
    committed = committed or {}
    return {g.section: b.make_touched(g, committed.get((g.config, g.section)))
            for g in b.touched_groups(diff, FACTS)}


def test_an_option_set_and_an_option_deleted() -> None:
    t = _by_section("network.lan.device='br-lan'\n-network.lan.ipaddr\n")["lan"]
    assert (t.config, t.type, t.is_new) == ("network", None, False)
    assert t.staged == {"device": "br-lan", "ipaddr": None}


def test_list_changes_apply_over_the_committed_list() -> None:
    diff = "-network.cfg030f15.ports='lan3'\nnetwork.cfg030f15.ports+='lan4'\n"
    t = _by_section(diff, {("network", "cfg030f15"): BRIDGE})["cfg030f15"]
    assert t.type == "device" and t.committed is BRIDGE
    assert t.staged == {"ports": ["lan1", "lan2", "lan4"]} and not t.after_unknown


def test_a_list_change_over_an_unread_section_leaves_after_unknown() -> None:
    t = _by_section("network.cfg030f15.ports+='lan4'\n")["cfg030f15"]
    assert "ports" not in t.staged and t.after_unknown == {"ports"}
    assert b._ports(None, t) == ("unknown", "unknown")
    assert b._ports(BRIDGE, t) == ("'lan1' 'lan2' 'lan3'", "unknown")


def test_a_new_section_starts_from_an_empty_list() -> None:
    diff = "wireless.guest='wifi-iface'\nwireless.guest.network+='iot'\nwireless.guest.ssid='newton-test a b'\n"
    t = _by_section(diff)["guest"]
    assert (t.type, t.is_new) == ("wifi-iface", True)
    assert t.staged == {"network": ["iot"], "ssid": "newton-test a b"}


def test_a_secret_option_is_never_kept() -> None:
    t = _by_section("wireless.guest.key='hunter22'\nwireless.guest.ssid='newton-test-x'\n")["guest"]
    assert t.staged == {"ssid": "newton-test-x"}


def test_unparsed_lines_and_untraced_configs_do_not_raise() -> None:
    groups = b.touched_groups("garbage\n\nsystem.cfg01e48a.hostname='x'\n", {})
    assert [(g.config, g.section) for g in groups] == [("system", "cfg01e48a")]


# ---- the installed plan reads, stores, binds and returns the block -------------------------------------------

import json  # noqa: E402

import pytest  # noqa: E402

import newton_mcp.server as server  # noqa: E402
from newton_mcp.envelope import envelope  # noqa: E402
from blast_measured import CAPTURES as C  # noqa: E402
from newton_mcp.plan import PLAN_HASH_FIELDS, canonical_plan_json, compute_plan_hash  # noqa: E402
from test_plan_route_guard import HELLO, _envelope, _plan, _records, lab  # noqa: E402,F401

MEASURED = {
    **{f"uci show {c}": C["uci-" + c] for c in b.TRACED_CONFIGS},
    "ubus call network.interface dump": C["ubus-interface-dump"],
    "ubus call network.wireless status": C["ubus-wireless-status"],
    "iwinfo phy1-ap0 assoclist": C["iwinfo-assoclist"],
    "cat /tmp/dhcp.leases": C["dhcp-leases"],
}
WIFI_BATCH = "set wireless.default_radio1.disabled='1'\n"
WIFI_DIFF = ["wireless.default_radio1.disabled='1'"]
WIFI_FACT = ["SECTION wireless default_radio1 wifi-iface -"]


def _section_answer(command: str) -> dict:
    section = command.split(".", 1)[1]
    return _envelope("".join(line + "\n" for line in C["uci-wireless"].splitlines()
                             if line.startswith((f"wireless.{section}=", f"wireless.{section}."))))


@pytest.fixture
def router(lab, monkeypatch):  # noqa: F811 (the imported fixture)
    """The measured Pulsar bytes behind the blast-radius reads; anything else goes to the route-guard lab."""
    plain = server.NewtonService.read
    lab.failing: set[str] = set()

    def read(self, device_name, command):
        if command in lab.failing:
            raise server.NewtonError("the router did not answer")
        if command.startswith("uci show wireless."):
            lab.reads.append(command)
            return _section_answer(command)
        if command in MEASURED:
            lab.reads.append(command)
            return _envelope(MEASURED[command])
        return plain(self, device_name, command)

    monkeypatch.setattr(server.NewtonService, "read", read)
    lab.from_addr = "192.168.1.242"
    return lab


def _record(state) -> dict:
    [path] = _records(state)
    return json.loads(path.read_text())


@pytest.mark.real_blast_radius
def test_a_wifi_plan_stores_binds_and_returns_the_block(router):
    result = _plan(router, WIFI_BATCH, WIFI_DIFF, WIFI_FACT)
    record = _record(router)
    lines = record["blast_radius"]
    assert lines[0].startswith("What depends on this change (read from the router at ")
    assert "  wireless.default_radio1: the Wi-Fi network 'newton-test-lab' on 'radio1' (network 'wlan'), 1 connected now" in lines
    # the agent's copy is enveloped like the diff: a line that names Newton is flagged there (envelope.py)
    assert result["blast_radius"] == envelope("quasar:blast", "\n".join(lines))
    assert "uci show wireless.default_radio1" in router.reads and "iwinfo phy1-ap0 assoclist" in router.reads
    assert compute_plan_hash(record) == record["plan_hash"]
    for field, value in (("blast_radius", lines[:-1]), ("backup_path", "/tmp/elsewhere.tar.gz")):
        assert compute_plan_hash({**record, field: value}) != record["plan_hash"], field
    assert compute_plan_hash({k: v for k, v in record.items() if k != "blast_radius"}) != record["plan_hash"]


def test_a_record_without_the_block_hashes_as_before():
    """The fixed vector is the hash the pre-1.6.6 plan.py gave this record
    (computed from the private main before the blast radius landed)."""
    record = {f: f for f in PLAN_HASH_FIELDS}
    assert compute_plan_hash({**record, "backup_path": "/tmp/x"}) == (
        "22eb35d91c55656e965b643d55c54e533979ec18ab988c55b67e1dd8c4833fe0")
    before = canonical_plan_json(record)
    assert canonical_plan_json({**record, "backup_path": "/tmp/x"}) == before
    assert "backup_path" in canonical_plan_json({**record, "backup_path": "/tmp/x", "blast_radius": []})


@pytest.mark.real_blast_radius
def test_a_failed_read_is_unknown_and_the_plan_still_goes_through(router):
    router.failing = {"cat /tmp/dhcp.leases", "ubus call network.wireless status"}
    _plan(router, WIFI_BATCH, WIFI_DIFF, WIFI_FACT)
    text = "\n".join(_record(router)["blast_radius"])
    assert "; the list below may be incomplete:" in text
    assert "connected now: Newton could not read the Wi-Fi status" in text
    assert "iwinfo" not in " ".join(router.reads)


@pytest.mark.real_blast_radius
def test_a_plan_outside_the_traced_configs_makes_no_blast_read(router):
    _plan(router, "set system.@system[0].hostname='x'\n", ["system.cfg01e48a.hostname='x'"],
          ["SECTION system cfg01e48a system -"])
    assert _record(router)["blast_radius"] == [
        "What depends on this change: nothing Newton tracks (only network, Wi-Fi, DHCP and firewall sections are "
        "traced)."]
    assert not any(r.startswith(("uci show", "cat ", "iwinfo")) for r in router.reads)


@pytest.mark.real_blast_radius
def test_the_blast_radius_never_raises(router, monkeypatch):
    monkeypatch.setattr(b, "touched_groups", lambda *a: 1 / 0)
    _plan(router, WIFI_BATCH, WIFI_DIFF, WIFI_FACT)
    assert _record(router)["blast_radius"] == [b.TRACE_FAILED]


@pytest.mark.real_blast_radius
def test_no_install_skips_the_wifi_status_and_says_why():
    from types import SimpleNamespace

    reads: list[str] = []

    def read(device_name, command):
        reads.append(command)
        if command in MEASURED:
            return _envelope(MEASURED[command])
        if command.startswith("uci show wireless."):
            return _section_answer(command)
        raise server.NewtonError("refused")

    def read_hello(device_name):
        raise server.NewtonError("no hello on a no-install router")

    fake = SimpleNamespace(read=read, read_hello=read_hello,
                           devices={"pulsar": SimpleNamespace(access="no-install")})
    lines = server.NewtonService._blast_radius(fake, "pulsar", WIFI_DIFF[0], {})
    text = "\n".join(lines)
    assert "ubus call network.wireless status" not in reads and not any(r.startswith("iwinfo") for r in reads)
    assert "connected now: " + b.NOINSTALL_WIFI_REASON in text
    assert "Newton's own connection: unknown" in text


# ---- cross-model attack on the third build ----------------------------------------------------------------------------------

def test_g1_a_re_stated_type_on_an_existing_section_is_not_new() -> None:
    [group] = b.touched_groups("network.cfg030f15='device'\nnetwork.cfg030f15.ports+='lan4'\n", FACTS)
    assert group.is_new  # the policy's reading of the diff
    t = b.make_touched(group, BRIDGE, is_new=False)
    assert not t.is_new and t.staged == {"ports": ["lan1", "lan2", "lan3", "lan4"]}


def test_g2_an_option_renamed_into_or_out_of_ports_leaves_after_unknown() -> None:
    into = _by_section("@network.cfg030f15.old_ports=ports\n", {("network", "cfg030f15"): BRIDGE})["cfg030f15"]
    assert b._ports(BRIDGE, into)[1] == "unknown"
    out = _by_section("@network.cfg030f15.ports=old_ports\n", {("network", "cfg030f15"): BRIDGE})["cfg030f15"]
    assert b._ports(BRIDGE, out)[1] == "unknown"


def test_g3_a_deleted_section_says_so() -> None:
    t = _by_section("-network.cfg030f15\n", {("network", "cfg030f15"): BRIDGE})["cfg030f15"]
    assert t.deleted and b._ports(BRIDGE, t) == ("'lan1' 'lan2' 'lan3'", "deleted with the section")


def test_g5_every_blast_read_passes_the_read_check() -> None:
    for command in [*(f"uci show {c}" for c in b.TRACED_CONFIGS), "ubus call network.interface dump",
                    "ubus call network.wireless status", "iwinfo phy1-ap0 assoclist", "cat /tmp/dhcp.leases",
                    "uci show network.cfg030f15", "uci show wireless.default_radio1", "uci show firewall.@zone[1]"]:
        server.validate_read(command)


def _fake_service(answers: dict, hellos: list, access: str = "key") -> "object":
    from types import SimpleNamespace

    def read(device_name, command):
        if command in answers:
            return answers[command]
        if command.startswith("uci show wireless."):
            return _section_answer(command)
        if command in MEASURED:
            return _envelope(MEASURED[command])
        raise server.NewtonError("refused")

    def read_hello(device_name):
        hellos.append(device_name)
        return _envelope(HELLO.format(from_addr="192.168.1.242"))

    return SimpleNamespace(read=read, read_hello=read_hello, devices={"pulsar": SimpleNamespace(access=access)})


@pytest.mark.real_blast_radius
def test_g4_a_no_install_plan_never_reads_the_hello_over_ssh() -> None:
    hellos: list = []
    lines = server.NewtonService._blast_radius(_fake_service({}, hellos, "no-install"), "pulsar", WIFI_DIFF[0], {})
    assert hellos == []
    assert "Newton's own connection: unknown" in "\n".join(lines)


def _exit1(stderr: str, stdout: str = "") -> dict:
    answer = _envelope(stdout, 1)
    answer["stderr"] = {**answer["stderr"], "text": stderr}
    return answer


NEW_GUEST = "wireless.guest='wifi-iface'\nwireless.guest.network='wlan'\n"
HELD_RADIO1 = "wireless.default_radio1='wifi-iface'\nwireless.default_radio1.disabled='1'\n"


@pytest.mark.real_blast_radius
@pytest.mark.parametrize("stderr", ["uci: Permission denied\n", "the router could not be reached\n",
                                    "uci: the router refused the read\n", "", "error internal mktemp\n",
                                    "uci: Parse error (invalid command) at line 1, byte 0\n"],
                         ids=["denied", "unreached", "refused", "empty", "mktemp", "parse"])
@pytest.mark.parametrize("diff, name", [(NEW_GUEST, "guest"), (HELD_RADIO1, "default_radio1")], ids=["new", "held"])
@pytest.mark.parametrize("access", ["no-install", "key"])
def test_c1_an_exit_1_that_is_not_entry_not_found_never_proves_a_section_new(stderr, diff, name, access) -> None:
    """Codex and GLM reviews 2026-12-12: both lanes answer exit 1 with no output
    for a failed read too (no-install: refused or unreachable; installed: the
    router program's mktemp or /tmp checks, a uci parse error); only uci's
    exact "Entry not found" proves absence."""
    answers = {f"uci show wireless.{name}": _exit1(stderr)}
    lines = server.NewtonService._blast_radius(_fake_service(answers, [], access), "pulsar", diff, {})
    assert not any("nothing depends on it yet" in line for line in lines), lines
    assert server._blast.TRACE_FAILED not in lines
    assert any("unknown (Newton could not read the section)" in line for line in lines), lines


@pytest.mark.real_blast_radius
def test_c1_no_install_entry_not_found_is_new_and_exit_1_with_output_is_not() -> None:
    answers = {"uci show wireless.guest": _exit1("uci: Entry not found\n")}
    lines = server.NewtonService._blast_radius(_fake_service(answers, [], "no-install"), "pulsar", NEW_GUEST, {})
    assert "  wireless.guest: new 'wifi-iface': nothing depends on it yet; it joins 'wlan'" in lines
    answers = {"uci show wireless.guest": _exit1("", stdout="wireless.guest=wifi-iface\n")}
    lines = server.NewtonService._blast_radius(_fake_service(answers, []), "pulsar", NEW_GUEST, {})
    assert not any("nothing depends on it yet" in line for line in lines), lines


@pytest.mark.real_blast_radius
def test_g1_a_new_section_the_router_does_not_hold_stays_new_and_one_it_holds_is_traced() -> None:
    missing = {"uci show wireless.guest": _exit1("uci: Entry not found\n")}
    new = server.NewtonService._blast_radius(_fake_service(missing, []), "pulsar",
                                             "wireless.guest='wifi-iface'\nwireless.guest.network='wlan'\n", {})
    assert "  wireless.guest: new 'wifi-iface': nothing depends on it yet; it joins 'wlan'" in new
    held = server.NewtonService._blast_radius(_fake_service({}, []), "pulsar",
                                              "wireless.default_radio1='wifi-iface'\nwireless.default_radio1.disabled='1'\n", {})
    assert not any("nothing depends on it yet" in line for line in held)
    assert any("the Wi-Fi network 'newton-test-lab'" in line for line in held)


@pytest.mark.real_blast_radius
def test_g6_the_section_cap_counts_traced_sections_only() -> None:
    untraced = "".join(f"system.s{i}.hostname='x'\n" for i in range(12))
    reads: list = []
    svc = _fake_service({}, [])
    plain = svc.read

    def read(device_name, command):
        reads.append(command)
        return plain(device_name, command)

    svc.read = read
    server.NewtonService._blast_radius(svc, "pulsar", untraced + WIFI_DIFF[0], {})
    assert "uci show wireless.default_radio1" in reads
