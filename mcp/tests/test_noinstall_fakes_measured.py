"""``noinstall_fakes.ApplyRouter`` against real rpcd answers.

Every answer below was read from the lab router Pulsar (ASUS RT-AX57M,
OpenWrt 25.12.5) in the no-install mode on 2026-12-11, through
``newton_mcp.adapters.openwrt_rpcd.RpcdClient`` logged in as Newton's
rpcd user.  The scratch section was ``dhcp.newtoncap`` with a MAC from
the documentation range; the pins use the scrub's placeholder MAC in its
place, since the fake only echoes it.  ``[0]`` with no data unwraps to
``{}``; any other code is an ``RpcdCallFailed`` with that code.

A test here fails when the fake answers a call differently from the
router: the fake is what the write-path tests trust.
"""

from __future__ import annotations

from typing import Any

import pytest

from newton_mcp.adapters import openwrt_rpcd as rpcd
from noinstall_fakes import ApplyRouter

SNAP = "/var/run/rpcd/snapshot-files"
NOT_FOUND, PERMISSION_DENIED, NO_DATA = 4, 6, 5

#: ``uci changes`` after add (values name, mac), set ip, set leasetime,
#: delete leasetime: measured byte for byte, but for the MAC (see above).
STAGED_CHANGES = {
    "dhcp": [
        ["set", "newtoncap", "host"],
        ["set", "newtoncap", "name", "newtoncap"],
        ["set", "newtoncap", "mac", "aa:bb:cc:dd:ee:ff"],
        ["set", "newtoncap", "ip", "192.168.1.250"],
        ["set", "newtoncap", "leasetime", "1h"],
        ["remove", "newtoncap", "leasetime"],
    ]
}


def _router() -> ApplyRouter:
    return ApplyRouter(
        {"dhcp": {"lan": {".type": "dhcp", "interface": "lan"}}}
    )


def _code(router: ApplyRouter, session: Any, obj: str, fn: str, args: dict) -> int:
    with pytest.raises(rpcd.RpcdCallFailed) as caught:
        router.call(session, obj, fn, args)
    return caught.value.code


def _stage(router: ApplyRouter, session: Any) -> None:
    assert router.call(
        session, "uci", "add",
        {"config": "dhcp", "type": "host", "name": "newtoncap",
         "values": {"name": "newtoncap", "mac": "aa:bb:cc:dd:ee:ff"}},
    ) == {"section": "newtoncap"}
    assert router.call(
        session, "uci", "set",
        {"config": "dhcp", "section": "newtoncap", "values": {"ip": "192.168.1.250"}},
    ) == {}
    assert router.call(
        session, "uci", "set",
        {"config": "dhcp", "section": "newtoncap", "values": {"leasetime": "1h"}},
    ) == {}
    assert router.call(
        session, "uci", "delete",
        {"config": "dhcp", "section": "newtoncap", "option": "leasetime"},
    ) == {}


def test_the_staged_change_list_is_the_routers() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    assert router.call(session, "uci", "changes", {}) == {"changes": {}}
    _stage(router, session)
    assert router.call(session, "uci", "changes", {}) == {"changes": STAGED_CHANGES}


def test_an_add_of_a_staged_name_with_the_same_type_stages_nothing() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    _stage(router, session)
    assert router.call(
        session, "uci", "add",
        {"config": "dhcp", "type": "host", "name": "newtoncap", "values": {}},
    ) == {"section": "newtoncap"}
    assert router.call(session, "uci", "changes", {}) == {"changes": STAGED_CHANGES}


def test_an_add_over_a_live_section_of_another_type_is_staged() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    assert router.call(
        session, "uci", "add",
        {"config": "dhcp", "type": "host", "name": "lan", "values": {}},
    ) == {"section": "lan"}
    assert router.call(session, "uci", "changes", {}) == {
        "changes": {"dhcp": [["set", "lan", "host"]]}
    }


def test_a_set_or_delete_of_a_missing_section_is_not_found() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    assert _code(router, session, "uci", "set", {
        "config": "dhcp", "section": "newtoncap_absent", "values": {"ip": "1.2.3.4"},
    }) == NOT_FOUND
    assert _code(router, session, "uci", "delete", {
        "config": "dhcp", "section": "newtoncap_absent",
    }) == NOT_FOUND
    assert router.call(session, "uci", "changes", {}) == {"changes": {}}


def test_a_missing_unit_reads_as_zero_with_no_data() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    assert router.call(session, "uci", "get", {
        "config": "dhcp", "section": "newtoncap"}) == {}
    assert router.call(session, "uci", "get", {
        "config": "dhcp", "section": "lan", "option": "newtoncap_nosuch"}) == {}
    assert router.call(session, "uci", "get", {
        "config": "dhcp", "section": "lan", "option": "interface"}) == {"value": "lan"}


def test_a_section_reads_with_a_boolean_anonymous_flag() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    values = router.call(session, "uci", "get", {"config": "dhcp", "section": "lan"})
    assert values["values"][".anonymous"] is False
    assert values["values"][".type"] == "dhcp"
    assert values["values"][".name"] == "lan"


def test_the_window_from_apply_to_confirm() -> None:
    router = _router()
    first = router.login("newton", "pw", 180)
    assert _code(router, first, "file", "list", {"path": SNAP}) == NOT_FOUND
    _stage(router, first)
    assert router.call(first, "uci", "apply", {"rollback": True, "timeout": 60}) == {}

    second = router.login("newton", "pw", 180)
    entries = router.call(second, "file", "list", {"path": SNAP})["entries"]
    assert [(e["name"], e["type"]) for e in entries] == [("dhcp", "file")]
    assert router.call(second, "uci", "changes", {}) == {"changes": {}}
    assert _code(router, second, "uci", "apply",
                 {"rollback": True, "timeout": 60}) == PERMISSION_DENIED
    got = router.call(second, "uci", "get", {"config": "dhcp", "section": "newtoncap"})
    assert got["values"]["ip"] == "192.168.1.250"
    assert router.call(second, "uci", "confirm", {}) == {}
    assert _code(router, second, "uci", "confirm", {}) == NO_DATA
    assert _code(router, second, "file", "list", {"path": SNAP}) == NOT_FOUND


def test_an_apply_with_nothing_staged_is_no_data_and_leaves_an_empty_directory() -> None:
    router = _router()
    session = router.login("newton", "pw", 180)
    assert _code(router, session, "uci", "apply",
                 {"rollback": True, "timeout": 60}) == NO_DATA
    assert router.call(session, "file", "list", {"path": SNAP}) == {"entries": []}
    assert _code(router, session, "uci", "confirm", {}) == NO_DATA


def test_a_staged_name_re_added_with_another_type_is_staged_again() -> None:
    """Measured: add newtoncap2 as host {name: a}, then add it as domain {ip}."""
    router = _router()
    session = router.login("newton", "pw", 120)
    router.call(session, "uci", "add", {
        "config": "dhcp", "type": "host", "name": "newtoncap2", "values": {"name": "a"}})
    assert router.call(session, "uci", "add", {
        "config": "dhcp", "type": "domain", "name": "newtoncap2",
        "values": {"ip": "192.168.1.251"}}) == {"section": "newtoncap2"}
    assert router.call(session, "uci", "changes", {}) == {"changes": {"dhcp": [
        ["set", "newtoncap2", "host"],
        ["set", "newtoncap2", "name", "a"],
        ["set", "newtoncap2", "domain"],
        ["set", "newtoncap2", "ip", "192.168.1.251"],
    ]}}


def test_a_service_list_of_a_name_the_router_does_not_run_is_empty() -> None:
    router = _router()
    session = router.login("newton", "pw", 120)
    assert router.call(session, "service", "list", {"name": "newtoncap-nosuch"}) == {}
    assert set(router.call(session, "service", "list", {"name": "dnsmasq"})) == {"dnsmasq"}
