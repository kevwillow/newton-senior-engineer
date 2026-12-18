"""blast.py parsers over the measured bytes (mcp/tests/blast_measured.py) and hostile variants."""

from __future__ import annotations

import json

import pytest

from blast_measured import CAPTURES as C
from newton_mcp import blast as b


def test_uci_show_network_measured() -> None:
    net = b.parse_uci_show(C["uci-network"], "network")
    assert net["@device[0]"].type == "device"
    assert net["@device[0]"].items("ports") == ["lan1", "lan2", "lan3", "lan4"]
    assert net["lan"].get("ipaddr") == "192.168.1.1/24"
    assert net["lab"].get("device") == "wan.151"
    assert "dhcp_default_duid" not in net["globals"].options      # not a kept option


def test_uci_show_of_one_section_by_its_id_measured() -> None:
    # measured 2026-12-12: `read uci show network.cfg030f15` prints the id, not @device[0]
    text = ("network.cfg030f15=device\nnetwork.cfg030f15.name='br-lan'\nnetwork.cfg030f15.type='bridge'\n"
            "network.cfg030f15.ports='lan1' 'lan2' 'lan3' 'lan4'\n")
    sec = b.parse_uci_show(text, "network")["cfg030f15"]
    assert (sec.type, sec.get("name"), sec.items("ports")) == ("device", "br-lan", ["lan1", "lan2", "lan3", "lan4"])


@pytest.mark.parametrize("raw, value", [
    ("'a'", "a"),
    ("'a' 'b'", ["a", "b"]),
    ("'it'\\''s'", "it's"),
    ("''", ""),
    ("'a b'", "a b"),
])
def test_uci_quoting(raw, value) -> None:
    assert b._unquote(raw) == value


@pytest.mark.parametrize("raw", ["'x", "x", "'a'  'b'", "'a' ", "'a'b", "'a' 'b'\\'"])
def test_text_that_is_not_uci_quoting_is_dropped(raw) -> None:
    assert b._unquote(raw) is None


def test_lines_of_another_config_or_an_option_before_its_section_are_dropped() -> None:
    text = "wireless.x.ssid='newton-test-early'\nwireless.x=wifi-iface\nnetwork.y=interface\nwireless.x.network='lan'\n"
    wl = b.parse_uci_show(text, "wireless")
    assert list(wl) == ["x"] and wl["x"].options == {"network": "lan"}


def test_leases_measured() -> None:
    assert b.parse_leases(C["dhcp-leases"]) == [
        ("02:00:00:00:ab:c1", "192.168.152.103", ""),
        ("02:00:00:00:ab:c2", "192.168.1.242", "lab-pc"),
    ]


@pytest.mark.parametrize("text", ["1 not-a-mac 10.0.0.1 x *\n", "2 02:00:00:00:ab:c1 999.1.1.1 y *\n",
                                  "3 02:00:00:00:ab:c1\n", "cat: can't open /tmp/dhcp.leases\n"])
def test_a_malformed_lease_answer_is_refused(text) -> None:
    with pytest.raises(ValueError):
        b.parse_leases(text)


def test_an_assoclist_error_is_refused() -> None:
    with pytest.raises(ValueError):
        b.parse_assoclist("No such wireless device: phy1-ap0\n")


def test_uci_error_text_is_refused() -> None:
    with pytest.raises(ValueError):
        b.parse_uci_show("uci: Entry not found\n", "network")


def test_assoclist_measured_counts_one_station() -> None:
    assert b.parse_assoclist(C["iwinfo-assoclist"]) == 1
    assert b.parse_assoclist("") == 0


def test_wireless_ifnames_measured() -> None:
    assert b.wireless_ifnames(C["ubus-wireless-status"]) == {
        "section": {"default_radio1": "phy1-ap0"}, "pair": {("radio1", "newton-test-lab"): "phy1-ap0"}}


def test_interface_state_measured() -> None:
    state = b.interface_state(C["ubus-interface-dump"])
    assert state["wlan"]["up"] is True and state["wlan"]["l3_device"] == "phy1-ap0"
    assert [str(n) for n in state["lan"]["nets"]] == ["192.168.1.1/24"]


@pytest.mark.parametrize("assign", [1, "fd00::/64", {"address": "fd00::", "mask": 64}])
def test_a_prefix_assignment_that_is_not_a_list_is_not_an_interface_dump(assign: object) -> None:
    """The address lists of an interface refuse a value that is not a list;
    the prefix assignment list does the same, so a damaged dump is one
    failed read rather than a ULA prefix dropped without a word."""
    dump = {"interface": [{"interface": "lan", "up": True, "ipv6-prefix-assignment": assign}]}
    with pytest.raises(ValueError):
        b.interface_state(json.dumps(dump))
