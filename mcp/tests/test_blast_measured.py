"""The pinned 1.6.6 capture holds no real device identity (hard rule 2)."""

from __future__ import annotations

import json
import re

from blast_measured import CAPTURES

MAC_RE = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])")
SYNTHETIC = {"00:00:00:00:00:00", "02:00:00:00:ab:c1", "02:00:00:00:ab:c2", "02:00:00:00:ab:c3"}


def test_every_mac_in_the_capture_is_synthetic() -> None:
    seen = {m.lower() for text in CAPTURES.values() for m in MAC_RE.findall(text)}
    assert seen, "the capture lost its MACs"
    assert seen <= SYNTHETIC, seen - SYNTHETIC


def test_the_wifi_key_is_replaced_wherever_the_router_printed_it() -> None:
    status = json.loads(CAPTURES["ubus-wireless-status"])
    keys = [i["config"]["key"] for r in status.values() for i in r["interfaces"] if "key" in i["config"]]
    assert keys == ["lab-psk-replaced"]
    assert "wireless.default_radio1.key='lab-psk-replaced'" in CAPTURES["uci-wireless"]


def test_the_capture_holds_what_the_rules_need() -> None:
    """A station was associated and leased while the reads ran (the scenario's own check)."""
    assert "02:00:00:00:ab:c1 192.168.152.103" in CAPTURES["dhcp-leases"]
    assert CAPTURES["iwinfo-assoclist"].startswith("02:00:00:00:AB:C1")
    assert "192.168.152.103 lladdr 02:00:00:00:ab:c1" in CAPTURES["ip-neigh-wlan"]
