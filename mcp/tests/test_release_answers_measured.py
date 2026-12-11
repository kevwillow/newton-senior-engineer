"""``release_answers.BOARD_TEXT`` against a real router's answer.

The bytes below are ``ubus call system board`` read from the lab router
Pulsar (ASUS RT-AX57M, OpenWrt 25.12.5) through Newton's read lane on
2026-12-11.  The fake swaps only the hostname, the model and the board
name for neutral ones; every other byte, tabs and the release block
included, must be the router's.
"""

from __future__ import annotations

from release_answers import BOARD_TEXT

#: Measured on Pulsar, 2026-12-11, ``newton_read pulsar "ubus call system board"``.
PULSAR_BOARD_2026_12_11 = (
    "{\n"
    '\t"kernel": "6.12.94",\n'
    '\t"hostname": "Pulsar",\n'
    '\t"system": "ARMv8 Processor rev 4",\n'
    '\t"model": "ASUS RT-AX57M",\n'
    '\t"board_name": "asus,rt-ax57m",\n'
    '\t"rootfs_type": "squashfs",\n'
    '\t"release": {\n'
    '\t\t"distribution": "OpenWrt",\n'
    '\t\t"version": "25.12.5",\n'
    '\t\t"firmware_url": "https://downloads.openwrt.org/",\n'
    '\t\t"revision": "r33051-f5dae5ece4",\n'
    '\t\t"target": "mediatek/filogic",\n'
    '\t\t"description": "OpenWrt 25.12.5 r33051-f5dae5ece4",\n'
    '\t\t"builddate": "1782737960"\n'
    "\t}\n"
    "}\n"
)

IDENTITY = (
    ('"hostname": "Pulsar"', '"hostname": "lab-r1"'),
    ('"model": "ASUS RT-AX57M"', '"model": "Generic Router"'),
    ('"board_name": "asus,rt-ax57m"', '"board_name": "generic,router"'),
)


def test_the_fake_board_answer_is_the_measured_one_but_for_the_identity_fields() -> None:
    measured = PULSAR_BOARD_2026_12_11
    for real, neutral in IDENTITY:
        assert real in measured
        measured = measured.replace(real, neutral)
    assert BOARD_TEXT == measured
