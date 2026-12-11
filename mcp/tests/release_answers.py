"""The measured answers of ``ubus call system board``, the release read.

Not a test module.  The gate that refuses a change plan on an OpenWrt
release Newton has no lab proof for reads the router's own release with
``ubus call system board``; the bytes below are that answer.

Two shapes are measured, one per access mode, and both carry the same
``release`` block:

  * the installed mode reads the answer over ssh, through Newton's router
    program.  The measurement (2026-12-09, on a 25.12.5 router, through
    Newton) is the JSON object below, with the router's own tabs; the
    hostname and the model are the lab device's, so no production device
    data is in the tree, and the release block is the measured one byte
    for byte;
  * the no-install mode reads the answer over the router's own web API.
    That answer is the measured rpcd answer of the lab device
    (``noinstall_answers.py``, the ``system.board`` key).

An older-release fixture is that same shape with only ``release.version``
changed: nothing else of the measurement is invented.
"""

from __future__ import annotations

import json
from typing import Any


#: The measured ``ubus call system board`` answer of a 25.12.5 router.
BOARD_TEXT = (
    "{\n"
    '\t"kernel": "6.12.94",\n'
    '\t"hostname": "lab-r1",\n'
    '\t"system": "ARMv8 Processor rev 4",\n'
    '\t"model": "Generic Router",\n'
    '\t"board_name": "generic,router",\n'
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


def board_text(version: str = "25.12.5", distribution: str = "OpenWrt") -> str:
    """The measured answer with another release.

    Only ``release.version`` (and, for a router that is not OpenWrt at
    all, ``release.distribution``) changes: the answer is the measured
    one, so a fixture for an older release is that shape and not a new
    guess.  The value is JSON-encoded, so a fixture may hold a hostile
    version string and still be the JSON the router answered.
    """
    text = BOARD_TEXT.replace(
        '"version": "25.12.5"', '"version": ' + json.dumps(version)
    )
    return text.replace(
        '"distribution": "OpenWrt"', '"distribution": ' + json.dumps(distribution)
    )


def read_result(
    text: str, exit_code: int = 0, truncated: bool = False
) -> dict[str, Any]:
    """One read's answer, in the shape the read path returns."""
    source = "lab-r1:ubus call system board"
    return {
        "exit_code": exit_code,
        "stdout": {
            "kind": "untrusted-device-data",
            "source": source,
            "text": text,
        },
        "stderr": {
            "kind": "untrusted-device-data",
            "source": source,
            "text": "",
        },
        "truncated": truncated,
    }


def board_read_result(
    version: str = "25.12.5", distribution: str = "OpenWrt"
) -> dict[str, Any]:
    """The read result of a router on the given release."""
    return read_result(board_text(version=version, distribution=distribution))


def fake_read(
    answers: dict[str, Any] | None = None,
    calls: list[str] | None = None,
    exit_code: int = 1,
) -> Any:
    """A read lane for a test.

    The release read answers with the measured bytes, so the release gate
    sees the release the lab measured; every other command comes from the
    table, and a command outside it is refused (exit 1, no output), the
    way a router refuses a read it cannot answer.
    """
    table = dict(answers or {})

    def read(self: Any, device_name: str, command: str) -> dict[str, Any]:
        if calls is not None:
            calls.append(command)
        if command == "ubus call system board":
            return read_result(BOARD_TEXT)
        answer = table.get(command)
        if answer is None:
            return read_result("", exit_code=exit_code)
        if isinstance(answer, dict):
            return answer
        return read_result(str(answer))

    return read


def with_release(read: Any) -> Any:
    """A read lane that answers the release read with the measured bytes.

    The lane the test gave answers every other command as it did before;
    the release read is the one every lane has to answer, so the release
    gate sees the release the lab measured.
    """

    def lane(self: Any, device_name: str, command: str) -> dict[str, Any]:
        if command == "ubus call system board":
            return read_result(BOARD_TEXT)
        return read(self, device_name, command)

    return lane
