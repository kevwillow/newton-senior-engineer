"""A WireGuard public key is not a file path.

Base64 uses ``/``, so a WireGuard public key often holds one.  On lab-r1
on 2026-12-04 (``internal/ship-164/EVIDENCE-m0-L1.md``, M52, surprise 9)
a peer whose key held a ``/`` needed the approval passphrase and a peer
whose key did not was free: the path-option rule read the key as a file.
The maintainer ruled on 2026-12-21 that the exact key shape is exempt on
``network.*.public_key`` only, so every peer gets the same answer.

The exemption is narrow on purpose: the same text in any other option or
config, or anything that is not exactly 32 bytes of base64, still fires.
"""

from __future__ import annotations

import base64

import pytest

from test_policy_neighbours import fires, free

#: 32 bytes of 0x3f: its base64 holds a slash every fourth character.
KEY_WITH_SLASH = base64.b64encode(bytes([63]) * 32).decode()


def test_the_test_key_really_holds_a_slash_and_is_a_key():
    assert "/" in KEY_WITH_SLASH
    assert len(KEY_WITH_SLASH) == 44
    assert len(base64.b64decode(KEY_WITH_SLASH, validate=True)) == 32


def test_a_wireguard_public_key_with_a_slash_is_not_a_path():
    assert free(f"network.peer2.public_key='{KEY_WITH_SLASH}'")


def test_the_same_key_on_an_add_list_is_not_a_path():
    assert free(f"network.peer2.public_key+='{KEY_WITH_SLASH}'")


@pytest.mark.parametrize("diff", [
    # the key's text in another option of the same config
    f"network.peer2.description='{KEY_WITH_SLASH}'",
    # a public_key option in another config
    f"system.@system[0].public_key='{KEY_WITH_SLASH}'",
    f"dhcp.lan.public_key='{KEY_WITH_SLASH}'",
])
def test_the_key_shape_outside_network_public_key_still_fires(diff):
    fires(diff, "path-option")


@pytest.mark.parametrize("value", [
    "/etc/dropbear/authorized_keys",
    # 43 characters: one short of a key
    KEY_WITH_SLASH[1:],
    # 45 characters: one over
    "A" + KEY_WITH_SLASH,
    # 44 characters that decode to 31 bytes, not 32 (ends in '==')
    base64.b64encode(bytes([63]) * 31).decode(),
    # not base64 at all, 44 characters with a slash
    "/tmp/" + "x" * 39,
    # a key followed by a second word that is a path
    f"{KEY_WITH_SLASH} /etc/passwd",
])
def test_a_public_key_value_that_is_not_exactly_a_key_still_fires(value):
    fires(f"network.peer2.public_key='{value}'", "path-option")
