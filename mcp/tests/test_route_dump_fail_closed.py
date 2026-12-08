"""An interface dump row Newton cannot read is refused, not skipped.

The dump is the router's own data, so a row whose address or mask does
not parse, or that is not a row at all, used to be dropped: that left a
connected network the route check never saw, which is fail-open.  Such a
row now refuses the whole dump.
"""

from __future__ import annotations

import ipaddress

import pytest

from newton_mcp import route_guard
from newton_mcp.route_guard import RouteGuardError

from test_plan_route_guard import SID, _new_route, _plan, _records, _refusal, lab

GOOD_V4_ROW = {"address": "192.168.50.1", "mask": 24}
GOOD_V6_ROW = {"address": "2001:db8::1", "mask": 64}
GOOD_PREFIX_ROW = {
    "address": "2001:db8:1::",
    "mask": 60,
    "local-address": {"address": "2001:db8:1::1", "mask": 60},
}

GOOD_DUMP = {
    "interface": [
        {
            "interface": "lan",
            "ipv4-address": [GOOD_V4_ROW],
            "ipv6-address": [GOOD_V6_ROW],
            "ipv6-prefix-assignment": [GOOD_PREFIX_ROW],
        }
    ]
}


def _nets(*texts):
    return [ipaddress.ip_network(t) for t in texts]


def test_a_dump_whose_every_row_parses_gives_the_network_of_each_row():
    """A dump of readable rows gives the network of every row it holds."""
    found = route_guard.connected_networks(GOOD_DUMP)
    want = _nets(
        "192.168.50.0/24",
        "2001:db8::/64",
        "2001:db8:1::/60",
        "2001:db8:1::/60",
    )
    assert set(found) == set(want)
    assert len(found) == len(want)


@pytest.mark.parametrize(
    "dump",
    [
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {
                        "interface": "wan",
                        "ipv4-address": [GOOD_V4_ROW, {"address": "nope", "mask": 24}],
                    },
                ]
            },
            id="an-address-that-does-not-parse",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {"interface": "wan", "ipv4-address": [GOOD_V4_ROW, {"mask": 24}]},
                ]
            },
            id="a-row-with-no-address",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {
                        "interface": "wan",
                        "ipv4-address": [
                            GOOD_V4_ROW,
                            {"address": "192.168.50.9", "mask": "x"},
                        ],
                    },
                ]
            },
            id="a-mask-that-is-not-a-number",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {"interface": "wan", "ipv4-address": [GOOD_V4_ROW, 5]},
                ]
            },
            id="a-row-that-is-not-a-mapping",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {
                        "interface": "wan",
                        "ipv4-address": [
                            GOOD_V4_ROW,
                            {"address": "192.168.50.9", "mask": 99},
                        ],
                    },
                ]
            },
            id="a-mask-out-of-range",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {
                        "interface": "wan",
                        "ipv4-address": "192.168.50.1",
                        "ipv6-address": [GOOD_V6_ROW],
                    },
                ]
            },
            id="an-address-key-that-is-not-a-list",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    "wan",
                ]
            },
            id="an-interface-entry-that-is-not-a-mapping",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {
                        "interface": "wan",
                        "ipv6-prefix-assignment": [
                            GOOD_PREFIX_ROW,
                            {
                                "address": "2001:db8:2::",
                                "mask": 60,
                                "local-address": {"address": "nope", "mask": 60},
                            },
                        ],
                    },
                ]
            },
            id="a-local-address-that-does-not-parse",
        ),
        pytest.param(
            {
                "interface": [
                    {"interface": "lan", "ipv4-address": [GOOD_V4_ROW]},
                    {
                        "interface": "wan",
                        "ipv6-prefix-assignment": [
                            GOOD_PREFIX_ROW,
                            {
                                "address": "2001:db8:2::",
                                "mask": 60,
                                "local-address": "x",
                            },
                        ],
                    },
                ]
            },
            id="a-local-address-that-is-not-a-mapping",
        ),
    ],
)
def test_one_unreadable_row_refuses_the_whole_dump(dump):
    """One row Newton cannot read refuses the dump, good rows beside it or not."""
    with pytest.raises(RouteGuardError) as raised:
        route_guard.connected_networks(dump)
    assert str(raised.value) == route_guard.ROUTE_CONNECTED_UNREADABLE


def test_an_interface_with_no_address_rows_gives_no_network():
    """An interface with no address key, and one with an empty list, are both fine."""
    dump = {
        "interface": [
            {"interface": "lan"},
            {"interface": "wan", "ipv4-address": []},
        ]
    }
    assert route_guard.connected_networks(dump) == []


def test_a_prefix_assignment_row_without_a_local_address_gives_its_own_network():
    """A prefix-assignment row with no local-address yields only that row's network."""
    dump = {
        "interface": [
            {
                "interface": "lan",
                "ipv6-prefix-assignment": [{"address": "2001:db8:1::", "mask": 60}],
            }
        ]
    }
    assert route_guard.connected_networks(dump) == _nets("2001:db8:1::/60")


def test_the_unreadable_change_refusal_names_the_masker():
    """The refusal for a line Newton cannot check says the masker may have hidden it."""
    text = route_guard.ROUTE_UNREADABLE_CHANGE
    assert "masker" in text
    assert "does not parse" in text
    assert text.endswith("; nothing planned")


def test_a_mask_of_one_unicode_digit_refuses_without_quoting_it():
    """A mask of one Unicode digit is unreadable: the fixed refusal, never the router's own text."""
    dump = {
        "interface": [
            {
                "interface": "lan",
                "ipv4-address": [{"address": "192.168.50.1", "mask": "²"}],
            }
        ]
    }
    with pytest.raises(RouteGuardError) as raised:
        route_guard.connected_networks(dump)
    assert str(raised.value) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert "²" not in str(raised.value)


def test_a_mask_of_five_thousand_digits_refuses():
    """A mask that is thousands of digits long is unreadable, and no ValueError escapes."""
    dump = {
        "interface": [
            {
                "interface": "lan",
                "ipv4-address": [{"address": "192.168.50.1", "mask": "9" * 5000}],
            }
        ]
    }
    with pytest.raises(RouteGuardError) as raised:
        route_guard.connected_networks(dump)
    assert str(raised.value) == route_guard.ROUTE_CONNECTED_UNREADABLE


def test_a_dump_with_an_empty_interface_list_refuses():
    """A router always holds at least the loopback interface, so no interface at all is unreadable."""
    with pytest.raises(RouteGuardError) as raised:
        route_guard.connected_networks({"interface": []})
    assert str(raised.value) == route_guard.ROUTE_CONNECTED_UNREADABLE


def test_a_plan_with_a_route_is_refused_when_the_dump_lists_no_interface(lab):
    """A route plan over a dump with an empty interface list is refused and stages nothing."""
    lab.dump = {"interface": []}
    batch, diff = _new_route(
        ["target='192.0.2.0/24'", "gateway='192.0.2.9'", "interface='wan'"]
    )
    result = _plan(lab, batch, diff)
    assert _refusal(result) == route_guard.ROUTE_CONNECTED_UNREADABLE
    assert lab.aborts == [("quasar", SID)]
    assert _records(lab) == []


def test_a_mask_the_dump_gives_as_a_short_digit_string_still_parses():
    """A mask of one to three ASCII digits is still read as a number."""
    dump = {
        "interface": [
            {
                "interface": "lan",
                "ipv4-address": [{"address": "192.168.50.1", "mask": "24"}],
            }
        ]
    }
    assert route_guard.connected_networks(dump) == _nets("192.168.50.0/24")
