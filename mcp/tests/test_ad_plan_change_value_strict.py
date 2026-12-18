"""A JSON true or float is not turned into an int by the tool schema.

The service refuses a boolean quota, but the schema layer coerced JSON true to
1 before the tool body ran, so an MCP client could plan a quota of 1.
"""

from __future__ import annotations

import asyncio

import pytest
from mcp_client import connected_client

import newton_mcp.server as server


def _call(arguments):
    async def run():
        async with connected_client(server.mcp) as client:
            return await client.call_tool("newton_ad_plan_change", arguments)

    return asyncio.run(run())


@pytest.fixture
def seen(configured_newton, monkeypatch):
    calls = []

    def fake(self, device, verb, sam_names, value):
        calls.append(value)
        return {"result": "ok"}

    monkeypatch.setattr(server.NewtonService, "ad_plan_change", fake)
    return calls


@pytest.mark.parametrize("value", [True, False, 4194304.0])
def test_a_bool_or_float_value_never_reaches_the_service(seen, value):
    result = _call({"device": "dc1", "verb": "maq", "sam_names": [], "value": value})
    assert seen == []
    assert result.is_error


@pytest.mark.parametrize("value", [10, "0123-guid", None])
def test_an_int_a_string_or_nothing_still_reaches_the_service(seen, value):
    _call({"device": "dc1", "verb": "maq", "sam_names": [], "value": value})
    assert seen == [value]
