"""A refusal reaches the MCP client as an error result (2.0.0 pre-release fix 3).

Tool handlers answer a refusal with an ``{"error": ...}`` dict.  The SDK
sent it as a normal result (``isError`` false), so a client could not tell a
refusal from data without reading the text.  The wire result now carries
``isError: true`` for it; the text the model reads is unchanged.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from mcp_client import connected_client

from newton_mcp import server


@pytest.fixture
def configured(tmp_path, monkeypatch):
    inventory = tmp_path / "devices.toml"
    inventory.write_text(
        '[devices.quasar]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _call(tool: str, arguments: dict[str, Any]) -> Any:
    async def run() -> Any:
        async with connected_client(server.mcp) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(run())


def test_an_error_dict_is_an_error_result(configured) -> None:
    result = _call("newton_read", {"device": "Not A Name!", "command": "uptime"})

    assert result.is_error is True
    assert json.loads(result.content[0].text) == {"error": "invalid device name"}


def test_a_service_refusal_is_an_error_result(configured, monkeypatch) -> None:
    def refuses(self, *args, **kwargs):
        raise server.NewtonError("not today")

    monkeypatch.setattr(server.NewtonService, "read", refuses)

    result = _call("newton_read", {"device": "quasar", "command": "uptime"})

    assert result.is_error is True
    assert json.loads(result.content[0].text) == {"error": "not today"}


def test_a_result_is_not_an_error(configured, monkeypatch) -> None:
    monkeypatch.setattr(
        server.NewtonService, "read", lambda self, *a, **k: {"result": "ok", "output": "up"}
    )

    result = _call("newton_read", {"device": "quasar", "command": "uptime"})

    assert not result.is_error
    assert json.loads(result.content[0].text)["result"] == "ok"


def test_a_result_that_names_an_error_is_an_error(configured, monkeypatch) -> None:
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        lambda self, *a, **k: {"result": "error", "error": "stage 2 failed"},
    )

    assert _call("newton_read", {"device": "quasar", "command": "uptime"}).is_error is True


@pytest.mark.parametrize("outcome", ["rolled_back", "rejected", "unknown"])
def test_an_outcome_with_an_error_field_is_not_flagged(
    configured, monkeypatch, outcome
) -> None:
    """A change that rolled back is a real outcome the model must read, not
    a failed call: only a missing or "error" result word marks an error."""
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        lambda self, *a, **k: {"result": outcome, "error": "a check failed"},
    )

    assert not _call("newton_read", {"device": "quasar", "command": "uptime"}).is_error
