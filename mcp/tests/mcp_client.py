"""An in-memory MCP client connected to Newton's server, for the wire tests."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from mcp.client import Client


@asynccontextmanager
async def connected_client(mcp_server: Any, **kwargs: Any) -> AsyncIterator[Client]:
    """A client already through the handshake (Client runs it on entry).

    mode="legacy" is the initialize handshake (protocol 2025-11-25) that the
    MCP clients Newton targets speak today, so the tests see what they see.
    """
    async with Client(mcp_server, mode="legacy", **kwargs) as client:
        yield client
