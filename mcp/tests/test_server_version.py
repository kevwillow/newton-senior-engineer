"""The server tells MCP clients Newton's own version at initialize.

On SDK 1.x the server reported the SDK's version (1.30.0) as its own; the
2.x ``MCPServer`` defaults to an empty string. A client log or a bug report
should name the Newton build that answered.
"""

from importlib import metadata

from newton_mcp import server


def test_initialize_reports_the_newton_mcp_version():
    opts = server.mcp._lowlevel_server.create_initialization_options()
    assert opts.server_name == "Newton OpenWrt"
    assert opts.server_version == metadata.version("newton-mcp")
    assert opts.server_version != ""


def test_a_source_tree_import_without_dist_info_still_starts(monkeypatch):
    def missing(name):
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(server._metadata, "version", missing)
    assert server._newton_version() == "unknown"
