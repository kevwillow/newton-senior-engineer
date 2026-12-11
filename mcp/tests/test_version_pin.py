"""The release version in mcp/pyproject.toml equals the newton-mcp version
recorded in mcp/uv.lock.

A release bump that changes only pyproject.toml leaves the lock behind, and
`uv sync --locked` in public CI then fails every job. This catches it before
a push.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

MCP = Path(__file__).resolve().parents[1]


def _versions(pyproject: Path, lock: Path) -> tuple[str, str]:
    """The project's version and the version uv.lock records for it."""
    project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    locked = [p["version"] for p in packages if p["name"] == project["name"]]
    assert len(locked) == 1, f"uv.lock records {project['name']} {len(locked)} times"
    return project["version"], locked[0]


def test_pyproject_version_equals_the_uv_lock_version() -> None:
    version, locked = _versions(MCP / "pyproject.toml", MCP / "uv.lock")
    assert version == locked, (
        f"mcp/pyproject.toml says {version} and mcp/uv.lock says {locked}: "
        "bump newton-mcp in uv.lock too (uv lock)"
    )


def test_a_lock_left_behind_is_seen(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    lock = tmp_path / "uv.lock"
    pyproject.write_text('[project]\nname = "newton-mcp"\nversion = "1.6.6"\n', encoding="utf-8")
    lock.write_text(
        'version = 1\n\n[[package]]\nname = "newton-mcp"\nversion = "1.6.5"\n',
        encoding="utf-8",
    )
    assert _versions(pyproject, lock) == ("1.6.6", "1.6.5")
