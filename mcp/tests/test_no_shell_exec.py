"""The MCP server invokes programs only with argv lists, never a shell."""

from __future__ import annotations

import ast
import shutil
from pathlib import Path

import pytest


PACKAGE = Path(__file__).resolve().parents[1] / "newton_mcp"


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _is_string(node: ast.AST) -> bool:
    """A str literal or an f-string: a command a shell would read."""
    if isinstance(node, ast.JoinedStr):
        return True
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _violations(root: Path) -> list[str]:
    found: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            called = _name(node.func)
            if called in {"os.system", "os.popen"}:
                found.append(f"{path}:{node.lineno}: {called}")
                continue
            if called and called.split(".")[-1] == "create_subprocess_shell":
                found.append(f"{path}:{node.lineno}: {called}")
                continue
            if any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            ):
                found.append(f"{path}:{node.lineno}: shell=True")
                continue
            if (
                called
                and called.startswith("subprocess.")
                and node.args
                and _is_string(node.args[0])
            ):
                found.append(f"{path}:{node.lineno}: {called} takes a string command")
                continue
            if called and called.startswith("subprocess."):
                # The command may also come in by keyword: subprocess.run
                # takes the command as its first argument, and that
                # argument is named "args".
                for keyword in node.keywords:
                    if keyword.arg == "args" and _is_string(keyword.value):
                        found.append(
                            f"{path}:{node.lineno}: {called} takes a string command"
                        )
                        break
    return found


def test_every_server_subprocess_uses_an_argv_list() -> None:
    assert _violations(PACKAGE) == []


def _copy_with_plant(tmp_path: Path, name: str, text: str) -> tuple[Path, Path]:
    """A copy of the package with one planted module in it."""
    package = tmp_path / "newton_mcp"
    shutil.copytree(PACKAGE, package, ignore=shutil.ignore_patterns("__pycache__"))
    planted = package / f"{name}.py"
    planted.write_text(text, encoding="utf-8")
    return package, planted


def test_the_scan_rejects_a_planted_shell_true(tmp_path: Path) -> None:
    """A copy of the package with one shell=True in it is refused."""
    package, planted = _copy_with_plant(
        tmp_path,
        "planted",
        "import subprocess\nsubprocess.run(['true'], shell=True)\n",
    )

    found = _violations(package)
    assert found == [f"{planted}:2: shell=True"], found


#: Every form the scan refuses, and the word its finding carries.
SHELL_FORMS = [
    ("shell_true", "import subprocess\nsubprocess.run(['true'], shell=True)\n", "shell=True"),
    ("os_system", "import os\nos.system('true')\n", "os.system"),
    ("os_popen", "import os\nos.popen('true')\n", "os.popen"),
    (
        "subprocess_shell",
        "import asyncio\nasyncio.create_subprocess_shell('true')\n",
        "create_subprocess_shell",
    ),
    ("string_command", "import subprocess\nsubprocess.run('true')\n", "string command"),
    (
        "string_command_keyword",
        "import subprocess\nsubprocess.run(args='cmd')\n",
        "string command",
    ),
]


@pytest.mark.parametrize("name,text,word", SHELL_FORMS)
def test_the_scan_refuses_every_form_of_a_shell(
    name: str, text: str, word: str, tmp_path: Path
) -> None:
    """Each refused form is found in a copy of the package."""
    package, planted = _copy_with_plant(tmp_path, name, text)

    found = _violations(package)
    assert len(found) == 1, found
    assert found[0].startswith(f"{planted}:2:"), found
    assert word in found[0], found
