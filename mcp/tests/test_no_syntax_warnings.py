"""No module of newton_mcp has an invalid escape sequence (cold review 2026-12-12).

Python 3.12 warns about one (a SyntaxWarning) and a later Python refuses it; an invalid
escape inside a string of PowerShell or shell text is a byte the reader cannot trust."""

from __future__ import annotations

import warnings
from pathlib import Path

import newton_mcp

ROOT = Path(newton_mcp.__file__).parent


def test_every_module_compiles_without_a_syntax_warning() -> None:
    noisy = []
    for path in sorted(ROOT.rglob("*.py")):
        with warnings.catch_warnings():
            warnings.simplefilter("error", SyntaxWarning)
            try:
                compile(path.read_text(encoding="utf-8"), str(path), "exec")
            except SyntaxError as exc:
                noisy.append(f"{path.relative_to(ROOT)}: {exc.msg}")
    assert noisy == []
