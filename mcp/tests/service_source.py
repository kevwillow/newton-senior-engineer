"""The source of NewtonService for the AST guards: server.py and the mixins it inherits.

NewtonService's methods live in server.py and in the service/ mixin classes it
inherits. A guard that reads only server.py would not find a moved method, and
would silently skip any code in a mixin. These helpers read every class in
NewtonService's method resolution order, so a guard checks the code that runs.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from newton_mcp import server


def service_classes() -> list[type]:
    """NewtonService and every class it inherits, in method resolution order."""
    return [cls for cls in server.NewtonService.__mro__ if cls is not object]


def service_files() -> list[Path]:
    """The source file of each class in service_classes(), once each."""
    files: list[Path] = []
    for cls in service_classes():
        path = Path(inspect.getfile(cls))
        if path not in files:
            files.append(path)
    assert files and files[0] == Path(server.__file__)
    return files


def service_trees() -> list[ast.Module]:
    """The parsed source of every file in service_files()."""
    return [ast.parse(path.read_text(encoding="utf-8")) for path in service_files()]


def service_source() -> str:
    """The text of every file in service_files(), joined."""
    return "\n".join(path.read_text(encoding="utf-8") for path in service_files())


def service_method(name: str) -> ast.FunctionDef:
    """The definition of NewtonService.<name> that Python calls (the first in the MRO)."""
    for cls in service_classes():
        tree = ast.parse(Path(inspect.getfile(cls)).read_text(encoding="utf-8"))
        for statement in tree.body:
            if not isinstance(statement, ast.ClassDef) or statement.name != cls.__name__:
                continue
            for member in statement.body:
                if isinstance(member, ast.FunctionDef) and member.name == name:
                    return member
    raise AssertionError(f"NewtonService.{name} not found")
