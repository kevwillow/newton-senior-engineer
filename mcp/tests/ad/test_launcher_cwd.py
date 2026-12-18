"""The AD setup and discover launchers ignore the caller's working directory.

The owner runs them from the directory that holds the key files.  Python
code placed there (a ``newton_mcp`` package) must not run in place of the
code of the install.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[3] / "scripts"


@pytest.mark.parametrize("launcher", ["newton-ad-setup", "newton-ad-discover"])
def test_a_package_in_the_working_directory_does_not_run(
    tmp_path: Path, launcher: str
) -> None:
    marker = tmp_path / "ran"
    package = tmp_path / "newton_mcp"
    package.mkdir()
    (package / "__init__.py").write_text(
        f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8"
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("PYTHONPATH", "PYTHONSAFEPATH")
    }
    subprocess.run(
        [str(SCRIPTS / launcher), "--help"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert not marker.exists()
