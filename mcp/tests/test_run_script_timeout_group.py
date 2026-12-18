"""A change-script run that hits the server's time limit leaves nothing
behind: every process the script started is ended with it, so no ssh
session keeps talking to the router or writing a backup after the call
has returned."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

from newton_mcp import server
from newton_mcp.inventory import Device


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie is already ended
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


def test_timeout_ends_the_scripts_children(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "scripts").mkdir(parents=True)
    pidfile = tmp_path / "child.pid"
    script = home / "scripts" / "owrt-change.sh"
    script.write_text(
        "#!/bin/bash\n"
        f"sleep 60 & echo $! > {pidfile}\n"
        "wait\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("NEWTON_HOME", str(home))
    service = object.__new__(server.NewtonService)
    device = Device("x", "openwrt", "host", "root")
    with pytest.raises(subprocess.TimeoutExpired):
        service.run_script(device, "backup", timeout=1)
    pid = int(pidfile.read_text())
    try:
        deadline = time.monotonic() + 3
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _alive(pid), "the script's child outlived the time limit"
    finally:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass


def test_backup_timeout_text_does_not_invite_a_blind_retry():
    from newton_mcp.service.texts import BACKUP_TIMEOUT_ERROR

    assert "ask the owner" in BACKUP_TIMEOUT_ERROR
    assert "try again" not in BACKUP_TIMEOUT_ERROR
