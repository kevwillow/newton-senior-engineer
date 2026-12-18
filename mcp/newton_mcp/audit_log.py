"""The MCP audit log, the on-disk error log, and a script's combined output.

Moved from server.py unchanged; server.py re-exports these names.
"""

from __future__ import annotations

import os
import subprocess
import traceback
from datetime import datetime, timezone

from . import receipts as _receipts
from . import redact as _redact
from .inventory import oneline, state_dir


def write_audit(
    tool: str,
    device: str,
    result: str,
    *,
    dur_ms: int | None = None,
    size: int | None = None,
) -> None:
    """Best-effort audit that also works when inventory loading fails.

    The state directory (when this code creates it) and the audit log file
    are opened with mode 0o700 and 0o600 respectively so the audit log
    cannot leak across users on a shared host.

    A tool call (call_tool) also records what it cost: ``dur_ms=`` the
    time the call took and ``bytes=`` the size of its result as JSON,
    the text the model reads.  They are the line's last two fields, after
    the result, so the line still starts as it always did.
    """
    try:
        root = state_dir()
        if _receipts.check_state_write_path(root, root) is not None:
            return
        created = not root.exists()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if created:
            os.chmod(root, 0o700)
        cost = ""
        if dur_ms is not None and size is not None:
            cost = f" dur_ms={int(dur_ms)} bytes={int(size)}"
        line = (
            f"{datetime.now(timezone.utc).isoformat()} "
            f"tool={oneline(tool)} device={oneline(device)} result={oneline(result)}"
            f"{cost}\n"
        )
        fd = os.open(
            str(root / "mcp-audit.log"),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass


def _log_unexpected_error(tool: str, device: str) -> None:
    """Best-effort on-disk traceback for the generic ``except Exception`` branch.

    The model still sees only ``{"error": "internal server error"}``; this
    helper exists so an operator can recover the real cause from a hidden
    crash (e.g. a missing manifest).  Any failure here must be silent:
    call_tool returns the standard error regardless.
    """
    try:
        root = state_dir()
        if _receipts.check_state_write_path(root, root) is not None:
            return
        created = not root.exists()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if created:
            os.chmod(root, 0o700)
        entry = (
            f"{datetime.now(timezone.utc).isoformat()} "
            f"tool={oneline(tool)} device={oneline(device)}\n"
            f"{_redact.redact_text(traceback.format_exc())}\n\n"
        )
        fd = os.open(
            str(root / "mcp-errors.log"),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(entry)
    except Exception:
        pass


def script_log(cp: subprocess.CompletedProcess[str]) -> str:
    return (cp.stdout or "") + (cp.stderr or "")
