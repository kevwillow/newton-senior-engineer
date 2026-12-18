"""Names every part of the approve package shares: the id patterns, the state directory, the refusal and the recovery prefix.

Moved from approve.py unchanged; approve/__init__.py re-exports each.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")


def state_dir() -> Path:
    return Path(os.environ.get("NEWTON_STATE_DIR", "~/.local/state/newton")).expanduser()


#: The prefix of the line that tells the owner what happens to the change
#: when Newton loses contact in the middle of the apply.  It is Newton's
#: own fact, so it never carries the agent marker.
RECOVERY_PREFIX = "If Newton loses contact: "


class ApprovalRefused(Exception):
    """The approval was refused; the message is what newton-approve says.

    WHY an exception: the terminal path and the in-client dialog
    run the same checks, so a refusal has to carry the exact wording both
    of them show the owner.  The message is the whole text that follows
    the ``newton-approve: `` prefix, so the terminal path prints it back
    byte for byte and the dialog shows the same words.
    """


PLAN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
