"""The state directory of the AD write path.

The plans, the approvals and the receipts live under the state directory
of Newton, in directories of their own.  Every file is written atomically
and with mode 0600, and the write goes through the state-path check of
the repository, so a plan can never land outside the state directory or
in a place another user may read.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from ... import receipts as _receipts


#: The plan id of an AD change: 32 lowercase hexadecimal characters.
PLAN_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def state_dir() -> Path:
    """The state directory of Newton."""
    return Path(
        os.environ.get("NEWTON_STATE_DIR", "~/.local/state/newton")
    ).expanduser()


def plans_dir() -> Path:
    """The directory the AD plans live in."""
    return state_dir() / "ad-plans"


def receipts_dir() -> Path:
    """The directory the AD receipts live in."""
    return state_dir() / "ad-receipts"


def recipes_state_dir() -> Path:
    """The directory the AD recipe records live in.

    The records of the recipes are no plans: a plan of a step of a recipe
    is never written under ``ad-plans/``, so the apply of the AD change
    tools cannot pick it up.
    """
    return state_dir() / "ad-recipes"


def _checked_id(plan_id: str) -> str:
    """The plan id, when it may be used as a file name."""
    if not isinstance(plan_id, str) or PLAN_ID_RE.fullmatch(plan_id) is None:
        raise ValueError(
            "the plan id must be 32 lowercase hexadecimal characters"
        )
    return plan_id


def plan_path(plan_id: str) -> Path:
    """The path of one plan."""
    return plans_dir() / f"{_checked_id(plan_id)}.json"


def approval_path(plan_id: str) -> Path:
    """The path of the approval of one plan, beside the plan."""
    return plans_dir() / f"{_checked_id(plan_id)}.approval.json"


def receipt_path(plan_id: str) -> Path:
    """The path of the receipt of one plan."""
    return receipts_dir() / f"{_checked_id(plan_id)}.json"


def recipe_path(recipe_id: str) -> Path:
    """The path of the record of one recipe."""
    return recipes_state_dir() / f"{_checked_id(recipe_id)}.json"


def recipe_approval_path(recipe_id: str) -> Path:
    """The path of the approval of one recipe, beside the record."""
    return recipes_state_dir() / f"{_checked_id(recipe_id)}.approval.json"


def recipe_pending_path(recipe_id: str) -> Path:
    """The path of the pending marker of one recipe.

    The marker is written when an apply of the recipe starts: a recipe
    that holds one was applied, or its apply is under way.
    """
    return recipes_state_dir() / f"{_checked_id(recipe_id)}.pending.json"


def recipe_receipt_path(recipe_id: str) -> Path:
    """The path of the receipt of one recipe."""
    return recipes_state_dir() / f"{_checked_id(recipe_id)}.receipt.json"


def write_json(path: Path, value: Any) -> None:
    """Write one JSON file atomically, with mode 0600, and sync it to the
    disk: the file before the rename, then its directory and every
    directory above it to the root, so the new file survives a power cut
    once this returns."""
    refusal = _receipts.check_state_write_path(path, state_dir())
    if refusal is not None:
        raise OSError(refusal)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    # Every directory from this one to the root holds the entry of the one
    # below it, and each is synced on every write, whoever created it: a
    # check of which step made which directory broke twice.
    root = state_dir().parent
    for synced in (path.parent, *path.parent.parents):
        try:
            directory = os.open(synced, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            if synced.is_relative_to(root):
                raise
            # kiss: a directory above the state directory's parent that
            # cannot be opened (no read right) is not Newton's; skipped.
            continue
        try:
            os.fsync(directory)
        except OSError:
            if synced.is_relative_to(root):
                raise
        finally:
            os.close(directory)


def read_json(path: Path) -> Any:
    """Read one JSON file.  A file nested too deep to decode is a ValueError.

    How deep is too deep follows the stack on Python 3.14, so a deep file can
    also decode: every caller checks the shape of what it gets.
    """
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except RecursionError:
        raise ValueError("JSON nested too deep") from None
