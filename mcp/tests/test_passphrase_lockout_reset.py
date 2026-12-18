"""A correct passphrase clears the wrong-answer count.

Wrong passphrases are counted where the lock is on (the in-client dialog,
`newton-rpcd owner-check`, `newton-approve ad-change`).  A correct one must
clear that count, or typos weeks apart add up to a lock for the life of the
install.  The TOTP branch already did this; the passphrase paths did not.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from newton_mcp import approval_proof, approve
from newton_mcp.approve import proof as approve_proof


DEVICE = "lab-r1"


@pytest.fixture(autouse=True)
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _misses(device: str) -> int:
    record, unreadable = approval_proof._load_lockout(device)
    assert not unreadable
    return 0 if record is None else record["misses"]


def _ask(monkeypatch: pytest.MonkeyPatch, status: str) -> tuple[str | None, str | None]:
    monkeypatch.setattr(approve_proof, "_getpass", lambda prompt: "some passphrase")
    key = "ab" * 32 if status == approval_proof.PASS_OK else None
    monkeypatch.setattr(
        approval_proof, "verify_passphrase", lambda *args: (status, key)
    )
    return approve._ask_proof(DEVICE, approve.LEVEL_PASSPHRASE, None)


def test_a_correct_passphrase_clears_the_count_where_the_lock_is_on(monkeypatch):
    for _ in range(2):
        key, refusal = _ask(monkeypatch, approval_proof.PASS_WRONG)
        assert key is None and refusal is not None
    assert _misses(DEVICE) == 2

    key, refusal = _ask(monkeypatch, approval_proof.PASS_OK)
    assert refusal is None and key == "ab" * 32
    assert _misses(DEVICE) == 0

    # two more typos after the success do not lock
    for _ in range(2):
        _ask(monkeypatch, approval_proof.PASS_WRONG)
    assert approval_proof.lock_remaining(DEVICE) == 0
    assert _misses(DEVICE) == 2


def test_every_wrong_passphrase_counts(monkeypatch):
    """Blind review B19 (2026-12-12): the newton-approve terminal counts a
    wrong passphrase as the dialog and the owner-run do; it used to count
    nothing there."""
    _ask(monkeypatch, approval_proof.PASS_WRONG)
    assert _misses(DEVICE) == 1


# --- the lockout never fails open (blind review B8, 2026-12-12) -------------


@pytest.mark.parametrize("name", ["lock_remaining", "record_failure"])
def test_a_lockout_store_that_fails_locks_and_never_waves_through(monkeypatch, name):
    """approval_proof fails closed on a record it cannot read; the wrappers
    in approve.py must too: an error is a lock, never "0 s left"."""
    def broken(*args, **kwargs):
        raise OSError("state directory gone")

    monkeypatch.setattr(approval_proof, name, broken)
    wrapper = approve._lock_remaining if name == "lock_remaining" else approve._record_failure
    assert wrapper(DEVICE) == approval_proof.LOCK_BASE_S


def test_two_wrong_answers_at_once_both_count(monkeypatch):
    """The read-modify-write of the count holds a lock: two failures that
    run at the same time are two misses, not one."""
    import threading
    import time

    real_load = approval_proof._load_lockout

    def slow_load(device):
        loaded = real_load(device)
        time.sleep(0.3)  # both callers have read the old count by now
        return loaded

    monkeypatch.setattr(approval_proof, "_load_lockout", slow_load)
    threads = [threading.Thread(target=approval_proof.record_failure, args=(DEVICE,)) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    monkeypatch.setattr(approval_proof, "_load_lockout", real_load)
    assert _misses(DEVICE) == 2
