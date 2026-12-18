"""A lockout record Newton cannot use is named, never reported as wrong answers.

2.0.0 pre-release fix 2 (role review, 2026-12-16): an
unreadable lock record was reported as "too many wrong answers; try again
in N min" with zero wrong answers given, and when the record could not be
rewritten either, waiting never cleared it.  The lock still fails closed;
only the words change: they name the file and say how to fix it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import newton_mcp
from newton_mcp import approval_proof, approve


DEVICE = "lab-r1"


@pytest.fixture(autouse=True)
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _record(state: Path) -> Path:
    return state / "lockout" / f"{DEVICE}.json"


def test_no_record_is_no_lock() -> None:
    assert approve._lock_refusal(DEVICE) == (0, "")


def test_a_real_lock_still_says_wrong_answers() -> None:
    for _ in range(approval_proof.LOCK_FREE_MISSES):
        approval_proof.record_failure(DEVICE)

    remaining, text = approve._lock_refusal(DEVICE)

    assert remaining > 0
    assert text.startswith("too many wrong answers; try again in ")


def test_a_damaged_record_is_named_and_still_locks(state: Path) -> None:
    path = _record(state)
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")

    remaining, text = approve._lock_refusal(DEVICE)

    assert remaining == approval_proof.LOCK_BASE_S
    assert "wrong answers" not in text.replace("no wrong answer", "")
    assert str(path) in text
    assert "could not be read" in text
    assert "try again in 5 min" in text
    # the replacement is a real lock that ends: waiting works
    record, unreadable = approval_proof._load_lockout(DEVICE)
    assert not unreadable and record is not None


def test_a_record_that_cannot_be_used_says_how_to_fix_it(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> int:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(approval_proof, "lock_state", broken)

    remaining, text = approve._lock_refusal(DEVICE)

    # fail closed: still a lock
    assert remaining > 0
    assert "wrong answers" not in text
    assert "try again in" not in text
    assert str(_record(state)) in text
    assert "Permission denied" in text
    assert "newton user" in text and "remove it" in text


def test_lock_remaining_keeps_its_contract(state: Path) -> None:
    path = _record(state)
    path.parent.mkdir(parents=True)
    path.write_text("[]", encoding="utf-8")

    assert approval_proof.lock_remaining(DEVICE) == approval_proof.LOCK_BASE_S


def test_no_caller_writes_its_own_wrong_answers_text() -> None:
    """Every lock check goes through _lock_refusal, so none can print the
    wrong-answers text for a record it could not read."""
    root = Path(newton_mcp.__file__).parent
    offenders = [
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if "too many wrong answers" in path.read_text(encoding="utf-8")
    ]
    assert offenders == ["approve/proof.py"]


def test_a_retry_during_the_replaced_lock_still_says_why(state: Path) -> None:
    """The replacement lock is marked, so every check while it runs says no
    wrong answer was counted, not only the first."""
    path = _record(state)
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")

    approve._lock_refusal(DEVICE)
    remaining, text = approve._lock_refusal(DEVICE)

    assert remaining > 0
    assert text.startswith("the wrong-answer record ")
    assert "no wrong answer was counted" in text


def test_a_wrong_answer_after_the_replacement_is_a_real_lock(state: Path) -> None:
    """Once a wrong answer is counted on top of the replaced record, the
    mark goes: what follows is the ordinary wrong-answer lock."""
    path = _record(state)
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    approve._lock_refusal(DEVICE)

    approval_proof.record_failure(DEVICE)
    remaining, text = approve._lock_refusal(DEVICE)

    assert remaining > 0
    assert text.startswith("too many wrong answers; try again in ")
    # the lock schedule is unchanged: the replacement still counts as lock 1
    record, unreadable = approval_proof._load_lockout(DEVICE)
    assert not unreadable and record is not None and record["locks"] == 1
