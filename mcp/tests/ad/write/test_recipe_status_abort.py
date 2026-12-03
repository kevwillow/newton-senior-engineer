"""The status and the abort of an Active Directory recipe (1.6.2).

The status of a recipe says where it stands: planned, approved, running,
finished or interrupted, and what every step of it reads.  The state of
every step comes from the domain controller: the receipt of a step is a
file the agent may write, so it never decides a state, and the status
shows it as the receipt state of the step.  The status writes nothing.

The abort of a recipe puts the steps that are still armed back, in
reverse, and it confirms nothing.  A recipe that the domain controller
holds confirmed for every one of its steps is refused: the owner plans
the reverse changes.  A recipe that never ran is cancelled, so it can
never be applied later.  The approval of the recipe is deleted on every
path, so no token of it stays on the disk.

A run that a restart cut off is aborted when the server starts: the
steps that are armed are put back, the approval of the recipe is deleted
and no token of it stays on the disk.

The record of the recipe is checked the way the run checks it, and the
platform of the device is checked too: a recipe of a device that is not
a Samba write entry is refused before anything goes out.

The record of a recipe is a file the agent may write, so its own digest
proves nothing: the digest of a step is the digest of the step, and the
agent may write the step and its digest.  When the approval of the owner
is still on the disk, the record is checked against it the way the run
checks it: a record that is not the record the owner approved is refused
with the words the run refuses it with, and nothing goes out.

The answer of an abort or of a recovery that does not put every step back
names the backstop of the domain controller: whatever is still armed
there is undone when its undo window ends.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
from typing import Any

import harness
import pytest

from newton_mcp.ad.write import plan as ad_plan
from newton_mcp.ad.write import recipe as ad_recipe
from newton_mcp.ad.write import recipe_apply
from newton_mcp.ad.write import request
from newton_mcp.ad.write import store
from newton_mcp.ad.write.errors import WriteError

from test_recipe_apply import (  # type: ignore[import-not-found]
    Fake,
    FakeClock,
    RECIPE_ID,
    _apply_recipe,
    _approval,
    _devices,
    _lab,
    _record,
    _run,
    _written,
)


#: The groups of the lab: the account of the third step is in both.
GROUPS = {
    "engineering": ("119619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1108"),
    "sales": ("229619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1109"),
}

#: The third group of the abort tests: the account is in it too.
SUPPORT = ("319619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1110")


def _abort_lab() -> harness.Lab:
    """The lab of the abort tests: the account is in three groups.

    The undo of a step of the lab checks the version of the object it
    wrote, so two steps that write the same object cannot both be put
    back: the steps of the recipe of the abort tests touch three groups
    and the account, never the same object twice.
    """
    lab = _lab()
    guid, sid = SUPPORT
    lab.add_group(guid=guid, sid=sid, sam="support", members=[harness.SEED_GUID])
    return lab


def _abort_record(lab: harness.Lab, devices: dict[str, Any], *, count: int = 4) -> dict[str, Any]:
    """The record of the recipe of the abort tests."""
    steps = []
    for index, (verb, names) in enumerate(
        (
            ("disable", ["seed-asrep"]),
            ("member-remove", ["engineering", "seed-asrep"]),
            ("member-remove", ["sales", "seed-asrep"]),
            ("member-remove", ["support", "seed-asrep"]),
        )[:count]
    ):
        plan = ad_plan.build_plan(
            harness.DOMAIN,
            verb,
            names,
            None,
            window=ad_recipe.RECIPE_WINDOW_S,
            recipe_id=RECIPE_ID,
            send=lab.send,
            devices=devices,
        )
        plan["step"] = index
        steps.append(plan)
    return {
        "v": 1,
        "recipe_id": RECIPE_ID,
        "recipe": {
            "name": "ad-offboard-user",
            "version": 1,
            "sha256": "0" * 64,
            "title": "Offboard a user",
        },
        "device": harness.DOMAIN,
        "pdc": steps[0]["pdc"],
        "window": ad_recipe.RECIPE_WINDOW_S,
        "values": {"user": "seed-asrep"},
        "steps": steps,
        "created_at": "2026-11-28T00:00:00+00:00",
    }


def _hold_the_lock(recipe_id: str = RECIPE_ID) -> int:
    """Hold the lock of the recipe, as a run of it would.

    The descriptor is open: the caller closes it.
    """
    path = store.recipes_state_dir() / f".{recipe_id}.lock"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return descriptor


def _cut_off(
    record: dict[str, Any],
    approval: dict[str, Any],
    fake: Fake,
    clock: FakeClock,
    devices: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    *,
    after: int,
) -> None:
    """Cut a run off after ``after`` steps.

    The steps that went out stay armed at the domain controller, the
    marker of the run stays on the disk and no receipt of the run is
    written: the state of a run that a crash or a restart cut off.  The
    approval of the recipe is on the disk again, as a hard kill leaves
    it there.
    """
    applies: list[str] = []

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] == "apply":
            applies.append(str(body["txid"]))
            if len(applies) > after:
                raise KeyboardInterrupt()
        if body["mode"] == "confirm" and after >= len(record["steps"]):
            # every step is armed: the run is cut off at its first confirm
            raise KeyboardInterrupt()

    fake.fault = fault
    # a crash does not put the steps back: the cleanup of the run never ran
    monkeypatch.setattr(recipe_apply._Run, "cleanup", lambda self: None)
    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)
    store.write_json(
        store.recipe_approval_path(str(record["recipe_id"])), dict(approval)
    )


def _states_after(after: int) -> list[str]:
    """The states of the steps of a recipe whose run was cut off after
    ``after`` steps, once the abort put the armed ones back.

    The state of a step is the state the domain controller holds for it:
    the step the run was cut off in never reached the controller, so it
    reads not_sent, as the steps after it do.
    """
    states = []
    for index in range(4):
        if index < after:
            states.append("undone")
        else:
            states.append("not_sent")
    return states


# ---- the status ----------------------------------------------------------


def test_the_status_of_a_recipe_that_was_planned_says_planned() -> None:
    """The recipe was planned and nothing else: the status says so, and
    every step of it reads not sent."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    store.write_json(store.recipe_path(str(record["recipe_id"])), dict(record))

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=Fake(lab), devices=devices
    )

    assert result["result"] == "ok"
    assert result["recipe_id"] == RECIPE_ID
    assert result["phase"] == "planned"
    assert result["phase"] in recipe_apply.PHASES
    assert "outcome" not in result
    assert [one["state"] for one in result["steps"]] == ["not_sent"] * 4
    assert [one["verb"] for one in result["steps"]] == [
        "disable",
        "member-remove",
        "member-remove",
        "move",
    ]


def test_the_status_of_an_approved_recipe_says_approved() -> None:
    """The recipe was approved and never ran: the status says so."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=Fake(lab), devices=devices
    )

    assert result["phase"] == "approved"
    assert [one["state"] for one in result["steps"]] == ["not_sent"] * 4


def test_the_status_of_a_running_recipe_says_running() -> None:
    """A run of the recipe is under way: the marker of the run is on the
    disk and the lock of the recipe is held."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))
    store.write_json(
        store.recipe_pending_path(RECIPE_ID),
        {"v": 1, "recipe_id": RECIPE_ID, "steps": []},
    )
    lock = _hold_the_lock()
    try:
        result = recipe_apply.recipe_status(
            harness.DOMAIN, RECIPE_ID, send=Fake(lab), devices=devices
        )
    finally:
        os.close(lock)

    assert result["phase"] == "running"


def test_the_status_of_a_finished_recipe_says_finished_and_confirmed() -> None:
    """The run finished and every step of it was confirmed: the status
    names the outcome and the state of every step."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _run(record, _approval(record), fake, clock, devices)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=fake, devices=devices
    )

    assert result["phase"] == "finished"
    assert result["outcome"] == "confirmed"
    assert [one["state"] for one in result["steps"]] == ["confirmed"] * 4
    # the state of every step comes from the domain controller
    assert [body["txid"] for body in fake.requests("status")] == [
        step["txid"] for step in record["steps"]
    ]


def test_the_status_of_an_aborted_recipe_says_finished_and_aborted() -> None:
    """The run stopped on a step the domain controller refused: the steps
    that were armed were put back, and the status says the recipe was
    aborted.

    The refused step reads unknown: the controller holds no state of the
    change that Newton knows, so nothing says that it changed nothing.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    # the group of the third step changed under the run
    lab.helpers["win-dc1"].objects[GROUPS["sales"][0]]["members"] = []

    _run(record, _approval(record), fake, clock, devices)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=fake, devices=devices
    )

    assert result["phase"] == "finished"
    assert result["outcome"] == "aborted"
    assert [one["state"] for one in result["steps"]] == [
        "undone",
        "undone",
        "unknown",
        "not_sent",
    ]
    # the receipt of the refused step is shown, but it decides nothing
    assert result["steps"][2]["receipt_state"] == "conflict"


def test_the_status_of_a_recipe_whose_run_was_cut_off_says_interrupted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run was cut off: the marker of the run is on the disk, the lock
    of the recipe is free and no receipt of the run was written."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=fake, devices=devices
    )

    assert result["phase"] == "interrupted"
    assert "outcome" not in result
    # the steps that went out are still armed at the controller
    assert [one["state"] for one in result["steps"]] == [
        "armed",
        "armed",
        "not_sent",
        "not_sent",
    ]


def test_the_status_of_a_held_step_reads_the_record_of_the_controller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The step is held: its receipt says so, and the record of the domain
    controller says the change is still armed there."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=1)
    status_fake = Fake(lab)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
    )

    assert result["steps"][0]["state"] == "armed"
    assert result["steps"][0]["dc_state"] == "armed"
    assert result["steps"][0]["receipt_state"] == "held"
    assert result["steps"][2]["dc_state"] == "not_found"
    # the status reads the record of the controller and writes nothing
    assert [body["txid"] for body in status_fake.requests("status")] == [
        step["txid"] for step in record["steps"]
    ]
    assert status_fake.requests("apply") == []
    assert status_fake.requests("confirm") == []
    assert status_fake.requests("abort") == []


def test_the_status_of_a_recipe_of_another_domain_is_refused() -> None:
    """The device is not the device of the record: the status refuses it
    with the same words the run refuses it with."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))

    with pytest.raises(WriteError) as caught:
        recipe_apply.recipe_status("win-dc2", RECIPE_ID, devices=devices)

    assert str(caught.value) == "the recipe belongs to another domain"


def test_the_status_of_a_recipe_id_that_names_no_record_is_refused() -> None:
    """The id names no recipe: the status refuses it."""
    lab = _lab()
    devices = _devices(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.recipe_status(harness.DOMAIN, "c" * 32, devices=devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"


def test_the_status_carries_no_token_no_digest_and_no_path() -> None:
    """The answer of the status names the states of the steps and nothing
    else: no token, no digest and no path of the state directory."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _run(record, _approval(record), fake, clock, devices)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=fake, devices=devices
    )

    text = repr(result)
    for step in record["steps"]:
        assert step["plan_id"] not in text
        assert step["txid"] not in text
    assert "token" not in text
    assert "digest" not in text
    assert str(store.state_dir()) not in text


# ---- the abort -----------------------------------------------------------


@pytest.mark.parametrize("after", [1, 2, 3, 4])
def test_the_abort_puts_the_armed_steps_back_in_reverse(
    after: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The run was cut off after a step: the abort puts that step and the
    ones before it back, in reverse, and sends nothing else."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=after)
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert [body["txid"] for body in abort_fake.requests("abort")] == [
        step["txid"] for step in reversed(record["steps"][:after])
    ]
    assert abort_fake.requests("apply") == []
    assert abort_fake.requests("confirm") == []
    assert result["result"] == "ok"
    assert result["outcome"] == "aborted"
    assert [one["state"] for one in result["steps"]] == _states_after(after)
    # the receipt of the recipe says what the abort did
    receipt = store.read_json(store.recipe_receipt_path(RECIPE_ID))
    assert receipt["outcome"] == "aborted"
    # the marker of the run is gone and the approval of the recipe is deleted
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    assert not store.recipe_approval_path(RECIPE_ID).exists()


def test_an_abort_during_a_run_is_refused_and_nothing_is_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run of the recipe is under way: the abort is refused, and nothing
    goes out."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)
    abort_fake = Fake(lab)
    lock = _hold_the_lock()
    try:
        with pytest.raises(WriteError) as caught:
            recipe_apply.abort_recipe(
                harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
            )
    finally:
        os.close(lock)

    assert str(caught.value) == "another run of this recipe is going on this host"
    assert abort_fake.sent == []


def test_a_failing_abort_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The abort of the second step failed: the first step is put back
    anyway, and the outcome says the abort did not finish cleanly."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)
    abort_fake = Fake(lab)

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "abort" and body["txid"] == record["steps"][1]["txid"]:
            raise RuntimeError("the sender of the test broke")
        return None

    abort_fake.answer = answer

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert [body["txid"] for body in abort_fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert result["result"] == "error"
    assert result["outcome"] == "partial"
    assert [one["state"] for one in result["steps"]] == [
        "undone",
        "abort_failed",
        "not_sent",
        "not_sent",
    ]
    # the step that may stay written is named with its reverse change
    assert [one["step"] for one in result["reverse"]] == [1]


def test_the_abort_of_a_confirmed_recipe_is_refused_with_the_reverse_list() -> None:
    """The recipe was confirmed: the abort refuses it, names the reverse
    changes of its steps and sends nothing."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _run(record, _approval(record), fake, clock, devices)
    # the owner approved the recipe again: the abort must delete it
    store.write_json(
        store.recipe_approval_path(RECIPE_ID), dict(_approval(record))
    )
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert result["result"] == "error"
    assert result["message"] == (
        "this recipe is confirmed; plan the reverse changes to undo it"
    )
    assert [one["step"] for one in result["reverse"]] == [0, 1, 2, 3]
    assert [one["reverse"] for one in result["reverse"]] == [
        "enable",
        "member-add",
        "member-add",
        "a move back to the parent of the before-image",
    ]
    assert abort_fake.requests("abort") == []
    assert abort_fake.requests("confirm") == []
    # the approval of the recipe is deleted even on this path
    assert not store.recipe_approval_path(RECIPE_ID).exists()


def test_the_abort_of_a_recipe_that_never_ran_cancels_it() -> None:
    """The recipe was approved and never ran: the abort deletes the
    approval, writes the receipt of the recipe and the recipe can never
    be applied after that."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert result["outcome"] == "aborted"
    assert [one["state"] for one in result["steps"]] == ["not_sent"] * 4
    assert not store.recipe_approval_path(RECIPE_ID).exists()
    receipt = store.read_json(store.recipe_receipt_path(RECIPE_ID))
    assert receipt["outcome"] == "aborted"

    with pytest.raises(WriteError) as caught:
        _apply_recipe(harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices)

    assert str(caught.value) == (
        "this recipe has already run; read it with newton_ad_recipe_status"
    )
    assert abort_fake.requests("apply") == []


# ---- the recovery of the server start ------------------------------------


def test_the_recovery_puts_the_armed_steps_back_and_purges_the_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The server starts and finds the marker of a run that was cut off:
    the steps that are armed are put back, in reverse, the approval of the
    recipe is deleted and the receipt of the recipe is written."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)
    recovery_fake = Fake(lab)

    results = recipe_apply.recover_interrupted_recipes(
        send=recovery_fake, devices=devices
    )

    assert [body["txid"] for body in recovery_fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert recovery_fake.requests("confirm") == []
    assert [one["result"] for one in results] == ["ok"]
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    assert not store.recipe_approval_path(RECIPE_ID).exists()
    receipt = store.read_json(store.recipe_receipt_path(RECIPE_ID))
    assert receipt["outcome"] == "aborted"
    # no token of the approval is left on the disk
    assert list(store.recipes_state_dir().glob("*.approval.json")) == []


def test_the_recovery_leaves_a_recipe_whose_lock_is_held_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run of the recipe is under way: the recovery leaves the recipe
    alone, because the run owns it."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)
    recovery_fake = Fake(lab)
    lock = _hold_the_lock()
    try:
        results = recipe_apply.recover_interrupted_recipes(
            send=recovery_fake, devices=devices
        )
    finally:
        os.close(lock)

    assert results == []
    assert recovery_fake.sent == []
    assert store.recipe_pending_path(RECIPE_ID).exists()
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_the_recovery_leaves_a_recipe_without_a_marker_alone() -> None:
    """The recipe was planned and approved and never ran: the recovery
    leaves it alone, and its approval stays valid."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))
    recovery_fake = Fake(lab)

    results = recipe_apply.recover_interrupted_recipes(
        send=recovery_fake, devices=devices
    )

    assert results == []
    assert recovery_fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()
    assert not store.recipe_receipt_path(RECIPE_ID).exists()


def test_the_recovery_confirms_nothing_and_never_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The domain controller cannot be reached: the recovery says so in the
    list it returns and raises nothing."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the link of the test is down")

    results = recipe_apply.recover_interrupted_recipes(send=broken, devices=devices)

    assert [one["result"] for one in results] == ["error"]
    assert results[0]["message"] == recipe_apply.RECOVERY_ERROR_MESSAGE


# ---- the tools -----------------------------------------------------------


def test_the_status_and_the_abort_are_write_tools_of_the_ad_platforms() -> None:
    """The status and the abort of a recipe are write tools of the Active
    Directory platforms."""
    from newton_mcp.adapters import base

    assert "newton_ad_recipe_status" in base.AD_WRITE_TOOLS
    assert "newton_ad_abort_recipe" in base.AD_WRITE_TOOLS


def test_the_status_tool_answers_for_the_recipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tool of the status reads the recipe of the device."""
    import newton_mcp.server as server

    from test_recipe_apply import _inventory

    from newton_mcp.ad.write import transport

    _inventory(tmp_path, monkeypatch)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))

    def answer(target: Any, body: dict[str, Any]) -> dict[str, Any]:
        # the controller holds no record of the steps of the recipe
        return {"v": 1, "code": "not_found"}

    monkeypatch.setattr(transport, "send", answer)

    result = server.newton_ad_recipe_status("win-dc1", RECIPE_ID)

    assert result["result"] == "ok"
    assert result["phase"] == "approved"
    assert [one["state"] for one in result["steps"]] == ["not_sent"] * 4


def test_the_server_recovers_the_interrupted_recipes_once_at_its_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The server recovers the interrupted recipes once, when it starts."""
    import newton_mcp.server as server

    calls: list[int] = []

    def recover(**kwargs: Any) -> list[dict[str, Any]]:
        calls.append(1)
        return []

    monkeypatch.setattr(server._ad_recipe_apply, "recover_interrupted_recipes", recover)
    monkeypatch.setattr(server, "_AD_RECOVERY_DONE", False)
    monkeypatch.setattr(server.mcp, "run", lambda **kwargs: None)

    server.main()
    server.main()

    assert len(calls) == 1


def test_a_failed_recovery_is_logged_and_never_raised_into_the_tool_call(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The recovery failed: the server log carries a fixed line, and the
    tool call goes on."""
    import newton_mcp.server as server

    def broken(**kwargs: Any) -> list[dict[str, Any]]:
        raise RuntimeError("the state directory of the test is gone")

    monkeypatch.setattr(server._ad_recipe_apply, "recover_interrupted_recipes", broken)
    monkeypatch.setattr(server, "_AD_RECOVERY_DONE", False)
    monkeypatch.setattr(server.mcp, "run", lambda **kwargs: None)

    server.main()

    captured = capsys.readouterr()
    assert "the recovery of an interrupted AD recipe failed" in captured.err
    assert "the state directory of the test is gone" not in captured.err


# ---- the errors of this host before the run (fix: LOW-2) ------------------


def test_an_error_before_the_marker_says_the_approval_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run stopped on an error of this host before the marker of the
    run was written: nothing was sent, no marker was written and the
    approval of the recipe is kept."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()

    def broken(record: dict[str, Any]) -> None:
        raise RuntimeError("the host of the test broke")

    monkeypatch.setattr(recipe_apply, "_check_no_step_receipt", broken)

    with pytest.raises(WriteError) as caught:
        _run(record, _approval(record), fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host before it began: "
        "nothing was sent, no pending marker of the run was written, and the "
        "approval of the recipe is kept"
    )
    assert fake.sent == []
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_a_receipt_that_cannot_be_read_is_refused_with_a_fixed_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The receipts of the steps cannot be read on this host: the run says
    so in its own words and never raises the error of the host."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    real_exists = Path.exists

    def guarded(self: Path) -> bool:
        if self.parent.name == "ad-receipts":
            raise PermissionError("the receipts of the test cannot be read")
        return real_exists(self)

    monkeypatch.setattr(Path, "exists", guarded)

    with pytest.raises(WriteError) as caught:
        _run(record, _approval(record), fake, clock, devices)

    assert str(caught.value) == (
        "the state of this recipe could not be read on this host, so nothing "
        "was sent and the approval of the recipe is kept"
    )
    assert fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_a_recipe_that_already_ran_is_refused_with_the_status_tool() -> None:
    """The recipe already ran: the refusal names the tool that reads it."""
    assert "newton_ad_recipe_status" in recipe_apply.ALREADY_RUN


def test_the_partial_message_names_the_status_tool() -> None:
    """The answer of a run that did not finish cleanly names the tool that
    reads the recipe, and keeps its other sentences."""
    message = recipe_apply.PARTIAL_MESSAGE

    assert "newton_ad_recipe_status" in message
    assert "The recipe did not finish cleanly" in message
    assert "Plan the reverse changes listed here." in message


# ---- the token error of an interrupt before the run (fix: LOW-3) ----------


def test_an_interrupt_before_the_run_with_a_failed_delete_names_the_token_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run was interrupted between the marker of the run and the run
    itself, and the approval of the recipe could not be deleted: the
    receipt of the recipe says so, and the marker of the run stays."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()

    class _NoRun:
        """The run of the recipe never comes to exist."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise KeyboardInterrupt()

    monkeypatch.setattr(recipe_apply, "_Run", _NoRun)
    monkeypatch.setattr(
        recipe_apply,
        "_delete_approval",
        lambda recipe_id: recipe_apply.TOKEN_ERROR_MESSAGE,
    )

    with pytest.raises(KeyboardInterrupt):
        _run(record, _approval(record), fake, clock, devices)

    receipt = store.read_json(store.recipe_receipt_path(RECIPE_ID))
    assert receipt["recipe_id"] == RECIPE_ID
    assert receipt["outcome"] == "interrupted"
    assert receipt["token_error"] == recipe_apply.TOKEN_ERROR_MESSAGE
    assert receipt["pending"] is True
    assert store.recipe_pending_path(RECIPE_ID).exists()
    assert fake.sent == []


# ---- the state of a step comes from the domain controller (fix 1) ----------


def _armed_recipe(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[harness.Lab, dict[str, Any], dict[str, Any]]:
    """A recipe whose run was cut off with two steps armed at the
    controller.

    The steps that went out stay armed there, the marker of the run stays
    on the disk and the approval of the recipe is on the disk again.
    """
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)
    return lab, record, devices


def test_the_abort_puts_an_armed_step_back_whose_receipt_was_deleted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The receipt of the armed step was deleted: the abort reads the state
    of the step at the domain controller, puts it back and reads what the
    controller answered.

    The receipt of a step is a file the agent may write: it never says
    what the controller holds for the step.
    """
    lab, record, devices = _armed_recipe(monkeypatch)
    store.receipt_path(str(record["steps"][0]["plan_id"])).unlink()
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert [body["txid"] for body in abort_fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert [one["state"] for one in result["steps"]] == [
        "undone",
        "undone",
        "not_sent",
        "not_sent",
    ]


def test_the_abort_reads_the_state_of_the_step_from_the_answer_of_the_controller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The undo of the armed step restored nothing: the abort reads the
    state of the step from the answer of the controller, so the step reads
    undo_failed and it may stay written."""
    lab, record, devices = _armed_recipe(monkeypatch)
    store.receipt_path(str(record["steps"][0]["plan_id"])).unlink()
    abort_fake = Fake(lab)

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "abort" and body["txid"] == record["steps"][0]["txid"]:
            # the undo ran and left a conflict
            return {"v": 1, "code": "ok", "restored": False, "conflicts": ["x"]}
        return None

    abort_fake.answer = answer

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert [one["state"] for one in result["steps"]] == [
        "undo_failed",
        "undone",
        "not_sent",
        "not_sent",
    ]
    assert [one["step"] for one in result["reverse"]] == [0]


def test_the_status_of_an_armed_step_whose_receipt_was_deleted_reads_armed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The receipt of the armed step was deleted: the status reads the
    state of the step at the domain controller, so the step reads armed."""
    lab, record, devices = _armed_recipe(monkeypatch)
    store.receipt_path(str(record["steps"][0]["plan_id"])).unlink()
    status_fake = Fake(lab)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
    )

    assert result["steps"][0]["state"] == "armed"
    assert result["steps"][0]["dc_state"] == "armed"
    assert "receipt_state" not in result["steps"][0]


def test_a_controller_that_answers_nothing_leaves_every_step_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The domain controller cannot be reached: every step reads unknown,
    the abort is a partial one and every step is named with its reverse
    change.

    Nothing says that the steps changed nothing, so Newton does not claim
    it.
    """
    lab, record, devices = _armed_recipe(monkeypatch)

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the link of the test is down")

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=broken, devices=devices
    )

    assert result["result"] == "error"
    assert result["outcome"] == "partial"
    assert [one["state"] for one in result["steps"]] == ["unknown"] * 4
    assert [one["step"] for one in result["reverse"]] == [0, 1, 2, 3]


def test_the_status_says_a_step_whose_controller_could_not_be_read_reads_unread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The domain controller cannot be reached: the status says so for
    every step, it never leaves the step out silently."""
    lab, record, devices = _armed_recipe(monkeypatch)

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the link of the test is down")

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=broken, devices=devices
    )

    assert [one["state"] for one in result["steps"]] == ["unknown"] * 4
    assert [one["dc_state"] for one in result["steps"]] == ["unread"] * 4


def test_the_abort_writes_the_receipt_of_every_step_with_the_state_it_settled_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The abort writes the receipt of every step with the state it settled
    on, so a later status that shows the receipt state agrees with it."""
    lab, record, devices = _armed_recipe(monkeypatch)
    store.receipt_path(str(record["steps"][0]["plan_id"])).unlink()
    abort_fake = Fake(lab)

    recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    receipt = store.read_json(store.receipt_path(str(record["steps"][0]["plan_id"])))
    assert receipt["state"] == "undone"
    assert receipt["txid"] == record["steps"][0]["txid"]
    # the step the run was cut off in never reached the controller
    receipt = store.read_json(store.receipt_path(str(record["steps"][2]["plan_id"])))
    assert receipt["state"] == "not_sent"
    status = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=Fake(lab), devices=devices
    )
    assert status["steps"][0]["receipt_state"] == "undone"
    assert status["steps"][0]["state"] == "undone"
    assert status["steps"][2]["receipt_state"] == "not_sent"
    assert status["steps"][2]["state"] == "not_sent"


# ---- the refusal of a confirmed recipe comes from the controller (fix 2) ---


def test_the_abort_of_a_recipe_the_controller_holds_confirmed_is_refused() -> None:
    """The domain controller holds every step of the recipe confirmed: the
    abort is refused with the reverse list of the steps, it sends no abort
    and it deletes the approval of the recipe.

    The receipt of the recipe says nothing here: only the controller says
    what it holds for the steps.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _run(record, _approval(record), fake, clock, devices)
    # the receipt of the run is gone: the controller is the only truth
    store.recipe_receipt_path(RECIPE_ID).unlink()
    # the owner approved the recipe again: the abort must delete it
    store.write_json(store.recipe_approval_path(RECIPE_ID), dict(_approval(record)))
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert result["result"] == "error"
    assert result["outcome"] == "confirmed"
    assert result["message"] == (
        "this recipe is confirmed; plan the reverse changes to undo it"
    )
    assert [one["step"] for one in result["reverse"]] == [0, 1, 2, 3]
    assert abort_fake.requests("abort") == []
    assert abort_fake.requests("confirm") == []
    # the approval of the recipe is deleted even on this path
    assert not store.recipe_approval_path(RECIPE_ID).exists()


def test_a_forged_recipe_receipt_does_not_stop_the_abort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The receipt of the recipe says the recipe is confirmed, but the
    domain controller holds its steps armed: the abort puts them back.

    A receipt of the recipe is a file the agent may write: it never says
    what the controller holds for the steps.
    """
    lab, record, devices = _armed_recipe(monkeypatch)
    store.write_json(
        store.recipe_receipt_path(RECIPE_ID),
        {"v": 1, "recipe_id": RECIPE_ID, "outcome": "confirmed"},
    )
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert [body["txid"] for body in abort_fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert result["outcome"] == "aborted"
    # the approval of the recipe is deleted and the marker of the run is
    # gone with the receipt of the run
    assert not store.recipe_approval_path(RECIPE_ID).exists()
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    receipt = store.read_json(store.recipe_receipt_path(RECIPE_ID))
    assert receipt["outcome"] == "aborted"


def test_the_recovery_puts_the_steps_back_even_when_the_receipt_says_confirmed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The receipt of the recipe says the recipe is confirmed, but the
    domain controller holds its steps armed: the recovery of the server
    start puts them back and deletes the approval of the recipe."""
    lab, record, devices = _armed_recipe(monkeypatch)
    store.write_json(
        store.recipe_receipt_path(RECIPE_ID),
        {"v": 1, "recipe_id": RECIPE_ID, "outcome": "confirmed"},
    )
    recovery_fake = Fake(lab)

    results = recipe_apply.recover_interrupted_recipes(
        send=recovery_fake, devices=devices
    )

    assert [body["txid"] for body in recovery_fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert [one["result"] for one in results] == ["ok"]
    assert not store.recipe_approval_path(RECIPE_ID).exists()
    assert not store.recipe_pending_path(RECIPE_ID).exists()


# ---- the record and the platform are checked as the run checks them (fix 3)


def _swapped_record(lab: harness.Lab, devices: dict[str, Any]) -> dict[str, Any]:
    """A record whose first step was swapped for the step of another plan.

    The step keeps the plan id and the txid of the recipe, so the shape
    of the record is right, but the digest it carries is the digest of
    the other plan: the record is not the record of this recipe.
    """
    record = _abort_record(lab, devices)
    lab.add_other()
    other = ad_plan.build_plan(
        harness.DOMAIN,
        "disable",
        ["other"],
        None,
        window=ad_recipe.RECIPE_WINDOW_S,
        recipe_id=RECIPE_ID,
        send=lab.send,
        devices=devices,
    )
    swapped = dict(other)
    swapped["plan_id"] = str(record["steps"][0]["plan_id"])
    swapped["txid"] = str(record["steps"][0]["txid"])
    swapped["step"] = 0
    record["steps"][0] = swapped
    return record


def test_the_abort_of_a_record_whose_step_was_swapped_is_refused() -> None:
    """The step of the record was swapped for the step of another plan:
    the abort is refused with the words the run refuses a bad record with,
    nothing goes out and the approval of the recipe is left as it is."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _swapped_record(lab, devices)
    _written(record, _approval(record))
    abort_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.abort_recipe(
            harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
        )

    assert str(caught.value) == recipe_apply.RECORD_INVALID
    assert abort_fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_the_status_of_a_record_whose_step_was_swapped_is_refused() -> None:
    """The step of the record was swapped for the step of another plan:
    the status is refused and nothing goes out."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _swapped_record(lab, devices)
    _written(record, _approval(record))
    status_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.recipe_status(
            harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
        )

    assert str(caught.value) == recipe_apply.RECORD_INVALID
    assert status_fake.sent == []


def test_the_abort_of_a_device_that_is_not_a_samba_write_is_refused() -> None:
    """The device of the recipe is not a Samba write entry: the abort is
    refused with the words the run refuses it with, nothing goes out and
    the approval of the recipe is left as it is."""
    lab = _abort_lab()
    devices = _devices(lab, platform="ad-windows-write")
    record = _abort_record(lab, devices)
    _written(record, _approval(record))
    abort_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.abort_recipe(
            harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
        )

    assert str(caught.value) == ad_recipe.WINDOWS_ONLY
    assert abort_fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_the_status_of_a_device_that_is_not_a_samba_write_is_refused() -> None:
    """The device of the recipe is not a Samba write entry: the status is
    refused with the words the run refuses it with."""
    lab = _abort_lab()
    devices = _devices(lab, platform="ad-windows-write")
    record = _abort_record(lab, devices)
    _written(record, _approval(record))
    status_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.recipe_status(
            harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
        )

    assert str(caught.value) == ad_recipe.WINDOWS_ONLY
    assert status_fake.sent == []


def test_the_recovery_leaves_a_recipe_of_another_platform_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The device of the recipe is not a Samba write entry: the recovery
    reports the fixed text and leaves the recipe alone."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=2)
    recovery_fake = Fake(lab)

    # the device of the recipe is not a Samba write entry any more
    results = recipe_apply.recover_interrupted_recipes(
        send=recovery_fake, devices=_devices(lab, platform="ad-windows-write")
    )

    assert [one["result"] for one in results] == ["error"]
    assert results[0]["message"] == recipe_apply.RECOVERY_ERROR_MESSAGE
    assert recovery_fake.sent == []
    # the recipe is left alone: its approval and its marker stay
    assert store.recipe_approval_path(RECIPE_ID).exists()
    assert store.recipe_pending_path(RECIPE_ID).exists()


def test_an_abort_whose_controller_cannot_be_resolved_leaves_every_step_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The record pins a domain controller the inventory does not hold:
    nothing says what it holds for the steps, so every step reads unknown
    and the abort is a partial one.

    The approval of the recipe is deleted and the receipt of the run is
    written all the same.
    """
    lab, record, devices = _armed_recipe(monkeypatch)
    record["pdc"] = "win-dc9"
    for step in record["steps"]:
        step["pdc"] = "win-dc9"
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert abort_fake.sent == []
    assert result["outcome"] == "partial"
    assert [one["state"] for one in result["steps"]] == ["unknown"] * 4
    assert [one["step"] for one in result["reverse"]] == [0, 1, 2, 3]
    assert not store.recipe_approval_path(RECIPE_ID).exists()
    receipt = store.read_json(store.recipe_receipt_path(RECIPE_ID))
    assert receipt["outcome"] == "partial"


def test_the_status_of_a_recipe_whose_controller_cannot_be_resolved_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The record pins a domain controller the inventory does not hold:
    the status answers with the same unknown steps."""
    lab, record, devices = _armed_recipe(monkeypatch)
    record["pdc"] = "win-dc9"
    for step in record["steps"]:
        step["pdc"] = "win-dc9"
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))
    status_fake = Fake(lab)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
    )

    assert status_fake.sent == []
    assert [one["state"] for one in result["steps"]] == ["unknown"] * 4
    assert [one["dc_state"] for one in result["steps"]] == ["unread"] * 4


# ---- the record is checked against the approval that is on disk (fix 4) ---


def _forged_txid(record: dict[str, Any], index: int = 0) -> None:
    """Replace the txid of a step of the record and recompute its digest.

    The digest of a step covers its txid, so the digest of the step is
    recomputed with it: the check of the record against itself still
    passes, and only the approval of the owner says that the step is
    another one.
    """
    step = record["steps"][index]
    step["txid"] = "c" * 32
    step["digest"] = request.digest(step)


def test_the_abort_refuses_a_record_whose_txid_was_forged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The txid of a step of the record was replaced and the digest of the
    step was recomputed with it: the approval of the owner is still on the
    disk, so the abort refuses the record with the words the run refuses
    it with, it sends nothing and it leaves every file as it was.
    """
    lab, record, devices = _armed_recipe(monkeypatch)
    _forged_txid(record)
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))
    abort_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.abort_recipe(
            harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
        )

    assert str(caught.value) == recipe_apply.APPROVAL_MISMATCH
    assert abort_fake.sent == []
    # the marker of the run and the approval of the recipe stay as they are
    assert store.recipe_pending_path(RECIPE_ID).exists()
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_the_recovery_leaves_a_record_whose_txid_was_forged_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The txid of a step of the record was replaced: the approval of the
    owner is still on the disk, so the recovery reports the recipe with
    its fixed text, it sends nothing and it leaves the recipe alone.
    """
    lab, record, devices = _armed_recipe(monkeypatch)
    _forged_txid(record)
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))
    recovery_fake = Fake(lab)

    results = recipe_apply.recover_interrupted_recipes(
        send=recovery_fake, devices=devices
    )

    assert [one["result"] for one in results] == ["error"]
    assert results[0]["message"] == recipe_apply.RECOVERY_ERROR_MESSAGE
    assert recovery_fake.sent == []
    # the recipe is left alone: its marker and its approval stay
    assert store.recipe_pending_path(RECIPE_ID).exists()
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_the_status_refuses_a_record_whose_txid_was_forged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The txid of a step of the record was replaced: the approval of the
    owner is still on the disk, so the status refuses the record with the
    words the run refuses it with, and it sends nothing."""
    lab, record, devices = _armed_recipe(monkeypatch)
    _forged_txid(record)
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))
    status_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.recipe_status(
            harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
        )

    assert str(caught.value) == recipe_apply.APPROVAL_MISMATCH
    assert status_fake.sent == []


def test_an_approval_that_is_not_an_object_is_a_mismatch() -> None:
    """The approval of the recipe is on the disk and it is not an object:
    it is a mismatch and never an absent approval, so the abort refuses
    the record and it sends nothing."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    _written(record, _approval(record))
    store.write_json(
        store.recipe_approval_path(RECIPE_ID), ["not", "an", "object"]
    )
    abort_fake = Fake(lab)

    with pytest.raises(WriteError) as caught:
        recipe_apply.abort_recipe(
            harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
        )

    assert str(caught.value) == recipe_apply.APPROVAL_MISMATCH
    assert abort_fake.sent == []
    # the approval of the recipe is left as it is
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_a_forged_record_without_an_approval_is_not_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approval of the recipe is gone: there is nothing to check the
    record against, so the check of the record against itself is the only
    one and the abort goes on as it goes today.

    The step whose txid was forged is still armed at the domain
    controller and Newton cannot see it: the answer names the deadline of
    the controller, which puts it back when its undo window ends.
    """
    lab, record, devices = _armed_recipe(monkeypatch)
    _forged_txid(record)
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))
    store.recipe_approval_path(RECIPE_ID).unlink()
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    # the abort puts back the step it can see and it sends nothing else
    assert [body["txid"] for body in abort_fake.requests("abort")] == [
        record["steps"][1]["txid"]
    ]
    assert result["result"] == "ok"
    assert result["outcome"] == "aborted"
    assert [one["state"] for one in result["steps"]] == [
        "not_sent",
        "undone",
        "not_sent",
        "not_sent",
    ]
    # the answer names the deadline of the domain controller
    assert result["note"] == recipe_apply.DC_DEADLINE_NOTE


# ---- the answer names the backstop of the domain controller (fix 5) -------


def test_the_deadline_note_is_the_fixed_sentence() -> None:
    """The note that names the backstop of the domain controller is one
    fixed sentence."""
    assert recipe_apply.DC_DEADLINE_NOTE == (
        "The domain controller starts the undo of every step still armed "
        "when its undo window ends, at most 30 minutes after it was sent; "
        "an undo that fails there is recorded as undo_failed."
    )


def test_the_abort_that_does_not_finish_cleanly_names_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The domain controller cannot be reached: nothing says what it holds
    for the steps, so the abort is a partial one and its answer names the
    backstop of the controller."""
    lab, record, devices = _armed_recipe(monkeypatch)

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the link of the test is down")

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=broken, devices=devices
    )

    assert result["result"] == "error"
    assert result["outcome"] == "partial"
    assert result["note"] == recipe_apply.DC_DEADLINE_NOTE


def test_the_abort_that_puts_every_step_back_carries_no_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every step of the recipe was put back: nothing is armed at the
    domain controller, so the answer names no deadline."""
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    _cut_off(record, _approval(record), fake, clock, devices, monkeypatch, after=4)
    abort_fake = Fake(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=abort_fake, devices=devices
    )

    assert result["outcome"] == "aborted"
    assert [one["state"] for one in result["steps"]] == ["undone"] * 4
    assert "note" not in result
    assert recipe_apply.DC_DEADLINE_NOTE not in repr(result)


def test_the_status_of_an_armed_recipe_names_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two steps of the recipe are still armed at the domain controller:
    the status names the deadline of the controller, which puts them back
    when their undo window ends."""
    lab, record, devices = _armed_recipe(monkeypatch)
    status_fake = Fake(lab)

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=status_fake, devices=devices
    )

    assert [one["state"] for one in result["steps"]][:2] == ["armed", "armed"]
    assert result["note"] == recipe_apply.DC_DEADLINE_NOTE


def test_the_status_of_a_planned_recipe_carries_no_deadline() -> None:
    """The recipe was planned and nothing went out: no step is armed at
    the domain controller, so the status names no deadline."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    store.write_json(store.recipe_path(RECIPE_ID), dict(record))

    result = recipe_apply.recipe_status(
        harness.DOMAIN, RECIPE_ID, send=Fake(lab), devices=devices
    )

    assert [one["state"] for one in result["steps"]] == ["not_sent"] * 4
    assert "note" not in result
    assert recipe_apply.DC_DEADLINE_NOTE not in repr(result)


def test_the_recovery_names_the_deadline_of_the_controller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A step of the recipe never went out: the answer of the recovery
    names the deadline of the domain controller, which puts back whatever
    is still armed there."""
    lab, record, devices = _armed_recipe(monkeypatch)
    recovery_fake = Fake(lab)

    results = recipe_apply.recover_interrupted_recipes(
        send=recovery_fake, devices=devices
    )

    assert [one["result"] for one in results] == ["ok"]
    assert results[0]["note"] == recipe_apply.DC_DEADLINE_NOTE


# ---- the token error of an abort (fix 6, MEDIUM) ---------------------------


def test_an_abort_whose_approval_cannot_be_deleted_answers_the_token_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approval of the recipe cannot be deleted: the abort answers an
    error with the token error text, and the tokens of the approval may
    still be on the disk.

    The abort answers the token error already: nothing of the abort
    changes here.
    """
    lab = _abort_lab()
    devices = _devices(lab)
    record = _abort_record(lab, devices)
    _written(record, _approval(record))
    monkeypatch.setattr(
        recipe_apply,
        "_delete_approval",
        lambda recipe_id: recipe_apply.TOKEN_ERROR_MESSAGE,
    )

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the link of the test is down")

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, RECIPE_ID, send=broken, devices=devices
    )

    assert result["result"] == "error"
    assert result["token_error"] == recipe_apply.TOKEN_ERROR_MESSAGE
    assert "may still be there" in result["token_error"]
    # the tokens of the approval are still on the disk
    assert store.recipe_approval_path(RECIPE_ID).exists()
