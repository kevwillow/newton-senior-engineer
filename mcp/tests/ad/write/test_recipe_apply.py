"""The run of an approved Active Directory recipe (1.6.2).

A recipe is applied whole: every step goes out in the order of the
record, every step stays armed until every step verified on every DC
of the domain, and the steps are confirmed in the order they were
applied.  A step that fails stops the run and puts the steps that were
armed back, in reverse.  A confirm that is lost may leave the recipe
half applied: the result says so and names the steps that stay written
with the reverse change the owner can plan for them.
"""

from __future__ import annotations

import dataclasses
import fcntl
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import harness
import pytest

from newton_mcp.ad.write import apply as ad_apply
from newton_mcp.ad.write import plan as ad_plan
from newton_mcp.ad.write import recipe as ad_recipe
from newton_mcp.ad.write import request, store
from newton_mcp.ad.write.errors import WriteError


#: The GUID of the delegated OU the account is moved to.
OU_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The groups of the lab: the account is in both of them.
GROUPS = {
    "engineering": ("119619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1108"),
    "sales": ("229619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1109"),
}

#: The id of the recipe of the tests.
RECIPE_ID = "b" * 32

#: The not-before of the approval of the tests.
NBF = 1800000000

#: The seconds the approval of a run of four steps must have left.
RESERVE = 4 * 150 + 120

#: The window of the run: the window every step of a recipe is signed with.
WINDOW = ad_recipe.RECIPE_WINDOW_S


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _apply_recipe(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Apply one recipe.

    The module of the run is imported here and not at the top of the
    file: a module that is not there yet fails the test that needs it
    and not the whole file.
    """
    from newton_mcp.ad.write import recipe_apply

    return recipe_apply.apply_recipe(*args, **kwargs)


class FakeClock:
    """A clock a test drives: it moves only when the test sleeps."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class Fake:
    """The sender of the recipe tests.

    It records every request the run sends and lets a test answer one
    of them its own way.

    ``fault`` is the fault of one call of the run: it is called with the
    number of the call, the controller it goes to and its body, before
    the request leaves the fake, so a test can make the call reach the
    domain controller and lose its answer, or make it never leave.
    """

    def __init__(self, lab: harness.Lab) -> None:
        self.lab = lab
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.answer: Callable[[str, dict[str, Any]], dict[str, Any] | None] | None = None
        self.fault: Callable[[int, Any, dict[str, Any]], None] | None = None

    def __call__(self, target: Any, body: Mapping[str, Any]) -> dict[str, Any]:
        request_body = dict(body)
        name = str(getattr(target, "name", ""))
        self.sent.append((name, request_body))
        if self.fault is not None:
            self.fault(len(self.sent) - 1, target, request_body)
        if self.answer is not None:
            given = self.answer(name, request_body)
            if given is not None:
                return given
        return self.lab.send(target, request_body)

    def modes(self, *kinds: str) -> list[str]:
        """The modes of the requests of the kinds, in order."""
        return [
            str(body["mode"])
            for _name, body in self.sent
            if not kinds or str(body["mode"]) in kinds
        ]

    def requests(self, kind: str) -> list[dict[str, Any]]:
        """The requests of one mode, in order."""
        return [body for _name, body in self.sent if str(body["mode"]) == kind]

    def names(self, kind: str) -> list[str]:
        """The device of every request of one mode, in order."""
        return [name for name, body in self.sent if str(body["mode"]) == kind]


def _lab(**fields: Any) -> harness.Lab:
    """The lab of the recipe tests: one account in two groups."""
    lab = harness.Lab()
    lab.add_user(uac=4260352, parent=harness.DOMAIN_GUID, **fields)
    for sam, (guid, sid) in GROUPS.items():
        lab.add_group(guid=guid, sid=sid, sam=sam, members=[harness.SEED_GUID])
    return lab


def _devices(lab: harness.Lab, *, platform: str = "ad-samba-write") -> dict[str, Any]:
    """The inventory of the lab, with the delegated OU of the entry."""
    return {
        name: dataclasses.replace(
            device,
            platform=platform,
            delegated_ous=(OU_GUID,),
        )
        for name, device in lab.devices.items()
    }


def _step_plans(
    lab: harness.Lab,
    devices: dict[str, Any],
    recipe_id: str = RECIPE_ID,
    count: int = 4,
) -> list[dict[str, Any]]:
    """The plans of the steps of the recipe, in order."""
    plans = []
    for verb, names, value in (
        ("disable", ["seed-asrep"], None),
        ("member-remove", ["engineering", "seed-asrep"], None),
        ("member-remove", ["sales", "seed-asrep"], None),
        ("move", ["seed-asrep"], OU_GUID),
    )[:count]:
        plans.append(
            ad_plan.build_plan(
                harness.DOMAIN,
                verb,
                names,
                value,
                window=ad_recipe.RECIPE_WINDOW_S,
                recipe_id=recipe_id,
                send=lab.send,
                devices=devices,
            )
        )
    for index, one in enumerate(plans):
        one["step"] = index
    return plans


def _record(
    lab: harness.Lab,
    devices: dict[str, Any],
    *,
    recipe_id: str = RECIPE_ID,
    steps: list[dict[str, Any]] | None = None,
    count: int = 4,
) -> dict[str, Any]:
    """The record of a recipe: the steps of the offboard recipe."""
    if steps is None:
        steps = _step_plans(lab, devices, recipe_id, count)
    return {
        "v": 1,
        "recipe_id": recipe_id,
        "recipe": {
            "name": "ad-offboard-user",
            "version": 1,
            "sha256": "0" * 64,
            "title": "Offboard a user",
        },
        "device": harness.DOMAIN,
        "pdc": steps[0]["pdc"],
        "window": WINDOW,
        "values": {"user": "seed-asrep", "disabled_ou": OU_GUID},
        "steps": steps,
        "created_at": "2026-11-28T00:00:00+00:00",
    }


def _approval(
    record: Mapping[str, Any],
    *,
    nbf: int = NBF,
    exp: int | None = None,
) -> dict[str, Any]:
    """The approval of a recipe: one token per step."""
    not_after = NBF + RESERVE if exp is None else exp
    signed: list[dict[str, Any]] = []
    for step in record["steps"]:
        digest = request.digest(step)
        signed.append(
            {
                "plan_id": step["plan_id"],
                "digest": digest,
                "token": request.token(harness.KEY_HEX, digest, nbf, not_after),
            }
        )
    return {
        "recipe_id": record["recipe_id"],
        "device": record["device"],
        "nbf": nbf,
        "exp": not_after,
        "steps": signed,
        "created_at": "2026-11-28T00:00:00+00:00",
        "approved_by": "owner",
    }


def _written(record: Mapping[str, Any], approval: Mapping[str, Any]) -> None:
    """Write the record of a recipe and its approval on disk."""
    store.write_json(store.recipe_path(str(record["recipe_id"])), dict(record))
    store.write_json(
        store.recipe_approval_path(str(record["recipe_id"])), dict(approval)
    )


def _now(seconds: int = NBF) -> datetime:
    """The instant of the approval, in UTC."""
    return datetime.fromtimestamp(seconds, tz=timezone.utc)


def _run(
    record: Mapping[str, Any],
    approval: Mapping[str, Any],
    fake: Fake,
    clock: FakeClock,
    devices: dict[str, Any],
    *,
    now: datetime | None = None,
    device: str = harness.DOMAIN,
    **kwargs: Any,
) -> dict[str, Any]:
    """Run one recipe with the fake sender and the fake clock."""
    _written(record, approval)
    return _apply_recipe(
        device,
        str(record["recipe_id"]),
        send=fake,
        devices=devices,
        clock=clock,
        sleep=clock.sleep,
        now=_now() if now is None else now,
        **kwargs,
    )


def _past_the_last_confirm(clock: FakeClock) -> None:
    """Put the clock one second past the last moment a confirm may go out.

    The confirms are bounded by the window of the run: the last one must
    leave before the end of the window less the margin of the confirms and
    the timeout of a session.
    """
    from newton_mcp.ad.write import recipe_apply

    clock.now = (
        1000.0
        + recipe_apply.RECIPE_WINDOW_S
        - recipe_apply.CONFIRM_RESERVE_S
        - float(recipe_apply.transport.TIMEOUT_S)
        + 1.0
    )


# ---- the happy path -----------------------------------------------------


def test_every_step_is_applied_in_order_and_the_confirms_follow_them() -> None:
    """The applies go out in the order of the record and the confirms
    follow them, in the same order."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    result = _run(record, approval, fake, clock, devices)

    assert result["result"] == "ok"
    assert result["outcome"] == "confirmed"
    assert fake.modes("apply", "confirm", "abort") == [
        "apply",
        "apply",
        "apply",
        "apply",
        "confirm",
        "confirm",
        "confirm",
        "confirm",
    ]
    assert [one["txid"] for one in fake.requests("confirm")] == [
        step["txid"] for step in record["steps"]
    ]
    assert [one["state"] for one in result["steps"]] == ["confirmed"] * 4
    assert [one["step"] for one in result["steps"]] == [0, 1, 2, 3]
    assert [one["verb"] for one in result["steps"]] == [
        "disable",
        "member-remove",
        "member-remove",
        "move",
    ]


def test_a_recipe_planned_against_a_pdc_that_is_not_the_domain_entry_runs_on_that_pdc() -> None:
    """The recipe was planned against the DC that holds the PDC role, which
    is not the entry that stands for the domain: the run goes to the domain
    controller the record pinned, and the confirms go there too."""
    lab = _lab()
    # the PDC role is on the second DC, not on the entry that stands for
    # the domain
    lab.helpers["win-dc1"].pdc = False
    lab.helpers["win-dc2"].pdc = True
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    # the plan read the facts of the DCs and pinned the one that holds the
    # role
    assert record["pdc"] == "win-dc2"
    assert [step["pdc"] for step in record["steps"]] == ["win-dc2"] * 4

    result = _run(record, approval, fake, clock, devices)

    assert result["result"] == "ok"
    assert result["outcome"] == "confirmed"
    assert fake.names("confirm") == ["win-dc2"] * 4


def test_the_step_receipts_are_written_where_a_change_writes_its_own() -> None:
    """Every step leaves a receipt under ad-receipts and no plan under
    ad-plans, so the change tools never find a step."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    _run(record, approval, fake, clock, devices)

    assert list(store.plans_dir().glob("*.json")) == []
    for step in record["steps"]:
        receipt = store.read_json(store.receipt_path(step["plan_id"]))
        assert receipt["state"] == "confirmed"
        assert receipt["txid"] == step["txid"]


def test_the_receipt_of_the_run_carries_the_steps_and_the_outcome() -> None:
    """The receipt of the run is the record of what the run did."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.recipe_receipt_path(str(record["recipe_id"])))
    assert receipt["v"] == 1
    assert receipt["recipe_id"] == record["recipe_id"]
    assert receipt["outcome"] == "confirmed"
    assert [one["step"] for one in receipt["steps"]] == [0, 1, 2, 3]
    assert [one["plan_id"] for one in receipt["steps"]] == [
        step["plan_id"] for step in record["steps"]
    ]
    assert receipt["finished_at"]
    assert not store.recipe_pending_path(str(record["recipe_id"])).exists()


def test_the_result_carries_no_token_no_digest_and_no_secret() -> None:
    """The answer of a run holds nothing of the approval."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    result = _run(record, approval, fake, clock, devices)

    text = json.dumps(result)
    assert approval["steps"][0]["token"] not in text
    assert approval["steps"][0]["digest"] not in text
    assert "token" not in text
    assert "digest" not in text


# ---- a step that fails --------------------------------------------------


def test_a_step_the_dc_refuses_stops_the_run_and_puts_the_armed_steps_back() -> None:
    """The third step of four is refused: the steps before it are put back,
    in reverse, and nothing is confirmed."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    # the group of the third step changed under the run
    lab.helpers["win-dc1"].objects[GROUPS["sales"][0]]["members"] = []

    result = _run(record, approval, fake, clock, devices)

    assert result["result"] == "error"
    assert result["outcome"] == "aborted"
    assert fake.modes("confirm") == []
    assert fake.modes("abort") == ["abort", "abort"]
    assert [one["txid"] for one in fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert [one["state"] for one in result["steps"]] == [
        "undone",
        "undone",
        "conflict",
        "not_applied",
    ]
    assert result["steps"][2]["code"] == "conflict"


def test_a_step_the_dc_refuses_for_the_pdc_role_names_the_move() -> None:
    """The domain controller lost the PDC emulator role: the run stops, the
    armed steps are put back on that same controller, and the result says
    a PDC move interrupted the recipe."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            if len(applies) == 1:
                # the role moved after the first step went out
                lab.helpers["win-dc1"].pdc = False
            applies.append(name)
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "aborted"
    assert result["steps"][1]["code"] == "not_pdc"
    assert "PDC" in str(result["message"])
    assert "interrupted the recipe" in str(result["message"])
    assert fake.names("abort") == ["win-dc1"]
    assert fake.modes("confirm") == []


def test_the_clock_past_the_cutoff_stops_the_run_before_the_next_step() -> None:
    """The clock jumps past the cutoff before the third step: that step is
    not sent at all, and the steps before it are put back."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            applies.append(name)
            if len(applies) == 2:
                # the window of the run is nearly over
                clock.now = 1000.0 + WINDOW - 4 * 150 - 100.0
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert len(fake.requests("apply")) == 2
    assert result["outcome"] == "aborted"
    assert result["steps"][2]["state"] == "refused"
    assert result["steps"][2]["code"] == "past_cutoff"
    assert fake.modes("abort") == ["abort", "abort"]
    assert [one["txid"] for one in fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]


def test_a_verify_that_ends_past_the_cutoff_puts_the_step_back() -> None:
    """The second step verified on every DC but the clock was already past
    the cutoff: it is put back with the first one and nothing is
    confirmed."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    reads: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "read":
            reads.append(name)
            if len(reads) == 4:
                # the verify of the second step ended past the cutoff
                clock.now = 1000.0 + WINDOW - 4 * 150 + 1.0
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "aborted"
    assert result["message"] == (
        "The recipe stopped at step 2 of 4: the step was written and verified "
        "after the window of the run, so it and the steps armed before it were "
        "put back."
    )
    assert fake.modes("confirm") == []
    assert fake.modes("abort") == ["abort", "abort"]
    assert [one["txid"] for one in fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]


def test_a_failing_abort_never_stops_the_earlier_ones() -> None:
    """The abort of the second step fails: the first step is put back
    anyway."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    lab.helpers["win-dc1"].objects[GROUPS["sales"][0]]["members"] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "abort" and body["txid"] == record["steps"][1]["txid"]:
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert fake.modes("abort") == ["abort", "abort"]
    assert [one["txid"] for one in fake.requests("abort")] == [
        record["steps"][1]["txid"],
        record["steps"][0]["txid"],
    ]
    assert result["steps"][0]["state"] == "undone"
    assert result["steps"][1]["state"] == "abort_failed"


# ---- the undo of a step that failed its own verify -----------------------


def test_a_step_whose_own_undo_ran_cleanly_changes_nothing() -> None:
    """The verify of the second step failed and the step undid itself: the
    undo ran and left nothing changed, so the run changed nothing."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply" and body["txid"] == record["steps"][1]["txid"]:
            # the second domain controller does not see the write of the
            # second step
            lab.lag("win-dc2")
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "aborted"
    assert result["message"] == (
        "The recipe stopped at step 2 of 2: the step did not go through "
        "(not_tested), so the steps that were armed were put back. The receipt "
        "of the step says what the domain controller answered."
    )
    assert "reverse" not in result
    assert [one["state"] for one in result["steps"]] == ["undone", "not_tested"]


def test_a_step_whose_own_undo_left_a_conflict_stays_changed() -> None:
    """The verify of the second step failed and the undo of the step left a
    conflict: the step stays as it is, so the run is a partial one and the
    step is in the reverse list.

    The undo of the step already ran, so the cleanup of the run does not put
    it back again: the step reads not_tested, and only one abort went out
    for its txid.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply" and body["txid"] == record["steps"][1]["txid"]:
            lab.lag("win-dc2")
        if body["mode"] == "abort" and body["txid"] == record["steps"][1]["txid"]:
            # the undo of the step ran and left a conflict
            return {"v": 1, "code": "ok", "restored": False, "conflicts": ["x"]}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    # the undo of the step already ran: it is not put back again
    assert [one["txid"] for one in fake.requests("abort")] == [
        str(record["steps"][1]["txid"]),
        str(record["steps"][0]["txid"]),
    ]
    assert [one["state"] for one in result["steps"]] == ["undone", "not_tested"]
    assert result["reverse"] == [
        {
            "step": 1,
            "verb": "member-remove",
            "state": "not_tested",
            "reverse": "member-add",
        },
    ]
    assert "did not finish cleanly" in str(result["message"])


# ---- the confirms -------------------------------------------------------


def test_a_lost_confirm_leaves_the_recipe_half_applied() -> None:
    """The second confirm is lost and the record cannot be read: the first
    step stays written, the second is not known, and the steps after it are
    put back, later ones first."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == record["steps"][1]["txid"]:
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        if body["mode"] == "status" and body["txid"] == record["steps"][1]["txid"]:
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        if body["mode"] == "abort":
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["result"] == "error"
    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "confirmed"
    assert result["steps"][1]["state"] == "confirm_unknown"
    assert [one["txid"] for one in fake.requests("abort")] == [
        record["steps"][3]["txid"],
        record["steps"][2]["txid"],
        record["steps"][1]["txid"],
    ]
    assert [one["state"] for one in result["steps"]] == [
        "confirmed",
        "confirm_unknown",
        "abort_failed",
        "abort_failed",
    ]
    assert result["reverse"] == [
        {"step": 0, "verb": "disable", "state": "confirmed", "reverse": "enable"},
        {
            "step": 1,
            "verb": "member-remove",
            "state": "confirm_unknown",
            "reverse": "member-add",
        },
        {
            "step": 2,
            "verb": "member-remove",
            "state": "abort_failed",
            "reverse": "member-add",
        },
        {
            "step": 3,
            "verb": "move",
            "state": "abort_failed",
            "reverse": "a move back to the parent of the before-image",
        },
    ]
    assert "did not finish cleanly" in str(result["message"])


def test_a_confirm_answered_with_an_error_confirms_the_step_but_not_the_run() -> None:
    """The domain controller answered the confirm with an error but its
    record reads confirmed: the step counts as confirmed and the confirms
    go on.

    The confirm of this run was not answered with ok, so the run does not
    claim the recipe is confirmed: the step is in the reverse list with the
    text that says the domain controller holds it confirmed.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == record["steps"][1]["txid"]:
            return {"v": 1, "code": "error"}
        if body["mode"] == "status" and body["txid"] == record["steps"][1]["txid"]:
            return {"v": 1, "code": "ok", "state": "confirmed"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert [one["state"] for one in result["steps"]] == ["confirmed"] * 4
    assert fake.modes("abort") == []
    assert [one["step"] for one in result["reverse"]] == [0, 1, 2, 3]
    assert result["reverse"][1]["note"] == recipe_apply.CONFIRMED_ELSEWHERE_MESSAGE


def test_a_confirm_skipped_for_time_puts_its_step_back_too() -> None:
    """The confirm of the first step took the rest of the window: the
    second confirm is not sent, and the steps are put back, later ones
    first."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == record["steps"][0]["txid"]:
            # the confirm of the first step took the rest of the window
            clock.now = 1000.0 + WINDOW - 50.0
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert fake.modes("confirm") == ["confirm"]
    assert [one["txid"] for one in fake.requests("abort")] == [
        record["steps"][3]["txid"],
        record["steps"][2]["txid"],
        record["steps"][1]["txid"],
    ]
    assert [one["state"] for one in result["steps"]] == [
        "confirmed",
        "undone",
        "undone",
        "undone",
    ]
    assert "did not finish cleanly" in str(result["message"])


# ---- the refusals -------------------------------------------------------


def test_a_recipe_id_that_names_no_record_is_refused() -> None:
    """An id that is not a recipe id is a refusal, not a crash."""
    with pytest.raises(WriteError) as caught:
        _apply_recipe(harness.DOMAIN, "not-a-recipe-id")

    assert str(caught.value) == "the recipe record is not found or is invalid"


def test_a_recipe_that_was_not_approved_is_refused() -> None:
    """A recipe with no approval sends nothing."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    fake = Fake(lab)
    clock = FakeClock()
    store.write_json(store.recipe_path(str(record["recipe_id"])), record)

    with pytest.raises(WriteError) as caught:
        _apply_recipe(
            harness.DOMAIN,
            str(record["recipe_id"]),
            send=fake,
            devices=devices,
            clock=clock,
            sleep=clock.sleep,
            now=_now(),
        )

    assert str(caught.value) == "the recipe is not approved"
    assert fake.sent == []


def test_a_recipe_of_another_domain_is_refused() -> None:
    """The device is not the one the record names."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices, device="win-dc2")

    assert str(caught.value) == "the recipe belongs to another domain"
    assert fake.sent == []


def test_an_approval_that_is_not_the_approval_of_the_record_is_refused() -> None:
    """The approval of another recipe never applies this one."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    approval["device"] = "win-dc2"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe approval does not match the record"
    assert fake.sent == []


def test_approval_steps_in_another_order_are_refused() -> None:
    """The approval of another order is not the approval of this record."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    approval["steps"] = list(reversed(approval["steps"]))
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe approval does not match the record"
    assert fake.sent == []


def test_a_record_edited_after_the_approval_is_refused() -> None:
    """The target of a step changed after the owner approved it: the
    approval was minted over another change."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["target"]["sam"] = "other"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe approval does not match the record"
    assert fake.sent == []


def test_a_recipe_pinned_to_another_domain_controller_is_refused() -> None:
    """The record pins another domain controller than its steps do: the
    steps would not run on the controller the record named."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["pdc"] = "win-dc2"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the domain controller of the domain changed since the recipe was "
        "planned; plan it again"
    )
    assert fake.sent == []


def test_a_pinned_pdc_missing_from_the_inventory_is_refused() -> None:
    """The record pins a domain controller the inventory does not hold: the
    run has no controller to go to, and nothing goes out."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    record["pdc"] = "win-dc9"
    for step in record["steps"]:
        step["pdc"] = "win-dc9"
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the domain controller of the domain changed since the recipe was "
        "planned; plan it again"
    )
    assert fake.sent == []


def test_a_pinned_pdc_of_another_domain_is_refused() -> None:
    """The record pins a write entry of another domain: the run would go to
    a controller of a domain this recipe does not touch."""
    lab = _lab()
    devices = _devices(lab)
    devices["win-dc3"] = dataclasses.replace(
        devices["win-dc2"],
        name="win-dc3",
        ad_domain="other.win.newton.test",
    )
    record = _record(lab, devices)
    record["pdc"] = "win-dc3"
    for step in record["steps"]:
        step["pdc"] = "win-dc3"
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the domain controller of the domain changed since the recipe was "
        "planned; plan it again"
    )
    assert fake.sent == []


def test_a_windows_domain_is_refused_and_nothing_is_sent() -> None:
    """A recipe runs on the Samba write entry until a Windows live run
    passes."""
    lab = _lab()
    devices = _devices(lab, platform="ad-windows-write")
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "recipes run on ad-samba-write only until a Windows live run passes"
    )
    assert fake.sent == []


def test_an_approval_with_too_little_time_left_is_refused() -> None:
    """The approval must have the time of the whole run left."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record, exp=NBF + RESERVE - 1)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the approval of this recipe has too little time left; approve it again"
    )
    assert fake.sent == []


def test_an_approval_with_the_time_of_the_run_is_accepted() -> None:
    """One second more and the approval has the time of the run."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record, exp=NBF + RESERVE)
    fake = Fake(lab)
    clock = FakeClock()

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "confirmed"


def test_an_approval_that_is_not_valid_yet_is_refused() -> None:
    """The approval is not in its window yet."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices, now=_now(NBF - 60))

    assert str(caught.value) == "the approval of this recipe is not valid yet"
    assert fake.sent == []


def test_a_recipe_that_already_ran_is_refused() -> None:
    """A pending marker of an earlier run is a refusal."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    _written(record, approval)
    store.write_json(
        store.recipe_pending_path(str(record["recipe_id"])),
        {"v": 1, "recipe_id": record["recipe_id"]},
    )

    with pytest.raises(WriteError) as caught:
        _apply_recipe(
            harness.DOMAIN,
            str(record["recipe_id"]),
            send=fake,
            devices=devices,
            clock=clock,
            sleep=clock.sleep,
            now=_now(),
        )

    assert str(caught.value) == (
        "this recipe has already run; read it with newton_ad_recipe_status"
    )
    assert fake.sent == []


def test_a_recipe_with_a_receipt_is_refused() -> None:
    """The receipt of an earlier run is a refusal."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    _written(record, approval)
    store.write_json(
        store.recipe_receipt_path(str(record["recipe_id"])),
        {"v": 1, "recipe_id": record["recipe_id"], "outcome": "confirmed"},
    )

    with pytest.raises(WriteError) as caught:
        _apply_recipe(
            harness.DOMAIN,
            str(record["recipe_id"]),
            send=fake,
            devices=devices,
            clock=clock,
            sleep=clock.sleep,
            now=_now(),
        )

    assert str(caught.value) == (
        "this recipe has already run; read it with newton_ad_recipe_status"
    )
    assert fake.sent == []


def test_a_run_that_is_already_going_on_is_refused() -> None:
    """The lock of the recipe is held: another run is going on."""
    import fcntl

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    _written(record, approval)
    lock = store.recipes_state_dir() / f".{record['recipe_id']}.lock"
    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle = open(lock, "w")
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        with pytest.raises(WriteError) as caught:
            _apply_recipe(
                harness.DOMAIN,
                str(record["recipe_id"]),
                send=fake,
                devices=devices,
                clock=clock,
                sleep=clock.sleep,
                now=_now(),
            )
    finally:
        fcntl.flock(handle, fcntl.LOCK_UN)
        handle.close()

    assert str(caught.value) == (
        "another run of this recipe is going on this host"
    )
    assert fake.sent == []


# ---- the run on this host ----------------------------------------------


def test_the_approval_is_deleted_after_the_run() -> None:
    """The tokens of the recipe never stay on the disk after the run."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    _run(record, approval, fake, clock, devices)

    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_the_approval_is_deleted_after_an_aborted_run() -> None:
    """A run that stopped put the steps back and deleted the approval."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    lab.helpers["win-dc1"].objects[GROUPS["sales"][0]]["members"] = []

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "aborted"
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_the_approval_is_deleted_after_a_half_applied_run() -> None:
    """A run that lost a confirm deleted its approval too."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] in ("confirm", "abort"):
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_an_error_on_this_host_puts_the_armed_steps_back() -> None:
    """The sender raised in the middle of the run: the armed steps are put
    back, the approval is deleted, the pending marker is kept, and the
    run stops with its own text.

    The apply that raised may have reached the domain controller, so the
    run puts that step back too, and it does not claim that nothing
    changed: the step may stay written.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            applies.append(name)
            if len(applies) == 2:
                raise RuntimeError("the sender of the test broke")
        return None

    fake.answer = answer

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host and did not finish "
        "cleanly: some steps stay written or may stay written; read the step "
        "receipts"
    )
    assert fake.modes("abort") == ["abort", "abort"]
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()
    assert store.recipe_pending_path(str(record["recipe_id"])).exists()


def test_a_run_that_cannot_be_recorded_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The marker of the run cannot be written: nothing goes out."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    _written(record, approval)

    def refuse(path: Any, value: Any) -> None:
        raise OSError("the state directory is full")

    monkeypatch.setattr(store, "write_json", refuse)

    with pytest.raises(WriteError) as caught:
        _apply_recipe(
            harness.DOMAIN,
            str(record["recipe_id"]),
            send=fake,
            devices=devices,
            clock=clock,
            sleep=clock.sleep,
            now=_now(),
        )

    assert str(caught.value) == (
        "the recipe run could not be recorded on this host, so nothing was sent"
    )
    assert fake.sent == []


# ---- the seam in the apply ---------------------------------------------


def test_a_held_step_sends_no_confirm_and_writes_a_held_receipt() -> None:
    """A step that is held stays armed: nothing is confirmed and its
    receipt reads held."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    step = record["steps"][0]

    answer = ad_apply._apply_loaded(
        step["plan_id"],
        step,
        {"nbf": NBF, "exp": NBF + RESERVE, "token": approval["steps"][0]["token"]},
        hold=True,
        send=fake,
        devices=devices,
        clock=clock,
        sleep=clock.sleep,
        now=_now(),
    )

    assert answer["state"] == "held"
    assert answer["result"] == "ok"
    assert fake.modes("confirm") == []
    assert fake.modes("abort") == []
    receipt = store.read_json(store.receipt_path(step["plan_id"]))
    assert receipt["state"] == "held"
    assert receipt["dcs"]["win-dc1"]["state"] == "matched"


def test_a_step_past_its_deadline_sends_nothing_and_writes_no_receipt() -> None:
    """The deadline of the step is in the past: nothing goes out and no
    receipt is written."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    step = record["steps"][0]

    answer = ad_apply._apply_loaded(
        step["plan_id"],
        step,
        {"nbf": NBF, "exp": NBF + RESERVE, "token": approval["steps"][0]["token"]},
        deadline=clock() - 1.0,
        send=fake,
        devices=devices,
        clock=clock,
        sleep=clock.sleep,
        now=_now(),
    )

    assert answer["state"] == "refused"
    assert answer["code"] == "past_cutoff"
    assert fake.sent == []
    assert not store.receipt_path(step["plan_id"]).exists()


# ---- the tools ----------------------------------------------------------


def _inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An inventory with the two write entries of the lab."""
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("192.0.2.10 ssh-ed25519 synthetic\n", encoding="utf-8")
    key = tmp_path / "id_ed25519"
    key.write_text("synthetic\n", encoding="utf-8")
    key.chmod(0o600)
    path = tmp_path / "devices.toml"
    path.write_text(
        "[devices.win-dc1]\n"
        'platform = "ad-samba-write"\n'
        'host = "192.0.2.10"\n'
        'user = "newton-ops@win.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n'
        'ad_domain = "win-dc1"\n'
        f'ad_domain_guid = "{harness.DOMAIN_GUID}"\n'
        f'delegated_ous = ["{OU_GUID}"]\n'
        'domain = "win.newton.test"\n'
        "\n"
        "[devices.win-dc2]\n"
        'platform = "ad-samba-write"\n'
        'host = "192.0.2.11"\n'
        'user = "newton-ops@win.newton.test"\n'
        f'known_hosts = "{known_hosts}"\n'
        f'key_file = "{key}"\n'
        'ad_domain = "win-dc1"\n'
        f'ad_domain_guid = "{harness.DOMAIN_GUID}"\n'
        'domain = "win.newton.test"\n'
    )
    path.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))


def test_the_apply_tool_refuses_a_device_that_is_not_the_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tool of the run takes the device of the record."""
    import newton_mcp.server as server

    _inventory(tmp_path, monkeypatch)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))

    result = server.newton_ad_apply_recipe("win-dc2", str(record["recipe_id"]))

    assert result == {"error": "the recipe belongs to another domain"}


def test_the_apply_tool_is_a_write_tool_of_the_ad_platforms() -> None:
    """The run of a recipe is one of the write tools of the AD
    platforms."""
    from newton_mcp.adapters import base

    assert "newton_ad_apply_recipe" in base.AD_WRITE_TOOLS


def test_a_step_is_not_a_change_the_change_tools_can_touch() -> None:
    """A step of a recipe is never a plan: the change tools refuse its
    plan id."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    step = record["steps"][0]

    with pytest.raises(WriteError) as caught:
        ad_apply.change_status(step["plan_id"], domain=harness.DOMAIN, devices=devices)

    assert str(caught.value) == "the plan record is not found or is invalid"

    with pytest.raises(WriteError) as caught:
        ad_apply.abort_change(step["plan_id"], domain=harness.DOMAIN, devices=devices)

    assert str(caught.value) == "the plan record is not found or is invalid"


def test_the_change_tools_refuse_a_step_of_a_recipe_through_the_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tools of the change never touch a step of a recipe: they refuse
    its plan id and nothing goes out."""
    import newton_mcp.server as server
    from newton_mcp.ad.write import transport

    _inventory(tmp_path, monkeypatch)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    _written(record, _approval(record))
    step = record["steps"][0]

    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("nothing may be sent")

    monkeypatch.setattr(transport, "send", refuse)

    assert server.newton_ad_change_status("win-dc1", str(step["plan_id"])) == {
        "error": "the plan record is not found or is invalid"
    }
    assert server.newton_ad_abort_change("win-dc1", str(step["plan_id"])) == {
        "error": "the plan record is not found or is invalid"
    }


# ---- the steps of the record ---------------------------------------------


def test_a_step_that_is_not_a_dict_is_refused() -> None:
    """A step of the record is not a step: the run is refused, not a
    crash."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][1] = "disable"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_step_with_a_plan_id_that_names_no_plan_is_refused() -> None:
    """The plan id of a step is not a plan id: the run is refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["plan_id"] = "not-a-plan-id"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_two_steps_with_the_same_plan_id_are_refused() -> None:
    """Two steps of the record name the same plan: the run is refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][1]["plan_id"] = record["steps"][0]["plan_id"]
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_two_steps_with_the_same_txid_are_refused() -> None:
    """Two steps of the record carry the same txid: the run is refused, and
    nothing goes out."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][1]["txid"] = record["steps"][0]["txid"]
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_step_with_a_secret_is_refused() -> None:
    """A step of the record carries a `secret` key, and no verb of a recipe
    takes one: it is not signed, so the run is refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["secret"] = "the password of the test"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_step_of_another_recipe_is_refused() -> None:
    """A step of the record belongs to another recipe: the run is
    refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["recipe_id"] = "d" * 32
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_step_of_another_device_is_refused() -> None:
    """A step of the record is aimed at another device: the run is
    refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["device"] = "win-dc2"
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_step_signed_with_another_window_is_refused() -> None:
    """A step of the record is signed with another window: the run is
    refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["window"] = 600
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_step_whose_window_is_not_a_number_is_refused() -> None:
    """The window of a step is not a number: the run is refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["steps"][0]["window"] = str(WINDOW)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_record_with_another_window_is_refused() -> None:
    """The record is signed with another window: the run is refused."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    record["window"] = 600
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the recipe record is not found or is invalid"
    assert fake.sent == []


def test_a_pinned_pdc_of_another_platform_is_refused() -> None:
    """The record pins a domain controller of another platform: a recipe
    runs on the Samba write entry until a Windows live run passes."""
    lab = _lab()
    # the PDC role is on the second DC
    lab.helpers["win-dc1"].pdc = False
    lab.helpers["win-dc2"].pdc = True
    devices = _devices(lab)
    devices["win-dc2"] = dataclasses.replace(
        devices["win-dc2"], platform="ad-windows-write"
    )
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "recipes run on ad-samba-write only until a Windows live run passes"
    )
    assert fake.sent == []


# ---- the locks of the steps ----------------------------------------------


def test_a_step_whose_lock_is_held_is_refused() -> None:
    """The lock of a step is held by another run: nothing goes out and the
    run leaves no marker."""
    import fcntl

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    _written(record, approval)
    lock = store.receipts_dir() / f".{record['steps'][0]['plan_id']}.lock"
    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle = open(lock, "w")
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        with pytest.raises(WriteError) as caught:
            _apply_recipe(
                harness.DOMAIN,
                str(record["recipe_id"]),
                send=fake,
                devices=devices,
                clock=clock,
                sleep=clock.sleep,
                now=_now(),
            )
    finally:
        fcntl.flock(handle, fcntl.LOCK_UN)
        handle.close()

    assert str(caught.value) == "another run of this recipe is going on this host"
    assert fake.sent == []
    assert not store.recipe_pending_path(str(record["recipe_id"])).exists()
    assert not store.recipe_receipt_path(str(record["recipe_id"])).exists()


def test_a_lock_of_a_step_that_cannot_be_taken_closes_the_locks_already_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The lock of the second step could not be opened: the lock of the first
    step is given back, so another run of that step may go out."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    taken: list[str] = []
    take = ad_apply._take_plan_lock

    def fail_on_the_second(plan_id: str) -> int:
        taken.append(plan_id)
        if len(taken) == 2:
            raise OSError("the state directory is full")
        return take(plan_id)

    with monkeypatch.context() as patch:
        patch.setattr(ad_apply, "_take_plan_lock", fail_on_the_second)
        with pytest.raises(OSError) as caught:
            _run(record, approval, fake, clock, devices)

    assert str(caught.value) == "the state directory is full"
    # the lock of the first step is free again
    try:
        lock = take(str(record["steps"][0]["plan_id"]))
    except ad_apply.PlanLockError as exc:
        pytest.fail(f"the lock of the first step was not given back: {exc.code}")
    os.close(lock)
    assert fake.sent == []


def test_a_second_run_of_a_record_that_shares_a_step_is_refused() -> None:
    """Two records that share a step: the second run is refused while the
    first one holds the lock of the step."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    other_id = "c" * 32
    other_record = _record(
        lab,
        devices,
        recipe_id=other_id,
        steps=[dict(step, recipe_id=other_id) for step in record["steps"]],
    )
    other_approval = _approval(other_record)
    fake = Fake(lab)
    other_fake = Fake(lab)
    clock = FakeClock()
    caught: list[WriteError] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply" and not caught:
            try:
                _run(other_record, other_approval, other_fake, clock, devices)
            except WriteError as exc:
                caught.append(exc)
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "confirmed"
    assert len(caught) == 1
    assert str(caught[0]) == "another run of this recipe is going on this host"
    assert other_fake.sent == []
    assert not store.recipe_pending_path(other_id).exists()
    assert not store.recipe_receipt_path(other_id).exists()


# ---- the time of the run -------------------------------------------------


def test_the_approval_bounds_the_run_before_the_window_does() -> None:
    """The approval has the time of two steps left: the second step is not
    sent when its send would land after the approval runs out.

    The clock of the test moves less than it did before: the bound of the
    approval keeps one timeout for the preflight of a step before its send, so
    the step that lands in that second is not sent any more.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record, exp=NBF + 2 * 150 + 120)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            # the first step took the time the approval had left
            clock.now += 200
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert len(fake.requests("apply")) == 1
    assert result["steps"][1]["state"] == "refused"
    assert result["steps"][1]["code"] == "past_cutoff"
    assert result["outcome"] == "aborted"


def test_the_confirms_go_out_even_when_the_approval_is_almost_out() -> None:
    """The approval had 420 seconds left when the run started and both steps
    verified: the clock stands at t=389 when the confirms go out, and both
    confirms go out anyway, because the domain controller checks no expiry of
    the approval on a confirm."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record, exp=NBF + 420)
    fake = Fake(lab)
    clock = FakeClock()
    confirms: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm":
            confirms.append(str(body["txid"]))
            if len(confirms) == 1:
                # the confirm of the first step took the rest of the time
                # the run had
                clock.now = 1000.0 + 389
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert len(fake.requests("apply")) == 2
    assert confirms == [str(step["txid"]) for step in record["steps"]]
    assert [one["state"] for one in result["steps"]] == ["confirmed", "confirmed"]
    assert result["outcome"] == "confirmed"


def _run_of_two_steps(moment: datetime, recipe_id: str) -> tuple[Fake, dict[str, Any]]:
    """The run of a recipe of two steps whose approval runs out in 420
    seconds, with the first step taking 180 of them."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, recipe_id=recipe_id, count=2)
    approval = _approval(record, exp=NBF + 420)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            applies.append(name)
            if len(applies) == 1:
                # the first step took the time the approval had left
                clock.now += 180
        return None

    fake.answer = answer

    return fake, _run(record, approval, fake, clock, devices, now=moment)


def test_a_moment_with_a_fraction_of_a_second_bounds_the_approval_one_second_earlier() -> (
    None
):
    """The same run with a moment that carries a fraction of a second: the
    time the approval has left is counted with the moment rounded up, so the
    bound of the approval is one second earlier and the second step is not
    sent."""
    whole_fake, whole = _run_of_two_steps(_now(), "c" * 32)
    fraction_fake, fraction = _run_of_two_steps(
        _now() + timedelta(seconds=0.9), "d" * 32
    )

    assert len(whole_fake.requests("apply")) == 2
    assert whole["outcome"] == "confirmed"
    assert len(fraction_fake.requests("apply")) == 1
    assert fraction["steps"][1]["state"] == "refused"
    assert fraction["steps"][1]["code"] == "past_cutoff"
    assert fraction["outcome"] == "aborted"


def test_the_window_bounds_the_run_when_the_approval_is_generous() -> None:
    """The approval has time to spare: the window of the run is the bound
    of the sends."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record, exp=NBF + 1800)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            clock.now += 350
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert len(fake.requests("apply")) == 2
    assert result["outcome"] == "confirmed"


def test_the_window_of_the_run_refuses_the_step_that_would_land_after_it() -> None:
    """The approval has time to spare and the window of the run is over:
    the step is not sent."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record, exp=NBF + 1800)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            # the first step took the window of the run
            clock.now += 850
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert len(fake.requests("apply")) == 1
    assert result["steps"][1]["state"] == "refused"
    assert result["steps"][1]["code"] == "past_cutoff"
    assert result["outcome"] == "aborted"


# ---- the truth about the steps -------------------------------------------


def test_a_lost_confirm_whose_record_reads_confirmed_stays_written() -> None:
    """The confirm of the second step is refused and the record of the
    domain controller reads confirmed: the step stays written and counts
    as confirmed.

    This run did not confirm it, so the step is named by the answer of the
    run with the text that says the domain controller holds it confirmed.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    reads: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        txid = record["steps"][1]["txid"]
        if body["mode"] == "confirm" and body["txid"] == txid:
            return {"v": 1, "code": "error"}
        if body["mode"] == "status" and body["txid"] == txid:
            reads.append(txid)
            if len(reads) == 1:
                return {"v": 1, "code": "ok", "state": "armed"}
            return {"v": 1, "code": "ok", "state": "confirmed"}
        if body["mode"] == "abort" and body["txid"] == txid:
            return {"v": 1, "code": "error"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][1]["state"] == "confirmed"
    assert result["reverse"] == [
        {"step": 0, "verb": "disable", "state": "confirmed", "reverse": "enable"},
        {
            "step": 1,
            "verb": "member-remove",
            "state": "confirmed",
            "reverse": "member-add",
            "note": recipe_apply.CONFIRMED_ELSEWHERE_MESSAGE,
        },
    ]


def test_a_lost_confirm_whose_record_reads_undo_failed_stays_written() -> None:
    """The confirm of the second step is refused and the record of the
    domain controller reads undo_failed: the step keeps that state and is
    in the reverse list."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    reads: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        txid = record["steps"][1]["txid"]
        if body["mode"] == "confirm" and body["txid"] == txid:
            return {"v": 1, "code": "error"}
        if body["mode"] == "status" and body["txid"] == txid:
            reads.append(txid)
            if len(reads) == 1:
                return {"v": 1, "code": "ok", "state": "armed"}
            return {"v": 1, "code": "ok", "state": "undo_failed"}
        if body["mode"] == "abort" and body["txid"] == txid:
            return {"v": 1, "code": "error"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][1]["state"] == "undo_failed"
    assert result["reverse"] == [
        {"step": 0, "verb": "disable", "state": "confirmed", "reverse": "enable"},
        {
            "step": 1,
            "verb": "member-remove",
            "state": "undo_failed",
            "reverse": "member-add",
        },
    ]


def test_an_abort_with_conflicts_leaves_the_step_changed() -> None:
    """The undo of the second step found a conflict: the undo restored
    nothing, so the step stays as it is, the run is a partial one and the
    step is in the reverse list."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == record["steps"][0]["txid"]:
            # somebody changed the group behind the run's back, and the
            # confirm of the first step is lost
            lab.helpers["win-dc1"].touch(GROUPS["engineering"][0])
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert [one["state"] for one in result["steps"]] == ["undone", "undo_failed"]
    assert result["reverse"] == [
        {
            "step": 1,
            "verb": "member-remove",
            "state": "undo_failed",
            "reverse": "member-add",
        },
    ]


def test_a_confirm_skipped_for_time_with_clean_aborts_is_an_aborted_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """There was no time left for the confirm of the first step and every
    abort ran: nothing stays written, so the run is an aborted one, and the
    answer says the time of the run ran out.

    The margin the confirms keep is one second bigger here, so the confirm
    of the first step has no time left when the verify of the step ends
    just before the end of the window of the run.
    """
    from newton_mcp.ad.write import recipe_apply

    monkeypatch.setattr(recipe_apply, "CONFIRM_RESERVE_S", 31)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record, exp=NBF + 1800)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "read" and name == "win-dc2":
            # the verify of the step ended past the last moment a confirm
            # may go out
            _past_the_last_confirm(clock)
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert fake.modes("confirm") == []
    assert result["outcome"] == "aborted"
    assert [one["state"] for one in result["steps"]] == ["undone"]
    assert result["message"] == (
        "The recipe stopped at step 1 of 1: the time of the run ran out "
        "before that step was confirmed, so it and the steps armed with it "
        "were put back."
    )


def test_a_confirm_skipped_for_time_whose_record_reads_confirmed_is_not_a_confirmed_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """There was no time left for the confirm of the first step, but the
    record of the domain controller reads confirmed: the step counts as
    confirmed and no confirm was sent.

    This run confirmed nothing, so the run does not claim the recipe is
    confirmed: the step is in the reverse list with the text that says the
    domain controller holds it confirmed from an earlier apply.

    The margin the confirms keep is one second bigger here, so the confirm
    of the first step has no time left when the verify of the step ends
    just before the end of the window of the run.
    """
    from newton_mcp.ad.write import recipe_apply

    monkeypatch.setattr(recipe_apply, "CONFIRM_RESERVE_S", 31)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record, exp=NBF + 1800)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "read" and name == "win-dc2":
            _past_the_last_confirm(clock)
        if body["mode"] == "status" and body["txid"] == record["steps"][0]["txid"]:
            return {"v": 1, "code": "ok", "state": "confirmed"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert fake.modes("confirm") == []
    assert result["steps"][0]["state"] == "confirmed"
    assert result["outcome"] == "partial"
    assert [one["step"] for one in result["reverse"]] == [0]
    assert result["reverse"][0]["note"] == recipe_apply.CONFIRMED_ELSEWHERE_MESSAGE


# ---- the error path ------------------------------------------------------


def test_an_abort_that_raises_does_not_stop_the_others() -> None:
    """The abort of the second step raised: the first step is put back
    anyway and the approval is gone.

    The step whose apply was in flight is put back as well, and its own
    abort raised too, so the run says it did not finish cleanly.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            applies.append(name)
            if len(applies) == 3:
                raise RuntimeError("the sender of the test broke")
        if body["mode"] == "abort" and body["txid"] == record["steps"][1]["txid"]:
            raise RuntimeError("the abort of the test broke")
        return None

    fake.answer = answer

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host and did not finish "
        "cleanly: some steps stay written or may stay written; read the step "
        "receipts"
    )
    assert fake.modes("abort") == ["abort", "abort", "abort"]
    receipt = store.read_json(store.receipt_path(record["steps"][0]["plan_id"]))
    assert receipt["state"] == "undone"
    receipt = store.read_json(store.receipt_path(record["steps"][1]["plan_id"]))
    assert receipt["state"] == "abort_failed"
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_a_keyboard_interrupt_during_a_step_deletes_the_approval() -> None:
    """The run was interrupted: the approval is gone and the interruption
    is not hidden."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            applies.append(name)
            if len(applies) == 2:
                raise KeyboardInterrupt()
        return None

    fake.answer = answer

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_an_error_after_a_confirm_says_the_confirmed_steps_stay_written() -> None:
    """The run stopped on an error after a step was confirmed: the answer
    says the confirmed steps stay written."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == record["steps"][1]["txid"]:
            raise RuntimeError("the sender of the test broke")
        return None

    fake.answer = answer

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host and did not finish "
        "cleanly: some steps stay written or may stay written; read the step "
        "receipts"
    )
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_a_step_whose_apply_is_unknown_is_in_the_reverse_list() -> None:
    """The link went down on the apply of the second step: Newton does not
    know whether that step was written, so the run is a partial one and the
    step is in the reverse list with the first step put back.

    The cleanup of the run puts that step back as well, and it does not
    know whether its own undo ran: the step reads abort_failed, and the
    change may stay written.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] in ("apply", "status") and body.get("txid") == record["steps"][1]["txid"]:
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert "did not finish cleanly" in str(result["message"])
    assert [one["state"] for one in result["steps"]] == ["undone", "abort_failed"]
    assert [one["step"] for one in result["reverse"]] == [1]
    assert result["reverse"][0]["state"] == "abort_failed"


def test_an_error_after_a_held_step_whose_abort_raises_says_the_run_is_partial() -> (
    None
):
    """The sender raised after the first step was held and the abort of that
    step raised too: the step may stay written, so the answer says the run did
    not finish cleanly."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            applies.append(name)
            if len(applies) == 2:
                raise RuntimeError("the sender of the test broke")
        if body["mode"] == "abort":
            raise RuntimeError("the abort of the test broke")
        return None

    fake.answer = answer

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host and did not finish "
        "cleanly: some steps stay written or may stay written; read the step "
        "receipts"
    )
    receipt = store.read_json(store.receipt_path(record["steps"][0]["plan_id"]))
    assert receipt["state"] == "abort_failed"


def test_a_lost_confirm_whose_record_cannot_be_read_keeps_the_step_unknown() -> None:
    """The confirm of the first step was lost and the record of the domain
    controller cannot be read: the first step stays unknown, and it is not put
    back again.  The abort of the second step raised: that is a failure of its
    own, and the first step keeps its state."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == record["steps"][0]["txid"]:
            # the domain controller did not record the confirm
            return {"v": 1, "code": "error"}
        if body["mode"] == "status":
            raise RuntimeError("the record of the test cannot be read")
        if body["mode"] == "abort" and body["txid"] == record["steps"][1]["txid"]:
            raise RuntimeError("the abort of the test broke")
        if body["mode"] == "abort":
            return {"v": 1, "code": "error"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "confirm_unknown"
    assert result["steps"][1]["state"] == "abort_failed"
    receipt = store.read_json(store.receipt_path(record["steps"][0]["plan_id"]))
    assert receipt["state"] == "confirm_unknown"
    assert "did not finish cleanly" in str(result["message"])


def test_an_error_on_this_host_says_the_approval_could_not_be_deleted() -> None:
    """The run stopped on an error and the approval could not be deleted: the
    answer says so, so the owner deletes the file by hand.

    The apply that raised may have reached the domain controller, so the
    run does not claim that nothing changed.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            # the approval cannot be deleted: its path is a directory now
            path = store.recipe_approval_path(str(record["recipe_id"]))
            path.unlink()
            path.mkdir()
            raise RuntimeError("the sender of the test broke")
        return None

    fake.answer = answer

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host and did not finish "
        "cleanly: some steps stay written or may stay written; read the step "
        "receipts; the approval could not be deleted: delete its file"
    )


# ---- a failure at every call of the run -----------------------------------

#: The failures the test plants in a call of the run: the call is not made
#: at all, the call reaches the domain controller and its answer is lost,
#: the call reaches it and the run is interrupted, and the call reaches it
#: and the link fails.
FAILURES = ("not_sent", "lost", "interrupted", "link")

#: The steps of the recipe of the failure test.
FAILURE_STEPS = 3


def _fault(
    lab: harness.Lab, index: int, kind: str
) -> Callable[[int, Any, dict[str, Any]], None]:
    """The fault of one call of the run.

    The call with the number is the one the fault is planted in: with
    ``not_sent`` the call is never made, so nothing reaches the domain
    controller; the other three make the call reach it and lose the
    answer of it.
    """

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if at != index:
            return
        if kind == "not_sent":
            raise RuntimeError("the sender of the test broke")
        lab.send(target, body)
        if kind == "lost":
            raise RuntimeError("the sender of the test broke")
        if kind == "interrupted":
            raise KeyboardInterrupt()
        raise ad_apply.transport.TransportError("unavailable", "the link is down")

    return fault


def _recipe_of_three_steps(
    index: int,
) -> tuple[harness.Lab, dict[str, Any], dict[str, Any], dict[str, Any]]:
    """A fresh lab, record, approval and inventory of a recipe of three steps.

    Every case of the failure test gets its own recipe id, so the receipt
    of an earlier case never refuses the next one.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, recipe_id=f"{index:032x}", count=FAILURE_STEPS)
    approval = _approval(record)
    return lab, record, approval, devices


def _calls_of_the_run() -> int:
    """How many calls the run of a recipe of three steps makes."""
    lab, record, approval, devices = _recipe_of_three_steps(1)
    fake = Fake(lab)
    clock = FakeClock()

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "confirmed"
    return len(fake.sent)


def _records_of(
    lab: harness.Lab, record: Mapping[str, Any]
) -> list[dict[str, Any] | None]:
    """The record the domain controller holds for every step of the recipe."""
    helper = lab.helpers[str(record["pdc"])]
    return [
        helper.records.get(str(step["txid"])) for step in record["steps"]
    ]


@pytest.mark.parametrize("kind", FAILURES)
def test_a_failure_at_every_call_of_the_run_agrees_with_the_dc(kind: str) -> None:
    """The answer of the run must not claim more than the domain controller holds.

    The run of a recipe of three steps makes a known number of calls to
    the domain controller.  A failure is planted in each of them, one
    after the other: the call is never made, the call reaches the domain
    controller and its answer is lost, the call reaches it and the run is
    interrupted, and the call reaches it and the link fails.  Whatever the
    failure, the answer of the run agrees with what the domain controller
    holds: a run that says confirmed has every step confirmed there, a run
    that says aborted has nothing armed or confirmed there, and a step
    that is armed or confirmed there is named by the answer.
    """
    calls = _calls_of_the_run()
    for index in range(calls):
        lab, record, approval, devices = _recipe_of_three_steps(index + 2)
        fake = Fake(lab)
        clock = FakeClock()
        fake.fault = _fault(lab, index, kind)

        result: dict[str, Any] | None = None
        text: str | None = None
        interrupted = False
        try:
            result = _run(record, approval, fake, clock, devices)
        except WriteError as exc:
            text = str(exc)
        except KeyboardInterrupt:
            interrupted = True

        _check_the_answer(lab, record, result, text, interrupted, kind, index)


def _check_the_answer(
    lab: harness.Lab,
    record: Mapping[str, Any],
    result: dict[str, Any] | None,
    text: str | None,
    interrupted: bool,
    kind: str,
    index: int,
) -> None:
    """What the answer of the run must say about what the domain controller holds."""
    from newton_mcp.ad.write import recipe_apply

    if kind == "interrupted":
        assert interrupted, f"the interruption of the call {index} was hidden"
    else:
        assert not interrupted, (
            f"the call {index} interrupted the run without a reason"
        )

    records = _records_of(lab, record)
    states = [str((one or {}).get("state")) for one in records]
    confirmed = result is not None and result["outcome"] == "confirmed"

    if confirmed:
        # a run that says confirmed has every step confirmed on the DC
        assert states == ["confirmed"] * FAILURE_STEPS

    if (result is not None and result["outcome"] == "aborted") or text == (
        recipe_apply.STOPPED
    ):
        # nothing is armed or confirmed on the DC, and no undo left a
        # conflict behind
        assert "armed" not in states
        assert "confirmed" not in states
        for one in records:
            assert not (one and one.get("conflicts"))

    for position, one in enumerate(records):
        if one is None or one.get("state") not in ("armed", "confirmed"):
            continue
        if confirmed:
            # the step is part of a confirmed answer
            continue
        # the step is written on the domain controller: the answer of
        # the run names it, and its receipt does not say it is back
        if interrupted:
            # the run was interrupted: there is no answer to read
            pass
        elif result is not None:
            assert position in [
                entry["step"] for entry in result.get("reverse", [])
            ], f"the step {position} is not named by the answer of the run"
        else:
            assert text == recipe_apply.STOPPED_PARTIAL, (
                f"the run stopped with {text!r} while the step {position} "
                "is written on the domain controller"
            )
        receipt = store.read_json(
            store.receipt_path(str(record["steps"][position]["plan_id"]))
        )
        assert receipt["state"] not in ("undone", "not_applied", "refused")

    # the tokens of the approval never stay on the disk
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_an_exception_after_the_dc_wrote_a_step_puts_that_step_back() -> None:
    """The apply of the second step reached the domain controller and the
    sender broke: the step is put back and its receipt says so."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    applies: list[str] = []

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] != "apply":
            return
        applies.append(str(getattr(target, "name", "")))
        if len(applies) == 2:
            # the domain controller wrote the step, the answer is lost
            lab.send(target, body)
            raise RuntimeError("the sender of the test broke")

    fake.fault = fault

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    # the step the domain controller wrote is put back
    helper = lab.helpers[str(record["pdc"])]
    assert helper.records[str(record["steps"][1]["txid"])]["state"] == "undone"
    receipt = store.read_json(store.receipt_path(str(record["steps"][1]["plan_id"])))
    assert receipt["state"] == "undone"
    # and the answer says the run stopped
    assert str(caught.value) == (
        "the recipe run stopped on an error on this host; the armed steps "
        "were put back"
    )


def test_a_raising_confirm_sender_keeps_the_step_confirm_unknown() -> None:
    """The confirm of the second step raised and the link stayed down: the
    step keeps confirm_unknown, and it is never put back as abort_failed."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    txid = str(record["steps"][1]["txid"])

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] == "confirm" and str(body["txid"]) == txid:
            raise RuntimeError("the sender of the test broke")
        if body["mode"] == "abort" and str(body["txid"]) == txid:
            raise RuntimeError("the sender of the test broke")

    fake.fault = fault

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.receipt_path(str(record["steps"][1]["plan_id"])))
    assert receipt["state"] == "confirm_unknown"
    assert receipt["state"] != "abort_failed"
    # the answer says the run did not finish cleanly: the step may stay written
    assert str(caught.value) == (
        "the recipe run stopped on an error on this host and did not finish "
        "cleanly: some steps stay written or may stay written; read the step "
        "receipts"
    )


# ---- a replayed step, a clean undo and an interrupted run ----------------


def test_a_step_that_already_has_a_receipt_refuses_the_run() -> None:
    """An earlier apply of the second step left a receipt on the disk: this
    run would put back what that apply wrote, so it is refused before
    anything is sent.

    Nothing goes out, no marker of the run is written, the receipt of the
    earlier apply is left as it is and the approval is left as it is.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    step = record["steps"][1]
    # an earlier apply of the second step left its receipt on the disk
    store.write_json(
        store.receipt_path(str(step["plan_id"])),
        {
            "v": 1,
            "plan_id": str(step["plan_id"]),
            "txid": str(step["txid"]),
            "device": str(step["device"]),
            "verb": str(step["verb"]),
            "state": "confirmed",
            "code": "ok",
            "created_at": "2026-11-28T00:00:00+00:00",
        },
    )
    before = store.receipt_path(str(step["plan_id"])).read_bytes()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == recipe_apply.STEP_RECEIPT_EXISTS
    assert fake.sent == []
    assert not store.recipe_pending_path(str(record["recipe_id"])).exists()
    # the receipt of the earlier apply is the one that owns it
    assert store.receipt_path(str(step["plan_id"])).read_bytes() == before
    assert store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_a_recipe_whose_txid_the_dc_already_holds_is_not_confirmed() -> None:
    """The domain controller holds the txid of the only step of the recipe
    already: it refuses the apply as a replay, so this run wrote nothing for
    it and it does not put it back.

    The run does not claim the recipe is confirmed: the step of the earlier
    apply may be armed or confirmed there.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            # the domain controller holds this txid already
            lab.helpers[str(record["pdc"])].records[str(body["txid"])] = {
                "txid": str(body["txid"]),
                "state": "confirmed",
                "restored": False,
                "conflicts": [],
            }
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] != "confirmed"
    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "replay"
    assert fake.requests("abort") == []
    assert [one["step"] for one in result["reverse"]] == [0]


def test_an_abort_without_a_list_of_conflicts_is_not_a_clean_undo() -> None:
    """The domain controller answered the abort with ok but no list of
    conflicts, and its record says the step is undone without a list of
    conflicts either: Newton does not know that the undo left nothing
    behind, so the run does not claim the recipe changed nothing.

    The record does not say what the undo restored either, so the step
    reads undo_failed and stays in the reverse list: the change may stay
    written.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    txid = str(record["steps"][0]["txid"])

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm":
            # the confirm of the step is lost
            return {"v": 1, "code": "error"}
        if body["mode"] == "status" and body["txid"] == txid:
            return {"v": 1, "code": "ok", "state": "undone"}
        if body["mode"] == "abort" and body["txid"] == txid:
            # the answer of the abort carries no list of conflicts
            return {"v": 1, "code": "ok"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "undo_failed"
    assert [one["step"] for one in result["reverse"]] == [0]
    assert "did not finish cleanly" in str(result["message"])


@pytest.mark.parametrize("record_state", ["not_applied", "conflict"])
def test_a_record_state_that_is_not_a_state_of_the_dc_is_no_evidence(
    record_state: str,
) -> None:
    """The apply of the step was lost and the record of the domain
    controller reads a word of Newton's own: that is not a state of the
    domain controller, so it says nothing about the change.

    The step reads abort_failed: the change may stay written, so the run is
    a partial one and the step is in the reverse list.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        if body["mode"] == "abort":
            return {"v": 1, "code": "error"}
        if body["mode"] == "status":
            return {"v": 1, "code": "ok", "state": record_state}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "abort_failed"
    assert [one["step"] for one in result["reverse"]] == [0]


def test_an_abort_answer_with_a_code_that_is_not_a_word_stores_no_code() -> None:
    """The domain controller answered the abort with a code that is not a
    word: Newton stores no code for it.

    The step reads the state of the record of the domain controller, and the
    change may stay written, so the run is a partial one and the step is in
    the reverse list.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        if body["mode"] == "abort":
            # the answer carries a code that is not a word
            return {"v": 1, "code": 7}
        if body["mode"] == "status":
            return {"v": 1, "code": "ok", "state": "armed"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "armed"
    assert result["steps"][0]["code"] is None
    receipt = store.read_json(store.receipt_path(record["steps"][0]["plan_id"]))
    assert receipt["code"] is None


def test_the_receipt_of_a_step_the_run_finishes_is_not_pending() -> None:
    """The apply of the step reached the domain controller and the run was
    interrupted: the receipt of the step is a final one, so it does not read
    pending any more and it does not carry the message of the pending
    receipt.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] != "apply":
            return
        # the domain controller wrote the step, the run was interrupted
        lab.send(target, body)
        raise KeyboardInterrupt()

    fake.fault = fault

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.receipt_path(str(record["steps"][0]["plan_id"])))
    assert receipt.get("pending") is not True
    assert receipt.get("message") != ad_apply.PENDING_MESSAGE
    assert receipt["state"] == "undone"


def test_the_lock_of_the_recipe_is_closed_when_the_lock_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The lock of the recipe could not be taken: the descriptor of it is
    closed, so the file it names is not held open.
    """
    from newton_mcp.ad.write import recipe_apply

    opened: list[int] = []

    class _Os:
        """The os of the run, with the open of it recorded."""

        def __init__(self, real: Any) -> None:
            self._real = real

        def open(self, *args: Any, **kwargs: Any) -> int:
            descriptor = self._real.open(*args, **kwargs)
            opened.append(descriptor)
            return descriptor

        def __getattr__(self, name: str) -> Any:
            return getattr(self._real, name)

    class _Fcntl:
        """The fcntl of the run, whose lock always fails."""

        def __init__(self, real: Any) -> None:
            self._real = real

        def flock(self, descriptor: int, operation: int) -> None:
            raise OSError("the lock of the test broke")

        def __getattr__(self, name: str) -> Any:
            return getattr(self._real, name)

    monkeypatch.setattr(recipe_apply, "os", _Os(os))
    monkeypatch.setattr(recipe_apply, "fcntl", _Fcntl(fcntl))

    with pytest.raises(OSError):
        recipe_apply._take_lock(RECIPE_ID)

    assert len(opened) == 1
    with pytest.raises(OSError):
        os.fstat(opened[0])


def test_an_interrupt_before_the_first_send_leaves_no_approval() -> None:
    """The run was interrupted before the first apply left this host: the
    approval is gone, so no token of it stays on the disk, and the
    interruption is not hidden.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] == "apply":
            raise KeyboardInterrupt()

    fake.fault = fault

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()


def test_an_interrupt_after_the_marker_leaves_no_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run was interrupted after the marker of the run was written and
    before the first apply went out: the approval is gone, so no token of it
    stays on the disk.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)

    class _Clock(FakeClock):
        """A clock that interrupts the run at its second reading.

        The first reading is the start of the run, the second one is the
        first apply of it: the marker of the run is written between them.
        """

        def __init__(self, now: float = 1000.0) -> None:
            super().__init__(now)
            self.calls = 0

        def __call__(self) -> float:
            self.calls += 1
            if self.calls == 2:
                raise KeyboardInterrupt()
            return self.now

    clock = _Clock()

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()
    assert store.recipe_pending_path(str(record["recipe_id"])).exists()
    assert fake.requests("apply") == []


def test_an_interrupt_with_a_failed_approval_delete_names_the_token_error() -> None:
    """The run was interrupted and the approval could not be deleted: the
    receipt of the recipe says so, so the owner deletes the file by hand.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] != "apply":
            return
        # the approval cannot be deleted: its path is a directory now
        path = store.recipe_approval_path(str(record["recipe_id"]))
        path.unlink()
        path.mkdir()
        raise KeyboardInterrupt()

    fake.fault = fault

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.recipe_receipt_path(str(record["recipe_id"])))
    assert receipt["token_error"] == recipe_apply.TOKEN_ERROR_MESSAGE


# ---- the truth of the steps of the run (fix 6) ------------------------------


def test_an_abort_that_restored_nothing_is_not_a_clean_undo() -> None:
    """The domain controller answered the abort of the step with ok and said
    it restored nothing: the undo did not put the target back, so the step
    stays written.

    The step reads undo_failed, it is in the reverse list and the run is a
    partial one: the run does not claim that it changed nothing.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    txid = str(record["steps"][0]["txid"])

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm":
            # the confirm of the step is lost
            return {"v": 1, "code": "error"}
        if body["mode"] == "status" and body["txid"] == txid:
            return {"v": 1, "code": "ok", "state": "armed"}
        if body["mode"] == "abort" and body["txid"] == txid:
            # the undo ran and restored nothing
            return {"v": 1, "code": "ok", "restored": False, "conflicts": []}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["result"] == "error"
    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "undo_failed"
    assert [one["step"] for one in result["reverse"]] == [0]


def test_a_step_whose_own_undo_restored_nothing_stays_changed() -> None:
    """The verify of the step failed and the undo of the step restored
    nothing: the step changed nothing only when the undo put the target
    back.

    The step stays in the reverse list and the run is a partial one.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            # the second domain controller does not see the write
            lab.lag("win-dc2")
        if body["mode"] == "abort":
            # the undo ran and restored nothing
            return {"v": 1, "code": "ok", "restored": False, "conflicts": []}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "not_tested"
    assert [one["step"] for one in result["reverse"]] == [0]


def test_a_record_that_reads_undone_without_a_restored_is_not_a_clean_undo() -> (
    None
):
    """The domain controller answered the abort with ok and no list of
    conflicts, and its record reads undone without saying what it restored:
    Newton does not know that the undo put the target back.

    The step reads undo_failed and the run is a partial one.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    txid = str(record["steps"][0]["txid"])

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm":
            # the confirm of the step is lost
            return {"v": 1, "code": "error"}
        if body["mode"] == "status" and body["txid"] == txid:
            # the record says the step is undone but says nothing about what
            # the undo restored
            return {"v": 1, "code": "ok", "state": "undone", "conflicts": []}
        if body["mode"] == "abort" and body["txid"] == txid:
            # the answer of the abort carries no list of conflicts
            return {"v": 1, "code": "ok"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "undo_failed"
    assert [one["step"] for one in result["reverse"]] == [0]


def test_a_step_the_dc_holds_confirmed_is_not_a_confirmed_run() -> None:
    """The answer of the apply of the only step of the recipe is lost and the
    record of the domain controller reads confirmed: this run confirmed
    nothing, so it does not claim the recipe is confirmed.

    The step is in the reverse list with the text that says the domain
    controller holds it confirmed from an earlier apply.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    txid = str(record["steps"][0]["txid"])

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            raise ad_apply.transport.TransportError("unavailable", "the link is down")
        if body["mode"] == "status" and body["txid"] == txid:
            # the domain controller holds the txid confirmed already
            return {"v": 1, "code": "ok", "state": "confirmed"}
        if body["mode"] == "abort":
            return {"v": 1, "code": "error"}
        return None

    fake.answer = answer

    result = _run(record, approval, fake, clock, devices)

    assert result["result"] == "error"
    assert result["outcome"] == "partial"
    assert result["steps"][0]["state"] == "confirmed"
    assert [one["step"] for one in result["reverse"]] == [0]
    assert result["reverse"][0]["note"] == recipe_apply.CONFIRMED_ELSEWHERE_MESSAGE


def test_the_receipt_of_an_interrupted_run_claims_nothing_about_the_steps() -> (
    None
):
    """The run was interrupted after a step was confirmed and the abort of
    the next step failed: the receipt of the run says the run was interrupted
    and what the states of the steps are.

    It claims nothing about the steps being put back: the step that failed
    to be put back may stay written.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    txid = str(record["steps"][1]["txid"])

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm" and body["txid"] == txid:
            # the approval cannot be deleted: its path is a directory now
            path = store.recipe_approval_path(str(record["recipe_id"]))
            path.unlink()
            path.mkdir()
            raise KeyboardInterrupt()
        if body["mode"] == "abort":
            # the domain controller refuses the abort
            return {"v": 1, "code": "error"}
        return None

    fake.answer = answer

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.recipe_receipt_path(str(record["recipe_id"])))
    assert receipt["outcome"] == "partial"
    assert receipt["message"] == recipe_apply.INTERRUPTED_MESSAGE
    assert "put back" not in str(receipt["message"])


def test_an_interrupt_after_the_receipt_of_the_run_keeps_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run finished and wrote the receipt of the recipe, and the
    interruption came after it: the receipt of the run is not overwritten by
    the receipt of the interruption.

    The outcome of the run stays what the run said, and the failure of the
    delete of the approval is added to it.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(recipe_id: str) -> None:
        raise KeyboardInterrupt()

    monkeypatch.setattr(recipe_apply, "_remove_pending", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "confirm":
            # the approval cannot be deleted: its path is a directory now
            path = store.recipe_approval_path(str(record["recipe_id"]))
            path.unlink()
            path.mkdir()
        return None

    fake.answer = answer

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.recipe_receipt_path(str(record["recipe_id"])))
    assert receipt["outcome"] == "confirmed"
    assert receipt["token_error"] == recipe_apply.TOKEN_ERROR_MESSAGE
    # the receipt of the run is the one that was written: the receipt of the
    # interruption does not replace it
    assert "message" not in receipt


def test_an_interrupt_in_the_construction_of_the_run_deletes_the_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run was interrupted while it was built: the approval is gone, the
    marker of the run stays, and the interruption is not hidden.

    Nothing was sent, so nothing changed.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise KeyboardInterrupt()

    monkeypatch.setattr(recipe_apply, "_Run", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    assert fake.sent == []
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()
    assert store.recipe_pending_path(str(record["recipe_id"])).exists()


def test_an_interrupt_in_the_cleanup_names_the_token_error() -> None:
    """The run stopped on an error of this host and the cleanup of it was
    interrupted: the receipt of the recipe says the approval could not be
    deleted, and the interruption is not hidden.
    """
    from newton_mcp.ad.write import recipe_apply

    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body["mode"] == "apply":
            # the approval cannot be deleted: its path is a directory now
            path = store.recipe_approval_path(str(record["recipe_id"]))
            path.unlink()
            path.mkdir()
            raise RuntimeError("the sender of the test broke")
        if body["mode"] == "abort":
            # the cleanup of the run is interrupted
            raise KeyboardInterrupt()
        return None

    fake.answer = answer

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    receipt = store.read_json(store.recipe_receipt_path(str(record["recipe_id"])))
    assert receipt["token_error"] == recipe_apply.TOKEN_ERROR_MESSAGE


# ---- an error before the run exists (fix 6b) ------------------------------


def test_an_error_before_the_run_exists_raises_a_fixed_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run broke while it was built: the answer is a fixed text and never
    the error of the host.

    Nothing was sent, the approval is gone and the marker of the run stays, so
    the recipe cannot run again until it is removed.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("secret-ish text")

    monkeypatch.setattr(recipe_apply, "_Run", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host before its first step "
        "was sent; nothing was sent, and the recipe cannot run again until its "
        "pending marker is removed"
    )
    assert "secret-ish" not in str(caught.value)
    assert fake.sent == []
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()
    assert store.recipe_pending_path(str(record["recipe_id"])).exists()


def test_an_error_before_the_run_exists_with_a_failed_delete_carries_the_suffix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run broke while it was built and the approval could not be deleted:
    the answer says so, so the owner deletes the file by hand.

    The text is a fixed one all the same: the error of the host is not in it.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(*args: Any, **kwargs: Any) -> Any:
        # the approval cannot be deleted: its path is a directory now
        path = store.recipe_approval_path(RECIPE_ID)
        path.unlink()
        path.mkdir()
        raise RuntimeError("secret-ish text")

    monkeypatch.setattr(recipe_apply, "_Run", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run stopped on an error on this host before its first step "
        "was sent; nothing was sent, and the recipe cannot run again until its "
        "pending marker is removed; the approval could not be deleted: delete "
        "its file"
    )
    assert "secret-ish" not in str(caught.value)
    assert fake.sent == []


def test_a_clean_abort_drops_the_message_of_the_apply() -> None:
    """The answer of the apply was lost and the cleanup of the run put the
    step back cleanly: the receipt of the step is a final one that says the
    step was put back.

    It does not carry the message of the apply whose answer was lost: the
    run knows what the step did.
    """
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    def fault(at: int, target: Any, body: dict[str, Any]) -> None:
        if body["mode"] != "apply":
            return
        # the domain controller wrote the step, the answer is lost
        lab.send(target, body)
        raise ad_apply.transport.TransportError("unavailable", "the link is down")

    fake.fault = fault

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "aborted"
    receipt = store.read_json(store.receipt_path(str(record["steps"][0]["plan_id"])))
    assert receipt["state"] == "undone"
    assert "message" not in receipt


# ---- the marker of the run and the approval (fix 7) ------------------------


def test_an_interrupt_in_the_marker_of_the_run_leaves_no_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The marker of the run was written and the host was interrupted right
    after: the approval is gone, so no token of it stays on the disk.

    The run may have started, so the tokens of the approval never outlive it.
    The interruption is not hidden.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(
        recipe_id: str, record: Mapping[str, Any], moment: datetime
    ) -> None:
        # the marker of the run is on the disk and the host is interrupted
        store.write_json(
            store.recipe_pending_path(recipe_id),
            {"v": 1, "recipe_id": recipe_id},
        )
        raise KeyboardInterrupt()

    monkeypatch.setattr(recipe_apply, "_write_pending", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(KeyboardInterrupt):
        _run(record, approval, fake, clock, devices)

    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()
    assert store.recipe_pending_path(str(record["recipe_id"])).exists()
    assert fake.sent == []


def test_a_marker_that_cannot_be_written_leaves_no_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The marker of the run could not be written on this host: the approval
    is gone, so no token of it stays on the disk.

    The run may have started, so the tokens of the approval never outlive it.
    The refusal says why, with the text of the marker that could not be
    written.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(
        recipe_id: str, record: Mapping[str, Any], moment: datetime
    ) -> None:
        raise WriteError(recipe_apply.NOT_RECORDED)

    monkeypatch.setattr(recipe_apply, "_write_pending", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == recipe_apply.NOT_RECORDED
    assert not store.recipe_approval_path(str(record["recipe_id"])).exists()
    assert not store.recipe_pending_path(str(record["recipe_id"])).exists()
    assert fake.sent == []


def test_a_marker_that_cannot_be_written_and_a_failed_delete_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The marker of the run could not be written and the approval could not be
    deleted: the refusal says so, so the owner deletes the file by hand.
    """
    from newton_mcp.ad.write import recipe_apply

    def broken(
        recipe_id: str, record: Mapping[str, Any], moment: datetime
    ) -> None:
        # the approval cannot be deleted: its path is a directory now
        path = store.recipe_approval_path(recipe_id)
        path.unlink()
        path.mkdir()
        raise WriteError(recipe_apply.NOT_RECORDED)

    monkeypatch.setattr(recipe_apply, "_write_pending", broken)
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=1)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == (
        "the recipe run could not be recorded on this host, so nothing was "
        "sent; the approval could not be deleted: delete its file"
    )
    assert fake.sent == []


# ---- a recipe with more steps than its window (fix 7) -----------------------


def _lab_of_users(count: int) -> harness.Lab:
    """The lab of the tests of a long recipe: the account of the lab and one
    account of its own for every step of the recipe."""
    lab = harness.Lab()
    lab.add_user(uac=4260352, parent=harness.DOMAIN_GUID)
    for index in range(count):
        lab.add_user(
            guid=f"1f9619ff-8b86-d011-b42d-00c04fc9{index:04x}",
            sid=f"S-1-5-21-1-2-3-2{index:04d}",
            sam=f"user{index}",
            uac=512,
            parent=harness.DOMAIN_GUID,
        )
    return lab


def _steps_of_users(
    lab: harness.Lab,
    devices: dict[str, Any],
    count: int,
    recipe_id: str = RECIPE_ID,
) -> list[dict[str, Any]]:
    """The plans of the steps of a long recipe: one disable per account."""
    plans = []
    for index in range(count):
        plan = ad_plan.build_plan(
            harness.DOMAIN,
            "disable",
            [f"user{index}"],
            None,
            window=ad_recipe.RECIPE_WINDOW_S,
            recipe_id=recipe_id,
            send=lab.send,
            devices=devices,
        )
        plan["step"] = index
        plans.append(plan)
    return plans


def _long_recipe(
    count: int,
) -> tuple[harness.Lab, dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The lab, the inventory, the record and the approval of a recipe of
    ``count`` steps.

    The approval has the time of the whole run left: the gate of the window
    is the one under test, not the time of the approval.
    """
    lab = _lab_of_users(count)
    devices = _devices(lab)
    steps = _steps_of_users(lab, devices, count)
    record = _record(lab, devices, steps=steps)
    approval = _approval(record, exp=NBF + count * 150 + 120)
    return lab, devices, record, approval


def test_a_recipe_of_seven_steps_still_runs() -> None:
    """Seven steps still fit in the window of the run: the gate lets the run
    through and every step of it goes out."""
    lab, devices, record, approval = _long_recipe(7)
    fake = Fake(lab)
    clock = FakeClock()

    result = _run(record, approval, fake, clock, devices)

    assert result["outcome"] == "confirmed"
    assert len(fake.requests("apply")) == 7
    assert len(fake.requests("confirm")) == 7


def test_a_recipe_of_eight_steps_is_refused_before_it_starts() -> None:
    """Eight steps do not fit in the window of the run: the run is refused
    before it begins, so nothing is sent, no marker of the run is written and
    the approval is kept.

    The owner approves the recipe again, with a recipe that fits its window.
    """
    from newton_mcp.ad.write import recipe_apply

    lab, devices, record, approval = _long_recipe(8)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert recipe_apply.TOO_MANY_STEPS == (
        "this recipe has more steps than its window lets the run send; nothing "
        "was sent and the approval is kept"
    )
    assert str(caught.value) == recipe_apply.TOO_MANY_STEPS
    assert fake.sent == []
    assert not store.recipe_pending_path(str(record["recipe_id"])).exists()
    assert store.recipe_approval_path(str(record["recipe_id"])).exists()


# ---- the lock of the recipe never follows a symlink ------------


def _recipe_apply() -> Any:
    """The module under test, imported the way this file imports it."""
    from newton_mcp.ad.write import recipe_apply

    return recipe_apply


def _lock_name(recipe_id: str = RECIPE_ID) -> Path:
    directory = store.recipes_state_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return directory / f".{recipe_id}.lock"


def test_a_dangling_symlink_at_the_lock_name_is_refused_and_creates_nothing(
    tmp_path: Path,
) -> None:
    """An agent planted a dangling symlink at the name of the lock: the
    take is refused and no file is created at its target."""
    target = tmp_path / "planted-target"
    _lock_name().symlink_to(target)

    with pytest.raises(WriteError) as caught:
        _recipe_apply()._take_lock(RECIPE_ID)

    assert str(caught.value) == _recipe_apply().NOT_RECORDED
    assert not target.exists()


def test_a_symlink_to_a_file_at_the_lock_name_is_refused_and_leaves_it(
    tmp_path: Path,
) -> None:
    """A symlink to an existing file at the name of the lock is refused,
    and the file it points at is not changed."""
    target = tmp_path / "planted-file"
    target.write_bytes(b"kept\n")
    before = os.stat(target)
    _lock_name().symlink_to(target)

    with pytest.raises(WriteError) as caught:
        _recipe_apply()._take_lock(RECIPE_ID)

    assert str(caught.value) == _recipe_apply().NOT_RECORDED
    assert target.read_bytes() == b"kept\n"
    after = os.stat(target)
    assert (after.st_mode, after.st_mtime_ns) == (before.st_mode, before.st_mtime_ns)


def test_a_directory_at_the_lock_name_is_refused() -> None:
    _lock_name().mkdir()

    with pytest.raises(WriteError) as caught:
        _recipe_apply()._take_lock(RECIPE_ID)

    assert str(caught.value) == _recipe_apply().NOT_RECORDED


def test_a_plain_lock_is_taken_and_a_second_take_is_busy() -> None:
    first = _recipe_apply()._take_lock(RECIPE_ID)
    try:
        assert not _lock_name().is_symlink()
        with pytest.raises(WriteError) as caught:
            _recipe_apply()._take_lock(RECIPE_ID)
        assert str(caught.value) == _recipe_apply().BUSY
    finally:
        os.close(first)


def test_a_fifo_at_the_lock_name_is_refused_by_the_take() -> None:
    """A FIFO at the name of the lock is no regular file: the take refuses
    it at once."""
    os.mkfifo(_lock_name(), 0o600)

    with pytest.raises(WriteError) as caught:
        _recipe_apply()._take_lock(RECIPE_ID)

    assert str(caught.value) == _recipe_apply().NOT_RECORDED


def test_the_status_never_follows_a_symlink_at_the_lock_name(tmp_path: Path) -> None:
    """The status opens the lock without following a symlink: a symlink to
    a file another process holds locked is no lock of this recipe."""
    target = tmp_path / "held-elsewhere"
    target.write_bytes(b"")
    held = os.open(target, os.O_RDWR)
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _lock_name().symlink_to(target)
        assert _recipe_apply()._lock_held(RECIPE_ID) is False
    finally:
        os.close(held)


# ---- the lock of a plan never follows a symlink ----------------


#: The id of the plan of the tests of the plan lock.
PLAN_ID = "d" * 32


def _plan_lock_name(plan_id: str = PLAN_ID) -> Path:
    directory = store.receipts_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return directory / f".{plan_id}.lock"


def _plan_lock_refusal(plan_id: str = PLAN_ID) -> str:
    """The code the take of the plan lock is refused with; a lock that is
    taken instead is given back, and fails the test."""
    try:
        lock = ad_apply._take_plan_lock(plan_id)
    except ad_apply.PlanLockError as exc:
        return exc.code
    os.close(lock)
    pytest.fail("the lock of the plan was taken")


def test_a_dangling_symlink_at_the_plan_lock_is_refused_and_creates_nothing(
    tmp_path: Path,
) -> None:
    target = tmp_path / "planted-target"
    _plan_lock_name().symlink_to(target)

    assert _plan_lock_refusal() == "unavailable"
    assert not target.exists()


def test_a_symlink_at_the_plan_lock_is_never_opened_through(tmp_path: Path) -> None:
    """The file the symlink points at is held locked: a take that opened it
    would read busy, so unavailable says the link was not followed."""
    target = tmp_path / "planted-file"
    target.write_bytes(b"kept\n")
    _plan_lock_name().symlink_to(target)
    held = os.open(target, os.O_RDWR)
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert _plan_lock_refusal() == "unavailable"
    finally:
        os.close(held)

    # and with the file free, the link is still no lock of the plan
    assert _plan_lock_refusal() == "unavailable"
    assert target.read_bytes() == b"kept\n"


def test_a_fifo_at_the_plan_lock_is_refused_without_blocking() -> None:
    """The take runs in a thread of its own, so an open that waits for the
    other end of the FIFO fails the test and does not hang the suite."""
    fifo = _plan_lock_name()
    os.mkfifo(fifo, 0o600)
    codes: list[str] = []

    def take() -> None:
        try:
            ad_apply._take_plan_lock(PLAN_ID)
        except ad_apply.PlanLockError as exc:
            codes.append(exc.code)
        else:
            codes.append("taken")

    thread = threading.Thread(target=take, daemon=True)
    thread.start()
    thread.join(timeout=10)

    assert not thread.is_alive(), "the take of the lock blocked on the FIFO"
    assert codes == ["unavailable"]
    # the refusal gives the descriptor back
    opened = [
        name
        for name in os.listdir("/proc/self/fd")
        if os.path.realpath(f"/proc/self/fd/{name}") == os.path.realpath(fifo)
    ]
    assert opened == []


def test_a_plain_plan_lock_is_taken_and_a_second_take_is_busy() -> None:
    first = ad_apply._take_plan_lock(PLAN_ID)
    try:
        assert _plan_lock_refusal() == "busy"
    finally:
        os.close(first)
    # a lock file an earlier apply left is taken again
    os.close(ad_apply._take_plan_lock(PLAN_ID))


def test_an_apply_whose_plan_lock_is_a_symlink_answers_not_sent(
    tmp_path: Path,
) -> None:
    target = tmp_path / "planted-target"
    _plan_lock_name().symlink_to(target)

    result = ad_apply.apply_change(PLAN_ID)

    assert result["code"] == "not_sent"
    assert result["state"] == ad_apply.STATE_REFUSED
    assert not target.exists()
    assert not store.receipt_path(PLAN_ID).exists()


def test_a_recipe_whose_step_lock_is_a_symlink_is_refused_and_sends_nothing(
    tmp_path: Path,
) -> None:
    """The link is at the lock of the second step: the run is refused, its
    approval is kept, and the lock of the first step is given back."""
    lab = _lab()
    devices = _devices(lab)
    record = _record(lab, devices, count=2)
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    recipe_id = str(record["recipe_id"])
    target = tmp_path / "planted-target"
    _plan_lock_name(str(record["steps"][1]["plan_id"])).symlink_to(target)

    with pytest.raises(WriteError) as caught:
        _run(record, approval, fake, clock, devices)

    assert str(caught.value) == _recipe_apply().NOT_RECORDED
    assert fake.sent == []
    assert not target.exists()
    assert not store.recipe_pending_path(recipe_id).exists()
    assert store.recipe_approval_path(recipe_id).exists()
    os.close(ad_apply._take_plan_lock(str(record["steps"][0]["plan_id"])))
