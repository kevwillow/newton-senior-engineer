"""The AD change apply, status and abort (DESIGN-1.4 section 1).

The confirm goes out only when every DC of the domain shows the
after-image.  A DC that does not is NOT TESTED, and the abort goes out
instead.  A conflict at the apply sends no confirm at all.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import harness
import pytest

from newton_mcp import approve
from newton_mcp.ad.write import apply as ad_apply, plan as ad_plan, request, store
from newton_mcp.ad.write import render as ad_render
from newton_mcp.ad.write.errors import WriteError


PASSPHRASE = "correct horse battery staple"
NBF = 1800000000
EXP = 1800000600


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _approved_plan(lab: harness.Lab, verb: str = "uac-clear",
                   names: list[str] | None = None, value: object = 4194304,
                   send: object = None) -> str:
    """A plan of one change, with its approval."""
    result = ad_plan.plan_change(
        harness.DOMAIN,
        verb,
        ["seed-asrep"] if names is None else names,
        value,
        send=lab.send if send is None else send,
        devices=lab.devices,
    )
    plan_id = str(result["plan_id"])
    record = store.read_json(store.plan_path(plan_id))
    digest = request.digest(record)
    k_hex = harness.KEY_HEX
    store.write_json(
        store.approval_path(plan_id),
        {
            "plan_id": plan_id,
            "device": record["device"],
            "digest": digest,
            "nbf": NBF,
            "exp": EXP,
            "token": request.token(k_hex, digest, NBF, EXP),
        },
    )
    return plan_id


def _lab(**kwargs: object) -> harness.Lab:
    lab = harness.Lab(**kwargs)  # type: ignore[arg-type]
    lab.add_user(uac=4260352)
    return lab


def test_the_confirm_goes_out_only_when_every_dc_matches() -> None:
    """Every DC of the domain shows the after-image, so the change is confirmed."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == "confirmed"
    assert modes.count("confirm") == 1
    assert "abort" not in modes
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 66048


def test_a_change_reaches_the_second_dc_of_the_domain() -> None:
    """The second DC answers to the domain device's name.

    The setup of the second DC is run with ``--domain-device``: its
    helper is configured with the domain device's name and derives the
    key with it, so the plan's reads and the apply's verification reach
    it (SPEC-1.4-REQUEST section 1: ``device`` names the domain, and
    every DC of the domain holds the same K).
    """
    lab = _lab()
    reached: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        reached.append(str(target.name))  # type: ignore[attr-defined]
        return lab.send(target, request_body)  # type: ignore[arg-type]

    plan_id = _approved_plan(lab, send=send)
    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == "confirmed"
    assert set(reached) == {"win-dc1", "win-dc2"}
    for helper in lab.helpers.values():
        assert helper.objects[harness.SEED_GUID]["uac"] == 66048


def test_a_dc_configured_with_its_own_name_refuses_the_domain_device() -> None:
    """A DC whose device.txt holds its own name refuses the domain.

    That is what the setup wrote into the device file before it derived
    the name from ``--domain-device``: the request names the domain
    device, the helper of the second DC is configured with its own
    name, and no plan and no apply of the domain can be built.  The
    guard itself stays: the helper answers ``schema`` (SPEC-1.4-REQUEST
    section 1).
    """
    lab = _lab(dc2_configured="win-dc2")

    with pytest.raises(WriteError):
        ad_plan.plan_change(
            harness.DOMAIN,
            "uac-clear",
            ["seed-asrep"],
            4194304,
            send=lab.send,
            devices=lab.devices,
        )

    raw = json.dumps(
        {
            "v": 1,
            "mode": "read",
            "device": harness.DOMAIN,
            "verb": "uac-clear",
            "target": {"sam": "seed-asrep"},
        }
    ).encode("utf-8")
    assert lab.helpers["win-dc2"].handle(raw) == {"v": 1, "code": "schema"}
    assert lab.helpers["win-dc1"].handle(raw)["code"] == "ok"


def test_a_lagging_dc_gives_not_tested_and_an_abort() -> None:
    """A DC that does not catch up blocks the confirm."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    # the second DC keeps its own copy of the directory: it never sees the write
    lab.lag()
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == "not_tested"
    assert "confirm" not in modes
    assert modes.count("abort") == 1
    assert result["dcs"]["win-dc1"]["state"] == "matched"
    assert result["dcs"]["win-dc2"]["state"] == "not_tested"


@pytest.mark.parametrize("outcome", ["missing", "empty"])
def test_a_dc_whose_planning_image_matches_but_whose_outcome_does_not_is_never_matched(
    outcome: str,
) -> None:
    """A DC whose bind cannot read the value answers the planning image
    ``live`` (a missing quota reads 0, which may equal the after-image) and
    an empty ``outcome``.  The verification matches the outcome only, so
    that DC reads not_tested and the change is aborted, never confirmed."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        answer = lab.send(target, request_body)  # type: ignore[arg-type]
        if request_body["mode"] == "read" and getattr(target, "name", "") == "win-dc2":
            plan = store.read_json(store.plan_path(plan_id))
            answer = {**answer, "live": dict(plan["after"])}
            if outcome == "missing":
                answer.pop("outcome", None)
            else:
                answer["outcome"] = {}
        return answer

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == "not_tested"
    assert "confirm" not in modes
    assert result["dcs"]["win-dc1"]["state"] == "matched"
    assert result["dcs"]["win-dc2"]["state"] == "not_tested"


def test_the_automatic_abort_carries_restored_and_conflicts() -> None:
    """A DC that does not catch up: the abort's restored and conflicts reach the owner.

    The apply aborts on its own, so the result, the receipt and the
    rendered answer must say what the undo left changed.
    """
    from newton_mcp.ad.write import render as ad_render

    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "abort":
            return {"v": 1, "code": "ok", "restored": False,
                    "conflicts": [harness.SEED_GUID]}
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == "not_tested"
    assert result["restored"] is False
    assert result["conflicts"] == [harness.SEED_GUID]
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["restored"] is False
    assert receipt["conflicts"] == [harness.SEED_GUID]
    rendered = ad_render.applied(result)
    assert rendered["restored"] is False
    assert len(rendered["conflicts"]) == 1
    assert rendered["conflicts"][0]["kind"] == "untrusted-device-data"
    assert rendered["conflicts"][0]["text"].endswith(harness.SEED_GUID)


class FakeClock:
    """A clock a test drives: it moves only when the test sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_a_dc_that_never_matches_waits_the_whole_timeout_on_the_clock() -> None:
    """The deadline is the clock's, so the wait is exactly the timeout."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()
    clock = FakeClock()
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, sleep=clock.sleep, clock=clock
    )

    assert result["state"] == "not_tested"
    assert result["dcs"]["win-dc2"]["state"] == "not_tested"
    assert "confirm" not in modes
    assert modes.count("abort") == 1
    assert clock.now - 1000.0 == 120.0


def test_a_conflict_at_the_apply_sends_no_confirm() -> None:
    """A before-image that does not match is a conflict."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    # somebody else changed the account between the plan and the apply
    lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] = 512
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == "conflict"
    assert "confirm" not in modes
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 512


def test_the_receipt_never_holds_the_secret() -> None:
    """The receipt of a user-create holds no password."""
    lab = harness.Lab()
    lab.add_user(uac=512)
    lab.add_domain_head()
    plan_id = _approved_plan(lab, "user-create", ["newuser"], harness.DOMAIN_GUID)
    secret = store.read_json(store.plan_path(plan_id))["secret"]

    ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, timeout_s=0.0
    )

    receipt = store.receipt_path(plan_id)
    assert receipt.exists()
    text = receipt.read_text(encoding="utf-8")
    assert secret not in text
    assert "secret" not in text


def test_the_apply_drops_the_password_from_the_plan_record() -> None:
    """The password goes to the DC once and leaves the plan record after it."""
    lab = harness.Lab()
    lab.add_user(uac=512)
    lab.add_domain_head()
    plan_id = _approved_plan(lab, "user-create", ["newuser"], harness.DOMAIN_GUID)
    new_secret = store.read_json(store.plan_path(plan_id))["secret"]
    sent: list[dict[str, object]] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        sent.append(dict(request_body))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    applies = [one for one in sent if one["mode"] == "apply"]
    assert [one.get("secret") for one in applies] == [new_secret]
    record = store.read_json(store.plan_path(plan_id))
    assert "secret" not in record
    assert new_secret not in store.plan_path(plan_id).read_text(encoding="utf-8")
    assert record["txid"] and record["verb"] == "user-create"


def test_the_password_leaves_the_plan_record_when_the_send_fails() -> None:
    """A send that raises still drops the password, since the txid is spent."""
    lab = harness.Lab()
    lab.add_user(uac=512)
    lab.add_domain_head()
    plan_id = _approved_plan(lab, "user-create", ["newuser"], harness.DOMAIN_GUID)

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        raise WriteError("the session to the domain controller failed")

    with pytest.raises(WriteError):
        ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    assert "secret" not in store.read_json(store.plan_path(plan_id))


@pytest.mark.parametrize("refusal", ["runner", "oversize"])
def test_a_user_create_refused_before_it_is_sent_keeps_its_password(refusal: str) -> None:
    """A request refused before it leaves the Newton host never reached the
    DC, so its txid is not spent: the plan keeps its password, and the same
    plan applied again sends it.  Dropping it would leave a plan the DC can
    only answer with bad_token, since the approval covers the password."""
    from newton_mcp.adapters.ssh_cli import RunnerRefused
    from newton_mcp.ad.write.transport import TransportError

    lab = harness.Lab()
    lab.add_user(uac=512)
    lab.add_domain_head()
    plan_id = _approved_plan(lab, "user-create", ["newuser"], harness.DOMAIN_GUID)
    new_secret = store.read_json(store.plan_path(plan_id))["secret"]

    def refuse(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if refusal == "runner":
            raise RunnerRefused("the inventory entry has no key file")
        raise TransportError("schema", "the request is bigger than 64 KiB")

    result = ad_apply.apply_change(plan_id, send=refuse, devices=lab.devices, timeout_s=0.0)
    assert result["state"] == ad_apply.STATE_REFUSED
    assert store.read_json(store.plan_path(plan_id))["secret"] == new_secret

    sent: list[dict[str, object]] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        sent.append(dict(request_body))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    again = ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)
    assert [one.get("secret") for one in sent if one["mode"] == "apply"] == [new_secret]
    assert again["state"] == ad_apply.STATE_CONFIRMED
    assert "secret" not in store.read_json(store.plan_path(plan_id))


@pytest.mark.parametrize("code", ["unavailable", "error"])
def test_the_password_leaves_the_plan_record_when_the_session_fails(code: str) -> None:
    """A session that fails after the request may have left the Newton host
    (a lost connection, a timeout, an error from the runner) may have
    reached the DC, so the txid counts as spent and the password goes."""
    from newton_mcp.ad.write.transport import TransportError

    lab = harness.Lab()
    lab.add_user(uac=512)
    lab.add_domain_head()
    plan_id = _approved_plan(lab, "user-create", ["newuser"], harness.DOMAIN_GUID)

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "apply":
            raise TransportError(code, "the session to the domain controller failed")
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    assert result["state"] == ad_apply.STATE_APPLY_UNKNOWN
    assert "secret" not in store.read_json(store.plan_path(plan_id))


def _answers(code: str, lab: harness.Lab, record: str | None = None):
    """A send whose apply the DC answers with `code`; a status request
    answers the DC's record `record` when given; the rest go to the lab."""

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "apply":
            return {"v": 1, "code": code, "message": "the dc said no"}
        if request_body["mode"] == "status" and record is not None:
            return {"v": 1, "code": "ok", "state": record}
        return lab.send(target, request_body)  # type: ignore[arg-type]

    return send


@pytest.mark.parametrize("record", [None, "armed", "undone", "undo_failed", "confirmed"])
@pytest.mark.parametrize("code", ["error", "unavailable", "denied", "not_found"])
def test_a_dc_error_answer_to_the_apply_is_not_called_refused(code: str, record: str | None) -> None:
    """Both helpers answer these codes also after a write was tried: an
    exception after the write ('error'), or a failed write whose target is
    then undone, left armed or left undo_failed (the write's own LDAP code).
    Unless the DC's record of the transaction says 'refused', the change
    may be written or put back, so the outcome is unknown and the owner is
    sent to newton_ad_change_status.  None: the record cannot be read."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    result = ad_apply.apply_change(
        plan_id, send=_answers(code, lab, record), devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == ad_apply.STATE_APPLY_UNKNOWN
    assert result["code"] == code
    assert "newton_ad_change_status" in str(result["message"])
    assert "nothing was sent" not in str(result["message"])
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_APPLY_UNKNOWN
    assert receipt["message"] == result["message"]


def test_a_dc_error_answer_to_an_unlock_promises_no_undo() -> None:
    """An unlock is confirmed once written, so a DC 'error' after the write
    leaves it written: the message must not promise a rollback."""
    lab, plan_id = _unlock_lab()

    result = ad_apply.apply_change(
        plan_id, send=_answers("error", lab), devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == ad_apply.STATE_APPLY_UNKNOWN
    assert "undo_at" not in str(result["message"])
    assert "no undo" in str(result["message"])


@pytest.mark.parametrize(
    ("code", "record"),
    [
        ("schema", None),
        ("bad_token", None),
        ("expired", None),
        ("privileged", None),
        ("not_pdc", None),
        ("risk_mismatch", None),
        ("error", "refused"),
        ("denied", "refused"),
        ("not_found", "refused"),
    ],
)
def test_a_dc_refusal_before_its_write_is_refused_and_says_nothing_changed(code: str, record: str | None) -> None:
    """Both helpers raise the first six codes only before they write.  Any
    other code is refused only when the DC's own record of the transaction
    says 'refused', which both helpers write only when nothing was written."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    result = ad_apply.apply_change(
        plan_id, send=_answers(code, lab, record), devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == ad_apply.STATE_REFUSED
    assert result["code"] == code
    assert "nothing changed" in str(result["message"])
    assert "nothing was sent" not in str(result["message"])


def test_the_record_read_after_a_dc_error_never_carries_the_password() -> None:
    """The status request Newton sends after a DC error is its own small
    request: the password of a user-create never goes out a second time."""
    lab = harness.Lab()
    lab.add_user(uac=512)
    lab.add_domain_head()
    plan_id = _approved_plan(lab, "user-create", ["newuser"], harness.DOMAIN_GUID)
    sent: list[dict[str, object]] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        sent.append(dict(request_body))
        if request_body["mode"] == "apply":
            return {"v": 1, "code": "error", "message": "the dc said no"}
        return {"v": 1, "code": "ok", "state": "armed"}

    ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    status = [one for one in sent if one["mode"] == "status"]
    assert len(status) == 1
    assert set(status[0]) == {"v", "mode", "device", "txid"}


def test_a_record_read_that_is_not_ok_never_counts_as_refused() -> None:
    """Only an ok status answer whose record says refused makes the apply
    refused; any other answer leaves it unknown."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "apply":
            return {"v": 1, "code": "error", "message": "the dc said no"}
        return {"v": 1, "code": "not_found", "state": "refused"}

    result = ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    assert result["state"] == ad_apply.STATE_APPLY_UNKNOWN


def test_a_replay_answer_says_an_earlier_apply_reached_the_dc() -> None:
    """A replay means the DC already holds this transaction: an earlier
    apply reached it, so the owner is sent to newton_ad_change_status and
    never told nothing changed."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    result = ad_apply.apply_change(
        plan_id, send=_answers("replay", lab), devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == ad_apply.STATE_REPLAY
    assert "newton_ad_change_status" in str(result["message"])
    assert "nothing changed" not in str(result["message"])


def test_a_runner_refusal_before_the_send_has_its_own_code() -> None:
    """A request Newton refuses before it leaves the host is not a lost
    connection: its code says it was not sent."""
    from newton_mcp.adapters.ssh_cli import RunnerRefused

    lab = _lab()
    plan_id = _approved_plan(lab)

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        raise RunnerRefused("the inventory entry has no key file")

    result = ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    assert result["state"] == ad_apply.STATE_REFUSED
    assert result["code"] == "not_sent"
    assert store.read_json(store.receipt_path(plan_id))["code"] == "not_sent"


def test_the_receipt_is_written_under_the_receipts_directory() -> None:
    """The receipt of a change lives in its own directory."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, timeout_s=0.0
    )

    receipt = store.receipt_path(plan_id)
    assert receipt.parent.name == "ad-receipts"
    record = json.loads(receipt.read_text(encoding="utf-8"))
    assert record["state"] == "confirmed"
    assert record["txid"]


def test_an_unapproved_plan_is_refused() -> None:
    """A plan without an approval never reaches a device."""
    lab = _lab()
    result = ad_plan.plan_change(
        harness.DOMAIN, "uac-clear", ["seed-asrep"], 4194304,
        send=lab.send, devices=lab.devices,
    )

    with pytest.raises(ad_apply.WriteError) as caught:
        ad_apply.apply_change(
            str(result["plan_id"]), send=lab.send, devices=lab.devices
        )

    assert "not approved" in str(caught.value)


@pytest.mark.parametrize(
    ("moment", "message"),
    [
        (NBF - 60, "the approval of this change is not valid yet"),
        (EXP, "the approval of this change has expired; approve it again"),
        (EXP + 60, "the approval of this change has expired; approve it again"),
        (
            EXP - ad_apply.APPLY_RESERVE_S + 1,
            "the approval of this change has too little time left; approve it again",
        ),
        # a fraction of a second short of the reserve still counts as short
        (
            EXP - ad_apply.APPLY_RESERVE_S + 0.5,
            "the approval of this change has too little time left; approve it again",
        ),
    ],
)
def test_an_approval_outside_its_window_is_refused_on_this_host(
    moment: float, message: str
) -> None:
    """Phase 3 D2 (ruled 2026-12-15): the window is checked here before any
    DC is contacted, as the AD recipe and OpenWrt do; the DC helpers still
    check it too.  Nothing is sent and the approval stays."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    sent: list[object] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        sent.append(request_body)
        return lab.send(target, request_body)  # type: ignore[arg-type]

    with pytest.raises(WriteError) as caught:
        ad_apply.apply_change(
            plan_id, send=send, devices=lab.devices, now=_at(moment)
        )

    assert str(caught.value) == message
    assert sent == []
    assert store.approval_path(plan_id).exists()


@pytest.mark.parametrize("field", ["exp", "nbf"])
def test_an_approval_time_no_clock_has_is_not_approved(field: str) -> None:
    """JSON holds ints no clock has.  Such a window is refused like any
    other bad one: a WriteError, nothing sent to a DC, no receipt, and the
    approval stays for the owner."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    approval = store.read_json(store.approval_path(plan_id))
    store.write_json(store.approval_path(plan_id), {**approval, field: 10**400})
    sent: list[object] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        sent.append(request_body)
        return lab.send(target, request_body)  # type: ignore[arg-type]

    with pytest.raises(WriteError) as caught:
        ad_apply.apply_change(
            plan_id, send=send, devices=lab.devices, now=_at(NBF + 60)
        )

    assert str(caught.value) == "the plan is not approved"
    assert sent == []
    assert not store.receipt_path(plan_id).exists()
    assert store.approval_path(plan_id).exists()


def test_an_approval_with_the_reserve_left_is_sent() -> None:
    """The last moment the host lets through: exactly the reserve left."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    result = ad_apply.apply_change(
        plan_id,
        send=lab.send,
        devices=lab.devices,
        now=_at(EXP - ad_apply.APPLY_RESERVE_S),
        timeout_s=0.0,
    )

    assert result["state"] == "confirmed"


def _at(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, timezone.utc)


def test_the_status_sends_the_status_mode() -> None:
    """The status of a change comes from the domain controller."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )
    result = ad_apply.change_status(plan_id, send=send, devices=lab.devices)

    assert modes[-1] == "status"
    assert result["state"] == "confirmed"


def _apply_now(lab: harness.Lab, plan_id: str) -> dict[str, object]:
    """Apply the change on the DC, without the verification."""
    return lab.send(lab.devices["win-dc1"], _apply_body(plan_id))


def _apply_body(plan_id: str, **changes: object) -> dict[str, object]:
    """The request of an apply, as it goes to the helper."""
    plan = store.read_json(store.plan_path(plan_id))
    approval = store.read_json(store.approval_path(plan_id))
    body: dict[str, object] = {
        "v": 1,
        "mode": "apply",
        "device": plan["device"],
        "txid": plan["txid"],
        "verb": plan["verb"],
        "target": plan["target"],
        "before": plan["before"],
        "after": plan["after"],
        "window": plan["window"],
        "risk": plan["risk"],
        "nbf": approval["nbf"],
        "exp": approval["exp"],
        "token": approval["token"],
    }
    body.update(changes)
    return body


def _minted(body: dict[str, object]) -> dict[str, object]:
    """The request with the token minted over its own digest."""
    digest = request.digest(body)
    body["token"] = request.token(
        harness.KEY_HEX, digest, int(body["nbf"]), int(body["exp"])
    )
    return body


def _reapprove(plan_id: str, **changes: object) -> None:
    """Write the plan again with the changes, and mint the approval over it."""
    record = store.read_json(store.plan_path(plan_id))
    record.update(changes)
    store.write_json(store.plan_path(plan_id), record)
    digest = request.digest(record)
    store.write_json(
        store.approval_path(plan_id),
        {
            "plan_id": plan_id,
            "device": record["device"],
            "digest": digest,
            "nbf": NBF,
            "exp": EXP,
            "token": request.token(harness.KEY_HEX, digest, NBF, EXP),
        },
    )


def test_a_privileged_target_sent_as_med_is_refused() -> None:
    """The helper re-derives the risk and refuses a lowered one."""
    lab = harness.Lab()
    lab.add_user(uac=4260352, privileged=True)
    plan_id = _approved_plan(lab)
    body = _minted(_apply_body(plan_id, risk="MED"))

    answer = lab.send(lab.devices["win-dc1"], body)

    assert answer["code"] == "risk_mismatch"
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 4260352


def test_a_normal_target_sent_as_high_is_refused() -> None:
    """The helper re-derives the risk and refuses a raised one."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    body = _minted(_apply_body(plan_id, risk="HIGH"))

    answer = lab.send(lab.devices["win-dc1"], body)

    assert answer["code"] == "risk_mismatch"
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 4260352


def test_a_matching_risk_is_accepted() -> None:
    """The risk the plan holds is the risk the helper derives."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    body = _minted(_apply_body(plan_id))

    answer = lab.send(lab.devices["win-dc1"], body)

    assert answer["code"] == "ok"
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 66048


def test_a_plan_whose_risk_was_lowered_is_refused_by_the_helper() -> None:
    """The token is minted over what the owner saw, so a lowered risk fails."""
    lab = harness.Lab()
    lab.add_user(uac=4260352, privileged=True)
    plan_id = _approved_plan(lab)
    assert store.read_json(store.plan_path(plan_id))["risk"] == "HIGH"
    _reapprove(plan_id, risk="MED")

    result = ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, timeout_s=0.0
    )

    assert result["code"] == "risk_mismatch"
    assert result["state"] == "refused"
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 4260352


def test_the_abort_sends_the_abort_mode() -> None:
    """The abort of a change comes from the domain controller."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    # the apply arms the undo on the DC
    assert _apply_now(lab, plan_id)["code"] == "ok"

    result = ad_apply.abort_change(plan_id, send=send, devices=lab.devices)

    assert modes[-1] == "abort"
    assert result["code"] == "ok"
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 4260352


def test_the_undo_leaves_an_attribute_alone_when_it_changed_meanwhile() -> None:
    """The undo writes only when the version still matches."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    assert _apply_now(lab, plan_id)["code"] == "ok"
    # somebody else changed the account after the write
    lab.helpers["win-dc1"].touch(harness.SEED_GUID)

    result = ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)

    assert result["conflicts"] == [harness.SEED_GUID]
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 66048


def test_the_abort_with_a_conflict_ends_undo_failed() -> None:
    """The abort answer carries no state: the result names it from restored."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    assert _apply_now(lab, plan_id)["code"] == "ok"
    lab.helpers["win-dc1"].touch(harness.SEED_GUID)

    result = ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)

    assert result["state"] == "undo_failed"
    assert result["restored"] is False


def test_the_clean_abort_ends_undone() -> None:
    """An abort that restored the before-image ends undone."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    assert _apply_now(lab, plan_id)["code"] == "ok"

    result = ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)

    assert result["state"] == "undone"
    assert result["restored"] is True


def test_the_abort_of_a_confirmed_change_says_how_to_reverse_it() -> None:
    """Abort reverses only an armed change (live 2026-11-13).

    Both helpers answer conflict to the abort of a confirmed record and
    restore nothing; apply_change confirms as soon as every DC matches, so
    a cleanly applied change is never armed.  The owner is told that a
    confirmed change is reversed by a new plan of the opposite change.
    """
    lab = _lab()
    plan_id = _approved_plan(lab)
    applied = ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, timeout_s=0.0
    )
    assert applied["state"] == "confirmed"

    result = ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)

    assert result["code"] == "conflict"
    assert result["state"] is None
    assert "opposite change" in str(result["message"])
    # nothing was restored on the DC
    assert lab.helpers["win-dc1"].objects[harness.SEED_GUID]["uac"] == 66048
    # the message reaches the model
    assert ad_render.applied(result)["message"] == result["message"]


def test_the_abort_of_an_unlock_says_it_has_no_undo() -> None:
    """An unlock is confirmed once written and has no opposite verb."""
    lab = harness.Lab()
    lab.add_user(uac=512, lockout=5)
    plan_id = _approved_plan(lab, "unlock", value=None)
    applied = ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, timeout_s=0.0
    )
    assert applied["state"] == "confirmed"

    result = ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)

    assert result["code"] == "conflict"
    assert result["message"] == ad_apply.UNLOCK_ABORT_MESSAGE


def test_a_refused_abort_names_no_state() -> None:
    """An abort the DC refuses (not armed) claims no undo state."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    assert _apply_now(lab, plan_id)["code"] == "ok"
    assert ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)["code"] == "ok"

    again = ad_apply.abort_change(plan_id, send=lab.send, devices=lab.devices)

    assert again["code"] == "conflict"
    assert again["state"] is None


def _drops(mode: str, lab: harness.Lab, sent: list[str] | None = None,
           code: str = "unavailable"):  # type: ignore[no-untyped-def]
    """A send whose session fails for one mode, as the transport raises it."""
    from newton_mcp.ad.write.transport import TransportError

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if sent is not None:
            sent.append(str(request_body["mode"]))
        if request_body["mode"] == mode:
            raise TransportError(code, "the write helper did not answer")
        return lab.send(target, request_body)  # type: ignore[arg-type]

    return send


def test_a_failed_session_at_the_apply_writes_a_receipt_and_says_what_is_known() -> None:
    """The connection fails while the apply is sent.

    Newton cannot tell whether the change reached the DC.  The apply
    still writes a receipt and returns a result that names the state and
    tells the owner to read the status; nothing else is sent.
    """
    lab = _lab()
    plan_id = _approved_plan(lab)
    modes: list[str] = []

    result = ad_apply.apply_change(
        plan_id, send=_drops("apply", lab, modes), devices=lab.devices, timeout_s=0.0
    )

    assert result["result"] == "error"
    assert result["state"] == ad_apply.STATE_APPLY_UNKNOWN
    assert result["code"] == "unavailable"
    assert "newton_ad_change_status" in str(result["message"])
    assert "undo_at" in str(result["message"])
    assert modes == ["apply"]
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_APPLY_UNKNOWN
    assert ad_render.applied(result)["message"] == result["message"]


def test_a_failed_session_at_the_confirm_writes_a_receipt_and_says_what_is_known() -> None:
    """Every DC matched, then the connection fails while the confirm is sent."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    result = ad_apply.apply_change(
        plan_id, send=_drops("confirm", lab, code="error"), devices=lab.devices,
        timeout_s=0.0,
    )

    assert result["result"] == "error"
    assert result["state"] == ad_apply.STATE_CONFIRM_UNKNOWN
    assert result["code"] == "error"
    assert result["dcs"]["win-dc1"]["state"] == "matched"
    assert "newton_ad_change_status" in str(result["message"])
    assert "undo_at" in str(result["message"])
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_CONFIRM_UNKNOWN


def test_a_failed_session_at_the_automatic_abort_gives_abort_failed() -> None:
    """A DC lags, and the connection fails while the automatic abort is sent."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()

    result = ad_apply.apply_change(
        plan_id, send=_drops("abort", lab), devices=lab.devices, timeout_s=0.0
    )

    assert result["result"] == "error"
    assert result["state"] == ad_apply.STATE_ABORT_FAILED
    assert result["code"] == "unavailable"
    assert "newton_ad_change_status" in str(result["message"])
    assert "undo_at" in str(result["message"])
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_ABORT_FAILED


@pytest.mark.parametrize("answer", ["error", "conflict"])
def test_an_automatic_abort_the_helper_refuses_gives_abort_failed(answer: str) -> None:
    """The helper answers the automatic abort with error or conflict.

    The undo did not run, so the result, the receipt and the rendered
    answer say so with their own state instead of not_tested.
    """
    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "abort":
            return {"v": 1, "code": answer}
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == ad_apply.STATE_ABORT_FAILED
    assert result["code"] == answer
    assert "newton_ad_change_status" in str(result["message"])
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_ABORT_FAILED
    rendered = ad_render.applied(result)
    assert rendered["state"] == ad_apply.STATE_ABORT_FAILED
    assert rendered["message"] == result["message"]


def test_a_failed_session_at_the_abort_tool_says_what_is_known() -> None:
    """The owner's abort: the connection fails while it is sent."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    assert _apply_now(lab, plan_id)["code"] == "ok"

    result = ad_apply.abort_change(
        plan_id, send=_drops("abort", lab), devices=lab.devices
    )

    assert result["result"] == "error"
    assert result["code"] == "unavailable"
    assert result["state"] is None
    assert "newton_ad_change_status" in str(result["message"])
    assert "undo_at" in str(result["message"])


def test_a_failed_session_at_the_status_says_so() -> None:
    """The status read: the connection fails while it is sent."""
    lab = _lab()
    plan_id = _approved_plan(lab)

    result = ad_apply.change_status(
        plan_id, send=_drops("status", lab), devices=lab.devices
    )

    assert result["result"] == "error"
    assert result["code"] == "unavailable"
    assert result["state"] is None
    assert isinstance(result["message"], str)


def _unlock_lab() -> tuple[harness.Lab, str]:
    lab = harness.Lab()
    lab.add_user(uac=512, lockout=5)
    return lab, _approved_plan(lab, "unlock", value=None)


@pytest.mark.parametrize("mode", ["apply", "confirm"])
def test_a_lost_session_on_an_unlock_promises_no_undo(mode: str) -> None:
    """An unlock arms no undo, so a lost apply or confirm of one must not
    tell the owner the DC will put the before-image back."""
    lab, plan_id = _unlock_lab()

    result = ad_apply.apply_change(
        plan_id, send=_drops(mode, lab), devices=lab.devices, timeout_s=0.0
    )

    message = str(result["message"])
    assert "newton_ad_change_status" in message
    assert "undo_at" not in message
    assert "before-image back" not in message
    assert "no undo" in message
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["message"] == result["message"]


def test_an_unlock_a_dc_has_not_shown_yet_is_not_aborted() -> None:
    """A DC lags behind an unlock.  The unlock has nothing to abort, so
    Newton sends no abort and says the unlock stays written."""
    lab, plan_id = _unlock_lab()
    lab.lag()
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        modes.append(str(request_body["mode"]))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert "abort" not in modes
    assert result["state"] == ad_apply.STATE_NOT_TESTED
    message = str(result["message"])
    assert "no undo" in message
    assert "undo_at" not in message
    assert "newton_ad_change_status" in message
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_NOT_TESTED
    assert ad_render.applied(result)["message"] == result["message"]


def test_a_lost_read_back_session_counts_as_a_dc_not_showing_the_change() -> None:
    """The session fails while a DC is read back: that DC is not matched,
    so the change is not confirmed and the automatic abort is sent."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    modes: list[str] = []

    result = ad_apply.apply_change(
        plan_id, send=_drops("read", lab, modes), devices=lab.devices, timeout_s=0.0
    )

    assert "confirm" not in modes
    assert "abort" in modes
    assert result["state"] == ad_apply.STATE_NOT_TESTED
    assert all(one["state"] != "matched" for one in result["dcs"].values())


def test_a_lost_read_back_session_on_an_unlock_sends_no_abort() -> None:
    """The same for an unlock: nothing to abort, and it stays written."""
    lab, plan_id = _unlock_lab()
    modes: list[str] = []

    result = ad_apply.apply_change(
        plan_id, send=_drops("read", lab, modes), devices=lab.devices, timeout_s=0.0
    )

    assert "abort" not in modes
    assert result["state"] == ad_apply.STATE_NOT_TESTED
    assert result["message"] == ad_apply.UNLOCK_LAG_MESSAGE


def test_a_lost_abort_session_on_an_unlock_promises_no_undo() -> None:
    """The owner's abort of an unlock: its session fails.  The message
    must not mention a rollback at undo_at."""
    lab, plan_id = _unlock_lab()

    result = ad_apply.abort_change(
        plan_id, send=_drops("abort", lab), devices=lab.devices
    )

    message = str(result["message"])
    assert "undo_at" not in message
    assert "no undo" in message


@pytest.mark.parametrize("refusal", ["runner", "oversize"])
def test_a_request_refused_before_it_is_sent_says_nothing_was_sent(refusal: str) -> None:
    """A pre-flight refusal (the SSH runner's own, or the transport's size
    check) is raised before anything leaves the Newton host, so the
    apply is refused and the owner is not told the change may be written."""
    from newton_mcp.adapters.ssh_cli import RunnerRefused
    from newton_mcp.ad.write.transport import TransportError

    lab = _lab()
    plan_id = _approved_plan(lab)

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "apply":
            if refusal == "runner":
                raise RunnerRefused("the inventory entry has no key file")
            raise TransportError("schema", "the request is bigger than 64 KiB")
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, timeout_s=0.0
    )

    assert result["state"] == ad_apply.STATE_REFUSED
    assert "does not know" not in str(result["message"])
    assert "nothing was sent" in str(result["message"])
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["state"] == ad_apply.STATE_REFUSED


# ---- the read-back is bounded per DC and as a whole --------


def _lab_of(count: int) -> harness.Lab:
    """A lab whose domain has ``count`` write DCs, all sharing the directory."""
    import fake_helper

    lab = _lab()
    for index in range(3, count + 1):
        name = f"win-dc{index}"
        lab.helpers[name] = fake_helper.FakeHelper(
            name,
            configured=harness.DOMAIN,
            pdc=False,
            key_hex=harness.KEY_HEX,
            objects=lab.objects,
        )
        lab.devices[name] = harness._device(name)
    return lab


def test_each_dc_has_its_own_read_back_timeout() -> None:
    """A DC that needs most of TIMEOUT_S does not use up the next DC's time:
    win-dc1 answers its first match at 100 s and win-dc2 at 200 s, each
    inside its own 120 s, so the change is confirmed."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()
    clock = FakeClock()
    modes: list[str] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        mode = str(request_body["mode"])
        modes.append(mode)
        name = getattr(target, "name")
        if mode == "read" and name == "win-dc1" and clock.now - 1000.0 < 100.0:
            return {"v": 1, "code": "error"}
        if mode == "read" and name == "win-dc2" and clock.now - 1000.0 >= 200.0:
            lab.helpers["win-dc2"].objects = lab.objects
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, sleep=clock.sleep, clock=clock
    )

    assert result["dcs"]["win-dc1"]["state"] == "matched"
    assert result["dcs"]["win-dc2"]["state"] == "matched"
    assert "confirm" in modes and "abort" not in modes


def _slow_transport(
    lab: harness.Lab, clock: FakeClock, reads: list[tuple[str, float, float]], sent: list[tuple[str, float]]
) -> object:
    """A transport whose read sessions all hang until their timeout."""
    from newton_mcp.ad.write import transport

    def send(
        target: object, request_body: dict[str, object], *, timeout_s: float = transport.TIMEOUT_S
    ) -> dict[str, object]:
        mode = str(request_body["mode"])
        if mode == "read":
            reads.append((getattr(target, "name"), clock.now, float(timeout_s)))
            clock.sleep(float(timeout_s))
            raise transport.TransportError("unavailable", "the write helper did not answer")
        sent.append((mode, clock.now))
        if mode == "apply":
            # the apply session itself takes a minute: the DC's undo_at
            # counts from when it was sent
            clock.sleep(60.0)
        return lab.send(target, request_body)  # type: ignore[arg-type]

    return send


def test_the_whole_read_back_ends_in_time_for_the_confirm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Six DCs whose read sessions hang: the read-back as a whole stops in
    time for the confirm or abort session to end before the DC's undo
   , and no read session outlasts what is left of it."""
    from newton_mcp.ad.write import transport

    lab = _lab_of(6)
    plan_id = _approved_plan(lab)
    window = float(store.read_json(store.plan_path(plan_id))["window"])
    clock = FakeClock()
    reads: list[tuple[str, float, float]] = []
    sent: list[tuple[str, float]] = []
    monkeypatch.setattr(transport, "send", _slow_transport(lab, clock, reads, sent))

    result = ad_apply.apply_change(
        plan_id,
        devices=lab.devices,
        preflight=lambda target, payload: None,
        sleep=clock.sleep,
        clock=clock,
    )

    assert result["state"] == "not_tested"
    start = next(at for mode, at in sent if mode == "apply")
    abort_at = next(at for mode, at in sent if mode == "abort")
    # the abort session itself may take TIMEOUT_S and must end before undo_at
    assert abort_at - start + transport.TIMEOUT_S < window
    assert all(at + timeout <= start + window - transport.TIMEOUT_S for _, at, timeout in reads)
    assert len(reads) >= 1


def test_the_read_back_of_many_dcs_stops_with_an_injected_sender_too() -> None:
    """Without the session bound, the read-back still starts no read once
    its whole budget is spent: the DCs after it are not tested."""
    lab = _lab_of(8)
    plan_id = _approved_plan(lab)
    clock = FakeClock()
    sent: list[tuple[str, float]] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        mode = str(request_body["mode"])
        if mode == "read":
            clock.sleep(120.0)
            return {"v": 1, "code": "error"}
        sent.append((mode, clock.now))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, sleep=clock.sleep, clock=clock
    )

    assert result["state"] == "not_tested"
    abort_at = next(at for mode, at in sent if mode == "abort")
    assert abort_at - 1000.0 <= 600.0 - 120.0


def test_a_long_per_dc_timeout_never_sleeps_past_the_whole_read_back() -> None:
    """A per-DC timeout longer than the whole budget is cut to it: the last
    poll sleeps only up to the end of the read-back."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    lab.lag()
    clock = FakeClock()
    sent: list[tuple[str, float]] = []

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        mode = str(request_body["mode"])
        if mode != "read":
            sent.append((mode, clock.now))
        return lab.send(target, request_body)  # type: ignore[arg-type]

    ad_apply.apply_change(
        plan_id, send=send, devices=lab.devices, sleep=clock.sleep, clock=clock,
        poll_s=7.0, timeout_s=500.0,
    )

    abort_at = next(at for mode, at in sent if mode == "abort")
    assert abort_at - 1000.0 <= 600.0 - ad_apply.READBACK_RESERVE_S


# ---- a move whose current parent the DC cannot read ---------------


def _move_plan() -> tuple[harness.Lab, str]:
    lab = harness.Lab()
    lab.add_user(uac=4194818, parent=harness.DOMAIN_GUID)
    lab.add_domain_head()
    lab.add_other(kind="ou", object_class=["organizationalUnit"])
    return lab, _approved_plan(lab, "move", value=harness.OTHER_GUID)


@pytest.mark.parametrize("parent", ["", None])
def test_a_move_conflict_on_a_parent_the_dc_cannot_read_is_not_called_a_stale_target(
    parent: object,
) -> None:
    """Windows answers {"parent": ""} and Samba {"parent": null} when the
    object's parent is gone or unreadable to the write account: the target
    may not have changed, so the result never says another change reached
    it, and it names the parent and the write account's read rights."""
    lab, plan_id = _move_plan()

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "apply":
            return {"v": 1, "code": "conflict", "live": {"parent": parent}}
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    assert result["state"] == "conflict"
    assert result["message"] == ad_apply.UNREADABLE_PARENT_MESSAGE
    assert result["message"] != ad_apply.STALE_TARGET_MESSAGE
    assert "parent" in result["message"]
    receipt = store.read_json(store.receipt_path(plan_id))
    assert receipt["message"] == ad_apply.UNREADABLE_PARENT_MESSAGE


def test_a_move_conflict_on_a_readable_other_parent_is_still_a_stale_target() -> None:
    """The control: a parent the DC read, and not the plan's, is stale."""
    lab, plan_id = _move_plan()

    def send(target: object, request_body: dict[str, object]) -> dict[str, object]:
        if request_body["mode"] == "apply":
            return {"v": 1, "code": "conflict", "live": {"parent": harness.SEED_GUID}}
        return lab.send(target, request_body)  # type: ignore[arg-type]

    result = ad_apply.apply_change(plan_id, send=send, devices=lab.devices, timeout_s=0.0)

    assert result["message"] == ad_apply.STALE_TARGET_MESSAGE


def test_an_apply_without_now_reads_this_hosts_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without ``now`` the check reads the host clock: one before the
    window refuses (the conftest pins that clock for the other tests)."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    monkeypatch.setattr(ad_apply, "_wall_now", lambda: _at(NBF - 60))

    with pytest.raises(WriteError) as caught:
        ad_apply.apply_change(plan_id, send=lab.send, devices=lab.devices)

    assert str(caught.value) == ad_apply.NOT_VALID_YET


def test_an_applied_plan_after_its_window_still_answers_replay() -> None:
    """A plan already applied answers replay even once its approval has
    expired: the owner is not sent to approve a change that is spent
    (cold review F1 of the Phase 3 D2 check)."""
    lab = _lab()
    plan_id = _approved_plan(lab)
    first = ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, now=_at(NBF + 60), timeout_s=0.0
    )
    assert first["state"] == "confirmed"

    again = ad_apply.apply_change(
        plan_id, send=lab.send, devices=lab.devices, now=_at(EXP + 60)
    )

    assert again["state"] == ad_apply.STATE_REPLAY
    assert again["code"] == "not_sent"
