"""The approval of one Active Directory recipe (newton-approve ad-recipe).

The owner approves every step of a recipe on one screen: one typed
line, one passphrase and one token per step.  The digest of every step
is computed by the approver, so an edited digest in the record changes
nothing.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import harness
import pytest

from newton_mcp import approve
from newton_mcp.approve import ad_recipe as approve_recipe
from newton_mcp.approve import ad_change as approve_change
from newton_mcp.ad.write import apply as ad_apply
from newton_mcp.ad.write import plan, recipe, recipe_apply, request, store
from newton_mcp.ad.write import transport
from newton_mcp.ad.write.errors import WriteError


PASSPHRASE = "correct horse battery staple"

#: The GUID of the delegated OU the account is moved to.
OU_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The group of the lab.
GROUP_GUID = "119619ff-8b86-d011-b42d-00c04fc964ff"
GROUP_SID = "S-1-5-21-1-2-3-1108"

#: The second group of the lab.
OTHER_GROUP_GUID = "229619ff-8b86-d011-b42d-00c04fc964ff"
OTHER_GROUP_SID = "S-1-5-21-1-2-3-1109"


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _lab(**fields: Any) -> harness.Lab:
    """The lab of the approval tests: one account in two groups."""
    lab = harness.Lab()
    lab.add_user(uac=4260352, parent=harness.DOMAIN_GUID, **fields)
    lab.add_group(
        guid=GROUP_GUID,
        sid=GROUP_SID,
        sam="engineering",
        members=[harness.SEED_GUID],
    )
    lab.add_group(
        guid=OTHER_GROUP_GUID,
        sid=OTHER_GROUP_SID,
        sam="sales",
        members=[harness.SEED_GUID],
    )
    return lab


def _devices(lab: harness.Lab) -> dict[str, Any]:
    """The inventory of the lab, with the delegated OUs of the entry."""
    return {
        name: dataclasses.replace(
            device,
            platform="ad-samba-write",
            delegated_ous=(OU_GUID,),
        )
        for name, device in lab.devices.items()
    }


def _plan(lab: harness.Lab, **extra: str) -> dict[str, Any]:
    """Plan the offboard recipe and return the result."""
    values = {"user": "seed-asrep", "disabled_ou": OU_GUID}
    values.update(extra)
    return recipe.plan_recipe(
        harness.DOMAIN,
        "ad-offboard-user",
        values,
        send=lab.send,
        devices=_devices(lab),
    )


def _write_fingerprint(domain: str, passphrase: str = PASSPHRASE) -> None:
    """Write the fingerprint of the key of the domain, as the setup does."""
    k_hex = approve.derive_k(passphrase.encode("utf-8"), domain)
    path = store.state_dir() / "approval-fp" / domain
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(
        f"v1 {approve.approval_fingerprint(k_hex)}\n", encoding="ascii"
    )


def _approve(
    recipe_id: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    passphrase: str = PASSPHRASE,
    now: datetime | None = None,
    send: Any = None,
) -> tuple[bool, str, dict[str, int]]:
    """Run the approval with a fixed terminal, and count the prompts."""
    calls = {"typed": 0, "getpass": 0}

    def typed(expected: str) -> str | None:
        calls["typed"] += 1
        assert expected == f"approve {recipe_id[:8]}"
        return None

    def getpass(prompt: str) -> str:
        calls["getpass"] += 1
        return passphrase

    monkeypatch.setattr(approve_recipe, "_confirm_typed", typed)
    monkeypatch.setattr(approve_change, "_getpass", getpass)
    ok, refusal = approve.approve_ad_recipe(
        recipe_id,
        now=datetime(2027, 1, 1, tzinfo=timezone.utc) if now is None else now,
        send=send if send is not None else FakeDc(),
    )
    return ok, refusal, calls


def test_the_recipe_is_approved_with_one_typed_line_and_one_passphrase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole recipe is approved once: one typed line, one passphrase."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    assert calls == {"typed": 1, "getpass": 1}


def test_every_step_is_signed_with_its_own_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every step of the record gets its own token, over its own digest."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    approval = store.read_json(
        store.recipe_approval_path(str(result["recipe_id"]))
    )
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    k_hex = approve.derive_k(PASSPHRASE.encode("utf-8"), harness.DOMAIN)
    assert len(approval["steps"]) == len(record["steps"]) == 4
    assert approval["nbf"] < approval["exp"]
    assert approval["exp"] - approval["nbf"] == 1800
    for signed, step in zip(approval["steps"], record["steps"]):
        digest = request.digest(step)
        assert signed["plan_id"] == step["plan_id"]
        assert signed["digest"] == digest
        assert signed["token"] == request.token(
            k_hex, digest, approval["nbf"], approval["exp"]
        )


def test_an_edited_digest_in_the_record_changes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approver computes the digest of every step itself."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    path = store.recipe_path(recipe_id)
    record = store.read_json(path)
    record["steps"][0]["digest"] = "0" * 64
    path.write_text(json.dumps(record), encoding="utf-8")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    approval = store.read_json(store.recipe_approval_path(recipe_id))
    k_hex = approve.derive_k(PASSPHRASE.encode("utf-8"), harness.DOMAIN)
    step = record["steps"][0]
    digest = request.digest(step)
    assert approval["steps"][0]["digest"] == digest
    assert approval["steps"][0]["token"] == request.token(
        k_hex, digest, approval["nbf"], approval["exp"]
    )


def test_the_approval_holds_the_device_the_window_and_the_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approval file holds what the apply of the recipe needs."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    approval = store.read_json(
        store.recipe_approval_path(str(result["recipe_id"]))
    )
    assert approval["recipe_id"] == result["recipe_id"]
    assert approval["device"] == harness.DOMAIN
    assert "created_at" in approval
    assert "approved_by" in approval
    assert set(approval) == {
        "recipe_id",
        "device",
        "nbf",
        "exp",
        "steps",
        "created_at",
        "approved_by",
    }


def test_the_screen_shows_the_recipe_and_every_step(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The owner sees the recipe, its steps and their risk."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "Offboard a user" in out
    assert "ad-offboard-user" in out
    assert "Step 1 of 4" in out
    assert "Step 4 of 4" in out
    assert "disable" in out
    assert "move" in out
    assert "Approved recipe" in out
    assert "4 steps" in out
    assert "30 minutes" in out


@pytest.mark.parametrize(
    "broken",
    ["recipe_id", "device", "window", "txid"],
)
def test_a_broken_step_is_refused_with_no_prompt(
    broken: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that names another recipe, another device, another window or
    another transaction id is refused before the owner is asked anything."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    path = store.recipe_path(recipe_id)
    record = store.read_json(path)
    if broken == "recipe_id":
        record["steps"][1]["recipe_id"] = "0" * 32
    elif broken == "device":
        record["steps"][1]["device"] = "other-dc"
    elif broken == "window":
        record["steps"][1]["window"] = 600
    else:
        record["steps"][1]["txid"] = record["steps"][0]["txid"]
    path.write_text(json.dumps(record), encoding="utf-8")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_pending_marker_refuses_with_no_prompt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A recipe whose apply is under way is never approved again."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    store.write_json(store.recipe_pending_path(recipe_id), {"started": True})
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == (
        "this recipe was already applied, or an apply of it is under way; "
        "abort it with newton_ad_abort_recipe, or plan it again"
    )
    assert calls == {"typed": 0, "getpass": 0}


def test_a_receipt_refuses_with_no_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    """A recipe that was applied is never approved again."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    store.write_json(store.recipe_receipt_path(recipe_id), {"state": "confirmed"})
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == (
        "this recipe was already applied, or an apply of it is under way; "
        "abort it with newton_ad_abort_recipe, or plan it again"
    )
    assert calls == {"typed": 0, "getpass": 0}


def test_the_high_banner_shows_when_a_step_is_high(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A HIGH step shows the banner of the AD flow and its reasons."""
    lab = _lab(admin_count=1)
    result = _plan(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "HIGH RISK" in out
    assert "WHY THIS IS HIGH RISK" in out
    assert "adminCount" in out
    assert str(result["recipe_id"])[:8] in out


def test_a_wrong_passphrase_counts_toward_the_lockout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A wrong passphrase counts exactly as it counts for a change."""
    from newton_mcp import approval_proof

    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(
        str(result["recipe_id"]), monkeypatch, passphrase="wrong passphrase"
    )

    assert not ok
    assert "approval not created" in refusal
    record, _ = approval_proof._load_lockout(harness.DOMAIN)
    assert record is not None and record["misses"] == 1
    assert not store.recipe_approval_path(str(result["recipe_id"])).exists()


def test_the_command_is_the_ad_recipe_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """newton-approve ad-recipe <recipe_id> is the way in."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    monkeypatch.setattr(
        approve_change, "_getpass", lambda prompt: PASSPHRASE, raising=True
    )
    monkeypatch.setattr(
        "sys.stdin", io.StringIO(f"approve {recipe_id[:8]}\n"), raising=True
    )
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = approve.main(["ad-recipe", recipe_id])

    assert code == 0
    assert store.recipe_approval_path(recipe_id).exists()


def test_approve_ad_change_refuses_a_step_of_a_recipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A step of a recipe is never approved one plan at a time."""
    lab = _lab()
    built = plan.build_plan(
        harness.DOMAIN,
        "disable",
        ["seed-asrep"],
        None,
        recipe_id="a" * 32,
        send=lab.send,
        devices=_devices(lab),
    )
    store.write_json(store.plan_path(built["plan_id"]), built)
    monkeypatch.setattr(
        approve_change, "_getpass", lambda prompt: pytest.fail("no passphrase"), raising=True
    )

    ok, refusal = approve.approve_ad_change(built["plan_id"])

    assert not ok
    assert refusal == "this plan is a step of a recipe; use the recipe tools"


def test_the_change_tools_refuse_a_step_of_a_recipe() -> None:
    """The apply, the status and the abort refuse a step of a recipe."""
    lab = _lab()
    built = plan.build_plan(
        harness.DOMAIN,
        "disable",
        ["seed-asrep"],
        None,
        recipe_id="a" * 32,
        send=lab.send,
        devices=_devices(lab),
    )
    store.write_json(store.plan_path(built["plan_id"]), built)
    devices = _devices(lab)

    for call in (
        ad_apply.apply_change,
        ad_apply.change_status,
        ad_apply.abort_change,
    ):
        with pytest.raises(WriteError) as caught:
            call(built["plan_id"], domain=harness.DOMAIN, devices=devices)
        assert str(caught.value) == (
            "this plan is a step of a recipe; use the recipe tools"
        )


# ---- the record against the shipped file ------------------------------------


def _edit_record(recipe_id: str, edit: Any) -> None:
    """Edit the record of a recipe, as the agent that planned it could."""
    path = store.recipe_path(recipe_id)
    record = store.read_json(path)
    edit(record)
    path.write_text(json.dumps(record), encoding="utf-8")


@pytest.mark.parametrize(
    "broken",
    ["verb", "added", "dropped", "uac-clear"],
)
def test_a_record_whose_steps_are_not_the_steps_of_the_file_is_refused(
    broken: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record may not hold steps the recipe file does not give.

    The record is a file the agent may write, so the steps it holds are
    checked against the steps the file gives: a swapped verb, a step too
    many, a step too few and a verb that is no recipe verb are all
    refused before the owner is asked anything.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        if broken == "verb":
            record["steps"][1]["verb"] = "member-add"
        elif broken == "added":
            extra = dict(record["steps"][0])
            extra["plan_id"] = "b" * 32
            extra["txid"] = "c" * 32
            extra["step"] = len(record["steps"])
            record["steps"].append(extra)
        elif broken == "dropped":
            record["steps"].pop()
        else:
            record["steps"][1]["verb"] = "uac-clear"

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_the_screen_shows_the_title_of_the_file_and_not_the_edited_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The owner is told what the file says, not what the record says."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record["recipe"]["title"] = "An edited title"

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _ = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "Offboard a user" in out
    assert "An edited title" not in out


@pytest.mark.parametrize("field", ["sha256", "version"])
def test_a_record_whose_recipe_file_changed_is_refused(
    field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file the record names must be the file that was planned."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        if field == "sha256":
            record["recipe"]["sha256"] = "0" * 64
        else:
            record["recipe"]["version"] = 2

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == (
        "the recipe file changed since this record was planned; plan it again"
    )
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_record_whose_recipe_file_cannot_be_loaded_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A record that names a file that is not there is refused."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record["recipe"]["name"] = "no-such-recipe"

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == (
        "the recipe file of this record cannot be loaded; plan it again"
    )
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_record_whose_values_are_not_the_values_of_the_file_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The values of the record are resolved again against the file."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record["values"]["group2"] = "engineering"

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}


def test_a_step_whose_index_is_not_an_int_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A step index of False is not the index of the step."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record["steps"][0]["step"] = False

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}


def test_a_step_of_another_pdc_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every step of a record is pinned to the controller of the record."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record["steps"][1]["pdc"] = "other-dc"

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}


def test_a_record_without_a_pdc_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A record names the controller every one of its steps is pinned to."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record.pop("pdc")

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}


# ---- the steps bind the values of the recipe --------------------------------


@pytest.mark.parametrize(
    "broken",
    ["user", "group", "member", "parent"],
)
def test_a_step_whose_target_is_not_the_target_of_the_recipe_is_refused(
    broken: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that names another object than the recipe does is refused.

    The record is a file the agent may write, so the target of every
    step and the after-image of a move are checked against the values
    the recipe resolves to: an account that is not the one the owner
    named, a group that is not the one of its group param, a member
    that is not the account and an OU that is not the delegated one are
    all refused before the owner is asked anything.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        if broken == "user":
            record["steps"][0]["target"]["sam"] = "bob"
        elif broken == "group":
            record["steps"][1]["target"]["group_sam"] = "sales"
        elif broken == "member":
            record["steps"][1]["target"]["member_sam"] = "another"
        else:
            record["steps"][3]["after"]["parent"] = (
                "1a9619ff-8b86-d011-b42d-00c04fc964ff"
            )

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_step_whose_window_is_not_an_int_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A window of 1200.0 is not the window of a step of a recipe.

    Every step of a recipe is signed with the window of the recipe, and
    the record check refuses a step whose window is not that int: a
    float of the window is not the window.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])

    def edit(record: dict[str, Any]) -> None:
        record["steps"][0]["window"] = 1200.0

    _edit_record(recipe_id, edit)
    _write_fingerprint(harness.DOMAIN)

    record, refusal = approve._recipe_record(recipe_id)

    assert record is None
    assert refusal == "recipe record not found or invalid"

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "recipe record not found or invalid"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


# ---- the onboarding in two approvals (1.6.3) --------------------------------


#: The GUID of the delegated OU the account is created in.
OU_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The GUID and the SID of the account of stage 1.
ACCOUNT_GUID = "b39619ff-8b86-d011-b42d-00c04fc964ff"
ACCOUNT_SID = "S-1-5-21-1-2-3-1112"

#: The name of the new account.
NEW_SAM = "newuser"


def _onboard_lab() -> harness.Lab:
    """The lab of the onboarding tests: the delegated OU and the groups."""
    lab = _lab()
    lab.helpers["win-dc1"].add(
        OU_GUID,
        "S-1-5-21-1-2-3-1110",
        "onboarding-ou",
        kind="group",
        object_class=["organizationalUnit"],
    )
    return lab


def _plan_stage_one(lab: harness.Lab, **extra: str) -> dict[str, Any]:
    """Plan the stage 1 of the onboarding and return the result."""
    values = {"user": NEW_SAM, "ou": OU_GUID}
    values.update(extra)
    return recipe.plan_recipe(
        harness.DOMAIN,
        "ad-onboard-user",
        values,
        send=lab.send,
        devices=_devices(lab),
    )


def _stage_two_record(lab: harness.Lab, parent: dict[str, Any]) -> dict[str, Any]:
    """A stage-2 record of the onboarding, planned against the lab.

    The account of stage 1 is in the lab, disabled as the stage 1
    created it, and the steps of the stage 2 are planned against it.
    """
    from newton_mcp.ad import recipes as ad_recipes

    lab.add_user(guid=ACCOUNT_GUID, sid=ACCOUNT_SID, sam=NEW_SAM, uac=514)
    child_id = "c" * 32
    steps: list[dict[str, Any]] = []
    for index, (verb, names) in enumerate(
        (
            ("member-add", ["engineering", NEW_SAM]),
            ("enable", [NEW_SAM]),
        )
    ):
        built = plan.build_plan(
            harness.DOMAIN,
            verb,
            names,
            None,
            window=recipe.RECIPE_WINDOW_S,
            recipe_id=child_id,
            send=lab.send,
            devices=_devices(lab),
        )
        built["step"] = index
        steps.append(built)
    loaded = ad_recipes.load_recipe("ad-onboard-user")
    return {
        "v": 1,
        "recipe_id": child_id,
        "recipe": {
            "name": loaded["id"],
            "version": loaded["version"],
            "sha256": loaded["sha256"],
            "title": loaded["title"],
        },
        "device": harness.DOMAIN,
        "pdc": steps[0]["pdc"],
        "window": recipe.RECIPE_WINDOW_S,
        "values": dict(parent["values"]),
        "steps": steps,
        "created_at": "2026-12-03T00:00:00+00:00",
        "stage": 2,
        "stages": 2,
        "parent": parent["recipe_id"],
        "account": {"guid": ACCOUNT_GUID, "sid": ACCOUNT_SID},
    }


def _write_record(record: dict[str, Any]) -> str:
    """Write a record of a recipe on the disk and name it."""
    recipe_id = str(record["recipe_id"])
    store.write_json(store.recipe_path(recipe_id), record)
    return recipe_id


def _approved_stage_one(
    lab: harness.Lab, monkeypatch: pytest.MonkeyPatch, **extra: str
) -> dict[str, Any]:
    """Plan and approve the stage 1 of the onboarding.

    The approval of stage 1 writes the bind file: what the owner
    approved at stage 1 binds what stage 2 may do.
    """
    result = _plan_stage_one(lab, **extra)
    _write_fingerprint(harness.DOMAIN)
    ok, refusal, _calls = _approve(str(result["recipe_id"]), monkeypatch)
    assert ok, refusal
    return store.read_json(store.recipe_path(str(result["recipe_id"])))


def _forge_the_account(
    parent: dict[str, Any], child: dict[str, Any], sam: str
) -> None:
    """The agent rewrites the account of the parent and of the child.

    The two records still agree with each other, so every check that
    compares them passes: only what the owner approved at stage 1 tells
    the two apart.
    """
    parent["values"]["user"] = sam
    child["values"]["user"] = sam
    for step in child["steps"]:
        target = step.get("target")
        if not isinstance(target, dict):
            continue
        if step.get("verb") == "member-add":
            target["member_sam"] = sam
        else:
            target["sam"] = sam


def _forge_the_group(
    parent: dict[str, Any], child: dict[str, Any], group: str
) -> None:
    """The agent rewrites the group of the parent and of the child."""
    parent["values"]["group1"] = group
    child["values"]["group1"] = group
    for step in child["steps"]:
        target = step.get("target")
        if isinstance(target, dict) and step.get("verb") == "member-add":
            target["group_sam"] = group


def _forge_the_ou(
    parent: dict[str, Any], child: dict[str, Any], ou: str
) -> None:
    """The agent rewrites the OU of the parent and of the child."""
    parent["values"]["ou"] = ou
    child["values"]["ou"] = ou


def _forge_the_device(
    parent: dict[str, Any], child: dict[str, Any], device: str
) -> None:
    """The agent rewrites the device of the parent and of the child."""
    parent["device"] = device
    for step in parent["steps"]:
        step["device"] = device
    child["device"] = device
    for step in child["steps"]:
        step["device"] = device


def test_the_approval_of_stage_one_shows_the_password_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The password of the new account is shown at the first approval."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    new_pw = record["steps"][0]["secret"]
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert new_pw in out
    assert "shown once" in out
    assert calls == {"typed": 1, "getpass": 1}


def test_a_second_approval_of_stage_one_says_the_password_was_shown(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A second approval of the same record never shows the password."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    new_pw = record["steps"][0]["secret"]
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)
    assert ok, refusal
    capsys.readouterr()

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert new_pw not in out
    assert "was shown at the first approval" in out


def test_the_screen_of_stage_one_says_a_second_approval_follows(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The screen of stage 1 says that a second approval follows."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "second approval" in out
    assert "confirms" in out


def test_the_approval_of_stage_two_writes_one_token_per_step(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 is approved on its own screen, with one token per step."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(
        child_id, monkeypatch, send=FakeDc().knows(str(parent["steps"][0]["txid"]))
    )

    assert ok, refusal
    assert calls == {"typed": 1, "getpass": 1}
    approval = store.read_json(store.recipe_approval_path(child_id))
    assert len(approval["steps"]) == len(child["steps"]) == 2
    for signed, step in zip(approval["steps"], child["steps"]):
        digest = request.digest(step)
        assert signed["plan_id"] == step["plan_id"]
        assert signed["digest"] == digest


def test_the_screen_of_stage_two_heads_with_the_parent_and_the_account(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The screen of stage 2 names the recipe of stage 1 and the account."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(
        child_id, monkeypatch, send=FakeDc().knows(str(parent["steps"][0]["txid"]))
    )

    assert ok, refusal
    out = capsys.readouterr().out
    assert f"Stage 2 of recipe {str(parent['recipe_id'])[:8]}" in out
    assert NEW_SAM in out
    assert "the password that was shown at stage 1" in out


def test_a_stage_two_whose_parent_is_missing_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 whose parent is not on record is refused."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    store.recipe_path(str(parent["recipe_id"])).unlink()
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == "the parent recipe of this stage 2 is not on record"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_whose_parent_is_not_stage_one_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 whose parent is not a stage 1 of the same recipe is refused."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    parent["stage"] = 2
    store.write_json(store.recipe_path(str(parent["recipe_id"])), parent)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == (
        "the parent recipe of this stage 2 is not a stage 1 of the same recipe"
    )
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_whose_parent_is_on_another_device_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 whose parent is on another device is refused."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    parent["device"] = "other-dc"
    for step in parent["steps"]:
        step["device"] = "other-dc"
    store.write_json(store.recipe_path(str(parent["recipe_id"])), parent)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == "the parent recipe of this stage 2 is on another device"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_with_other_values_than_its_parent_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 whose values are not the values of its parent is refused."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    parent = store.read_json(store.recipe_path(str(result["recipe_id"])))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    parent["values"]["group1"] = "sales"
    store.write_json(store.recipe_path(str(parent["recipe_id"])), parent)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == (
        "the values of this stage 2 are not the values of its parent"
    )
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_whose_steps_aim_at_two_accounts_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 whose steps aim at two accounts is refused."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    parent = store.read_json(store.recipe_path(str(result["recipe_id"])))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    child["steps"][0]["target"]["member_guid"] = (
        "449619ff-8b86-d011-b42d-00c04fc964ff"
    )
    store.write_json(store.recipe_path(child_id), child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == "the steps of this stage 2 do not aim at one account"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_with_a_step_not_on_the_account_of_its_parent_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 with a step that is not on the account is refused."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    parent = store.read_json(store.recipe_path(str(result["recipe_id"])))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    child["steps"][0]["target"]["member_sam"] = "another"
    store.write_json(store.recipe_path(child_id), child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == "the steps of this stage 2 do not aim at one account"
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_record_with_a_user_create_is_approved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The onboarding is built: a stage 1 that creates a user is approved.

    The password of the new account is shown once, at this approval.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    assert calls == {"typed": 1, "getpass": 1}
    assert store.recipe_approval_path(recipe_id).exists()


# ---- the stage 1 binds what the stage 2 may do (1.6.3) ------------------------


#: The refusal of a stage 2 whose stage 1 was not approved with the values
#: the stage 2 asks for.
STAGE_TWO_NOT_BOUND = (
    "the stage 1 of this recipe was not approved with these values on this "
    "device; approval not created"
)

#: The refusal of a record whose stage does not match its steps.
STAGE_INVALID = (
    "the stage of this recipe record does not match the steps of the recipe; "
    "plan it again"
)


def test_the_screen_of_stage_one_names_the_account_its_groups_and_its_ou(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The owner sees at stage 1 what the stage 2 may do.

    The screen names the account, every group of it and the OU the
    account is created in: the approval of stage 1 binds exactly these
    values.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering", group2="sales")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "Stage 2 will add newuser to: engineering, sales and enable it" in out
    assert f"OU of the account: {OU_GUID}" in out


def test_the_screen_of_stage_one_without_a_group_says_the_stage_two_enables(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A stage 2 with no group is only the enable of the account."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(str(result["recipe_id"]), monkeypatch)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "Stage 2 will enable newuser" in out


def test_the_approval_of_stage_one_writes_the_bind_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approval of stage 1 writes the bind file of the stage 1.

    The file holds the recipe, the device, the plan id and the
    transaction of the step that creates the account and the mac of the
    owner's key over them and the values of the recipe: it proves what
    the owner approved.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    bind = store.read_json(recipe.bind_path(recipe_id))
    assert bind["recipe_id"] == recipe_id
    assert bind["device"] == harness.DOMAIN
    assert bind["plan_id"] == record["steps"][0]["plan_id"]
    assert bind["txid"] == record["steps"][0]["txid"]
    assert len(bind["mac"]) == 64
    k_hex = approve.derive_k(PASSPHRASE.encode("utf-8"), harness.DOMAIN)
    assert bind["mac"] == recipe.bind_mac(
        k_hex,
        recipe_id,
        harness.DOMAIN,
        record["steps"][0]["plan_id"],
        record["steps"][0]["txid"],
        bind["approved_at"],
        record["values"],
    )


def _stage_two_after(
    lab: harness.Lab, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A stage 1 that was approved and the stage 2 that was planned."""
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    return parent, child


def _refused_stage_two(
    parent: dict[str, Any], child: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> tuple[bool, str, dict[str, int]]:
    """Write the two forged records and approve the stage 2."""
    store.write_json(store.recipe_path(str(parent["recipe_id"])), parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    _write_fingerprint(str(child["device"]))
    return _approve(child_id, monkeypatch)


def test_a_stage_two_whose_parent_account_was_rewritten_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The account of stage 2 is the account the owner approved at stage 1.

    The agent rewrites the account of the parent and of the child, so
    the two records still agree with each other: only the approval of
    stage 1 tells the two apart.
    """
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    _forge_the_account(parent, child, "otheruser")

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_whose_parent_group_was_rewritten_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The groups of stage 2 are the groups the owner approved."""
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    _forge_the_group(parent, child, "sales")

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_whose_parent_ou_was_rewritten_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The OU of the account is the OU the owner approved."""
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    _forge_the_ou(parent, child, "1a9619ff-8b86-d011-b42d-00c04fc964ff")

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_whose_parent_device_was_rewritten_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stage 2 runs on the device the owner approved."""
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    _forge_the_device(parent, child, "other-dc")

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_whose_parent_step_was_swapped_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The step of stage 1 is the step the owner approved."""
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    parent["steps"][0]["plan_id"] = "d" * 32

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_without_a_bind_file_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 1 that was never approved binds nothing.

    The parent is a record the agent wrote: no approval of stage 1 ever
    happened, so no bind file proves what the owner approved.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    parent = store.read_json(store.recipe_path(str(result["recipe_id"])))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_with_the_bind_file_of_another_recipe_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The bind file of another recipe binds nothing here."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    other = _approved_stage_one(lab, monkeypatch, group1="sales")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    store.write_json(
        recipe.bind_path(str(parent["recipe_id"])),
        store.read_json(recipe.bind_path(str(other["recipe_id"]))),
    )
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_with_a_wrong_passphrase_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A wrong passphrase still refuses the stage 2, as it does today."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(
        child_id, monkeypatch, passphrase="wrong passphrase"
    )

    assert not ok
    assert "approval not created" in refusal
    assert not store.recipe_approval_path(child_id).exists()


def test_a_record_with_a_user_create_and_no_stage_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A record that creates an account is a stage 1 of a recipe of two
    stages.

    A record that holds no stage is a recipe of one stage, and a recipe
    of one stage never creates an account: the owner would never see the
    password of it.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    record.pop("stage")
    record.pop("stages")
    store.write_json(store.recipe_path(recipe_id), record)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_INVALID
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_record_with_a_user_create_and_no_stages_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A record that creates an account holds two stages."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    record.pop("stages")
    store.write_json(store.recipe_path(recipe_id), record)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_INVALID
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_stage_two_record_without_stages_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A record of stage 2 is a record of a recipe of two stages."""
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child["stages"] = 1
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_INVALID
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(child_id).exists()


def test_the_approval_of_stage_one_that_cannot_write_the_bind_file_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bind file that cannot be written refuses the approval.

    The bind file is what binds the stage 2 to the stage 1: without it
    the approval of the stage 1 says nothing about what the stage 2 may
    do, so it is not created.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    written = store.write_json

    def refuse(path: Path, value: Any) -> None:
        if Path(path) == recipe.bind_path(recipe_id):
            raise OSError("no space left on device")
        written(path, value)

    monkeypatch.setattr(store, "write_json", refuse)

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert "bind file" in refusal
    assert not store.recipe_approval_path(recipe_id).exists()


# ---- the bind signs the transaction the domain controller confirms (1.6.3) ---


#: The refusal of a stage 2 whose parent already has a stage 2 that is
#: more than planned: one stage 2 of a parent at a time.
STAGE_TWO_ALREADY = (
    "a stage 2 of this recipe is already approved, running or finished"
)


def _swap_the_txid(parent: dict[str, Any]) -> None:
    """The agent swaps the transaction of the step that creates the account.

    The digest of the step is computed again: the record of the recipe
    agrees with itself, and the domain controller is asked about the
    other transaction.
    """
    step = parent["steps"][0]
    step["txid"] = "e" * 32
    step["digest"] = request.digest(step)


def _forge_the_receipt(parent: dict[str, Any]) -> None:
    """The agent writes the receipt of the stage 1 himself.

    The receipt says the account of the stage 1 was confirmed, and the
    transaction of its step says which transaction the domain controller
    holds confirmed.
    """
    store.write_json(
        store.recipe_receipt_path(str(parent["recipe_id"])),
        {
            "recipe_id": str(parent["recipe_id"]),
            "outcome": "confirmed",
            "created_at": "2026-12-04T00:00:00+00:00",
        },
    )


def _first_version_bind(parent: dict[str, Any], k_hex: str) -> dict[str, Any]:
    """The bind file of the first version: it holds the plan id alone.

    The mac of the first version is over the recipe, the device, the
    plan id of the step and the values of the recipe.  The transaction
    of the step was not in it.
    """
    recipe_id = str(parent["recipe_id"])
    device = str(parent["device"])
    plan_id = str(parent["steps"][0]["plan_id"])
    values = parent["values"]
    message = (
        b"newton-recipe-stage1-v1\n"
        + recipe_id.encode("utf-8")
        + b"\n"
        + device.encode("utf-8")
        + b"\n"
        + plan_id.encode("utf-8")
        + b"\n"
        + json.dumps(
            values, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        + b"\n"
    )
    return {
        "recipe_id": recipe_id,
        "device": device,
        "txid": plan_id,
        "mac": hmac.new(bytes.fromhex(k_hex), message, hashlib.sha256).hexdigest(),
    }


def test_a_stage_two_whose_parent_txid_was_swapped_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stage 2 asks about the transaction the owner approved.

    The agent swaps the transaction of the step that creates the
    account for another one and computes the digest of the step again,
    so the record agrees with itself: the bind file of the stage 1 holds
    the transaction the owner approved, and the stage 2 is refused.
    """
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    _swap_the_txid(parent)

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_whose_parent_receipt_was_forged_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A receipt the agent forged buys no stage 2.

    The receipt of the stage 1 says the account was confirmed, and the
    transaction of its step says which transaction the domain
    controller holds confirmed: the approval of the stage 2 still
    refuses, because the bind file of the stage 1 holds the transaction
    the owner approved.
    """
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    _forge_the_receipt(parent)
    _swap_the_txid(parent)

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


def test_a_stage_two_with_a_bind_file_of_the_first_version_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bind file of the first version binds nothing.

    The mac of the first version does not cover the transaction of the
    step that creates the account, so the file proves nothing about the
    transaction the owner approved: the stage 2 is refused.
    """
    lab = _onboard_lab()
    parent, child = _stage_two_after(lab, monkeypatch)
    k_hex = approve.derive_k(PASSPHRASE.encode("utf-8"), harness.DOMAIN)
    store.write_json(
        recipe.bind_path(str(parent["recipe_id"])),
        _first_version_bind(parent, k_hex),
    )

    ok, refusal, _calls = _refused_stage_two(parent, child, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(str(child["recipe_id"])).exists()


# ---- one stage 2 of a parent at a time (1.6.3) ------------------------------


def _second_stage_two_record(
    lab: harness.Lab, parent: dict[str, Any]
) -> dict[str, Any]:
    """A second stage 2 of the same parent, written by the agent."""
    child = _stage_two_record(lab, parent)
    child["recipe_id"] = "d" * 32
    for step in child["steps"]:
        step["recipe_id"] = "d" * 32
    return child


def test_a_stage_two_of_a_parent_that_already_has_one_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One stage 2 of a parent at a time.

    The first stage 2 of the parent was approved, so its steps may be
    armed at the domain controller: a second stage 2 of the same parent
    is refused, and nothing is written.
    """
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    first = _stage_two_record(lab, parent)
    first_id = _write_record(first)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc().knows(str(parent["steps"][0]["txid"]))
    ok, refusal, _calls = _approve(first_id, monkeypatch, send=dc)
    assert ok, refusal

    second = _second_stage_two_record(lab, parent)
    second_id = _write_record(second)
    ok, refusal, calls = _approve(second_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_ALREADY
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(second_id).exists()


def test_a_stage_two_of_a_parent_whose_stage_two_finished_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 2 of a parent that ran is refused as well.

    The first stage 2 of the parent ran, so its receipt is on the disk:
    a second stage 2 of the same parent is refused, and nothing is
    written.
    """
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    first = _stage_two_record(lab, parent)
    first_id = _write_record(first)
    store.write_json(
        store.recipe_receipt_path(first_id),
        {
            "recipe_id": first_id,
            "outcome": "confirmed",
            "created_at": "2026-12-04T00:00:00+00:00",
        },
    )
    _write_fingerprint(harness.DOMAIN)

    second = _second_stage_two_record(lab, parent)
    second_id = _write_record(second)
    ok, refusal, calls = _approve(second_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_ALREADY
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(second_id).exists()


# ---- a stage 1 whose password is gone cannot be approved (1.6.3) ------------


def test_a_stage_one_whose_password_is_gone_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 1 with no password in its record is refused.

    The owner is shown the password of the new account once, at the
    first approval: a record that holds no password is a record the
    agent wrote, and it is refused before anything is written.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    record["steps"][0].pop("secret")
    store.write_json(store.recipe_path(recipe_id), record)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == recipe_apply.PASSWORD_GONE
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_stage_one_whose_password_is_a_hash_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage 1 that holds the hash of a password is refused.

    The hash is what the record of a stage 1 holds after its run: the
    owner never saw that password, and a record that holds the hash
    alone is refused before anything is written.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    step = record["steps"][0]
    step.pop("secret")
    step["secret_sha256"] = hashlib.sha256(b"a-password").hexdigest()
    store.write_json(store.recipe_path(recipe_id), record)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == recipe_apply.PASSWORD_GONE
    assert calls == {"typed": 0, "getpass": 0}
    assert not store.recipe_approval_path(recipe_id).exists()


# ---- the stage 2 asks the domain controller (1.6.3) -------------------------


#: The approve config of the owner: the login of the domain controller of
#: the lab.  The inventory is a file the agent may write, so the approval
#: reads this file and not that one.
APPROVE_CONFIG = """
version = 1

[domains.win-dc1]
host = "192.0.2.11"
port = 22
user = "newton-ops"
key_file = "/home/owner/.ssh/newton"
known_hosts = "/home/owner/.config/newton/ad-approve.known_hosts"
"""


#: The refusal of a stage 2 whose domain controller login is not on record.
STAGE_TWO_NO_DC_LOGIN = (
    "the owner config ad-approve.toml names no login for this domain "
    "controller: add a [domains.<device>] table to it; approval not created"
)

#: The refusal of a stage 2 whose domain controller does not hold the
#: transaction of stage 1 confirmed.
STAGE_TWO_NOT_CONFIRMED = (
    "the domain controller does not hold the account of stage 1 confirmed; "
    "approval not created"
)

#: The refusal of a stage 2 whose domain controller did not answer.
STAGE_TWO_DC_SILENT = (
    "the domain controller did not answer about the account of stage 1; "
    "approval not created"
)

#: The refusal of a stage 2 whose account is not the account of stage 1.
STAGE_TWO_ACCOUNT_CHANGED = (
    "the account of stage 1 is not the account this stage 2 aims at; "
    "approval not created"
)

#: The refusal of a stage 2 whose stage 1 was approved more than seven
#: days ago.
STAGE_TWO_EXPIRED = (
    "the stage 1 approval of this recipe is older than seven days; plan the "
    "onboarding again; approval not created"
)


@pytest.fixture(autouse=True)
def owner_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The approve config of the owner: the login of the domain controller.

    It is there for every test of this file: the approval of a stage 1
    asks the domain controller about its transaction, and the approval of
    a stage 2 asks it about the account of the stage 1.  The test that
    wants no login of the owner points the environment at a file that is
    not there.
    """
    path = tmp_path / "ad-approve.toml"
    path.write_text(APPROVE_CONFIG, encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("NEWTON_AD_APPROVE_CONFIG", str(path))
    return path


class FakeDc:
    """The domain controller of the approvals of this file.

    It answers the status of a transaction and the read of an account, and
    it answers the way the test asks it to.  A transaction it does not
    hold reads ``not_found``: the controller learns a transaction when the
    step that carries it is applied.
    """

    def __init__(
        self,
        *,
        state: str = "confirmed",
        guid: str = ACCOUNT_GUID,
        sid: str = ACCOUNT_SID,
        uac: int = 514,
        silent: bool = False,
    ) -> None:
        self.state = state
        self.guid = guid
        self.sid = sid
        self.uac = uac
        self.silent = silent
        self.known: dict[str, str] = {}
        self.requests: list[dict[str, Any]] = []

    def knows(self, txid: str, state: str | None = None) -> "FakeDc":
        """The controller holds this transaction, in this state."""
        self.known[str(txid)] = self.state if state is None else state
        return self

    def __call__(self, target: Any, body: Mapping[str, Any]) -> dict[str, Any]:
        self.requests.append(dict(body))
        if self.silent:
            raise transport.TransportError(
                "unavailable", "the write helper did not answer"
            )
        if str(body.get("mode")) == "status":
            txid = str(body.get("txid"))
            if txid not in self.known:
                return {"v": 1, "code": "not_found"}
            return {"v": 1, "code": "ok", "state": self.known[txid]}
        return {
            "v": 1,
            "code": "ok",
            "ids": {"guid": self.guid, "sid": self.sid},
            "live": {"uac": self.uac},
        }


def _stage_two_with_a_dc(
    lab: harness.Lab, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], dict[str, Any], FakeDc]:
    """A stage 1 that was approved, its stage 2 and the domain controller.

    The controller holds the transaction of the stage 1: the stage 1 ran,
    and the stage 2 asks the controller about it.
    """
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc().knows(str(parent["steps"][0]["txid"]))
    return parent, {"id": child_id, "record": child}, dc


def test_a_stage_two_asks_the_domain_controller_about_the_account(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 asks the controller about the transaction of stage 1.

    The status of the transaction the bind file holds must read
    ``confirmed``, and the read of the name must answer the ids of the
    account: the controller is the only truth about the account of stage
    1.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)

    ok, refusal, _calls = _approve(
        child["id"], monkeypatch, send=dc
    )

    assert ok, refusal
    modes = [str(body["mode"]) for body in dc.requests]
    assert modes == ["status", "read"]
    assert dc.requests[0]["txid"] == parent["steps"][0]["txid"]
    assert dc.requests[1]["target"] == {"sam": NEW_SAM}


def test_a_stage_two_without_the_login_of_the_owner_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A stage 2 without the login of the owner is refused.

    The inventory names the logins of the domain controllers, and the
    agent may write the inventory: the approval reads the config of the
    owner, and without it the controller is never asked.
    """
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    monkeypatch.setenv(
        "NEWTON_AD_APPROVE_CONFIG", str(tmp_path / "there-is-no-config.toml")
    )

    ok, refusal, calls = _approve(child_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NO_DC_LOGIN
    assert calls == {"typed": 1, "getpass": 1}
    assert not store.recipe_approval_path(child_id).exists()


def test_a_stage_two_whose_dc_holds_no_confirmed_step_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage 1 that the controller does not hold confirmed is refused.

    A name that was already there makes the create of the account fail,
    so its transaction never reads confirmed: the stage 2 of a stage 1
    that never ran is refused, and nothing is written.
    """
    lab = _onboard_lab()
    parent, child, _dc = _stage_two_with_a_dc(lab, monkeypatch)
    dc = FakeDc(state="armed").knows(str(parent["steps"][0]["txid"]))

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == STAGE_TWO_NOT_CONFIRMED
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_dc_did_not_answer_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A controller that did not answer is not one that confirmed."""
    lab = _onboard_lab()
    parent, child, _dc = _stage_two_with_a_dc(lab, monkeypatch)
    dc = FakeDc(silent=True)

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == STAGE_TWO_DC_SILENT
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_account_is_another_account_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The account of stage 1 is the account the controller holds.

    The agent writes the ids of another account in the record of the
    stage 2: the controller is asked about the name of stage 1, and its
    answer is not the one of the record.
    """
    lab = _onboard_lab()
    parent, child, _dc = _stage_two_with_a_dc(lab, monkeypatch)
    dc = FakeDc(guid="449619ff-8b86-d011-b42d-00c04fc964ff").knows(
        str(parent["steps"][0]["txid"])
    )

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == STAGE_TWO_ACCOUNT_CHANGED
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_account_is_not_disabled_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The account of stage 1 is disabled as stage 1 left it."""
    lab = _onboard_lab()
    parent, child, _dc = _stage_two_with_a_dc(lab, monkeypatch)
    dc = FakeDc(uac=512).knows(str(parent["steps"][0]["txid"]))

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == STAGE_TWO_ACCOUNT_CHANGED
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_bind_is_older_than_seven_days_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage 1 binds stage 2 for seven days.

    The bind file holds the time of the approval of stage 1, and the
    owner signed it: a stage 2 that is approved on the eighth day is
    refused, and the onboarding is planned again.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)

    ok, refusal, _calls = _approve(
        child["id"],
        monkeypatch,
        now=datetime(2027, 1, 9, tzinfo=timezone.utc),
        send=dc,
    )

    assert not ok
    assert refusal == STAGE_TWO_EXPIRED
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_bind_is_six_days_old_is_approved(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage 2 on the sixth day is approved."""
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)

    ok, refusal, _calls = _approve(
        child["id"],
        monkeypatch,
        now=datetime(2027, 1, 7, tzinfo=timezone.utc),
        send=dc,
    )

    assert ok, refusal
    assert store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_bind_time_was_tampered_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time of the approval of stage 1 is signed with the rest.

    The agent moves the time of the bind file to make it look fresh:
    the mac of the owner is over it, so the stage 2 is refused.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)
    bind = store.read_json(recipe.bind_path(str(parent["recipe_id"])))
    bind["approved_at"] = int(bind["approved_at"]) + 7 * 86400
    store.write_json(recipe.bind_path(str(parent["recipe_id"])), bind)

    ok, refusal, _calls = _approve(
        child["id"],
        monkeypatch,
        now=datetime(2027, 1, 9, tzinfo=timezone.utc),
        send=dc,
    )

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_with_a_bind_file_of_the_second_version_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bind file of the second version binds nothing.

    The mac of the second version does not cover the time of the
    approval of stage 1, so the file proves nothing about how long the
    stage 1 binds the stage 2.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)
    k_hex = approve.derive_k(PASSPHRASE.encode("utf-8"), harness.DOMAIN)
    recipe_id = str(parent["recipe_id"])
    device = str(parent["device"])
    plan_id = str(parent["steps"][0]["plan_id"])
    txid = str(parent["steps"][0]["txid"])
    values = parent["values"]
    message = (
        b"newton-recipe-stage1-v2\n"
        + recipe_id.encode("utf-8")
        + b"\n"
        + device.encode("utf-8")
        + b"\n"
        + plan_id.encode("utf-8")
        + b"\n"
        + txid.encode("utf-8")
        + b"\n"
        + json.dumps(
            values, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        + b"\n"
    )
    store.write_json(
        recipe.bind_path(recipe_id),
        {
            "recipe_id": recipe_id,
            "device": device,
            "plan_id": plan_id,
            "txid": txid,
            "mac": hmac.new(bytes.fromhex(k_hex), message, hashlib.sha256).hexdigest(),
        },
    )

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(child["id"]).exists()


def test_the_bind_file_holds_the_time_of_the_approval_of_stage_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The bind file holds when the owner approved stage 1.

    The time is in the mac of the owner: it is how long the stage 1
    binds the stage 2.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    bind = store.read_json(recipe.bind_path(recipe_id))
    approval = store.read_json(store.recipe_approval_path(recipe_id))
    assert bind["approved_at"] == approval["nbf"]
    k_hex = approve.derive_k(PASSPHRASE.encode("utf-8"), harness.DOMAIN)
    assert bind["mac"] == recipe.bind_mac(
        k_hex,
        recipe_id,
        harness.DOMAIN,
        record["steps"][0]["plan_id"],
        record["steps"][0]["txid"],
        bind["approved_at"],
        record["values"],
    )


def test_a_hand_written_child_of_a_stage_one_that_never_ran_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage 1 that never ran binds no stage 2.

    The account was already there, so the create of stage 1 failed and
    its transaction never reads confirmed: the controller is asked about
    it and it holds nothing, so the child the agent wrote for that
    account is refused and nothing is written.
    """
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _calls = _approve(child_id, monkeypatch, send=lab.send)

    assert not ok
    assert refusal == STAGE_TWO_NOT_CONFIRMED
    assert not store.recipe_approval_path(child_id).exists()


# ---- the stage 1 asks the domain controller that its transaction is new ----


def _the_controller_holds(lab: harness.Lab, txid: str, state: str) -> None:
    """The domain controller holds a record of the transaction.

    The controller learns a transaction when the step that carries it is
    applied: the record of it is on the controller from then on.
    """
    lab.helpers["win-dc1"].records[txid] = {
        "txid": txid,
        "request": {},
        "state": state,
        "undo_at": 0,
        "restored": False,
        "conflicts": [],
        "version": None,
        "created": None,
    }


@pytest.mark.parametrize("state", ["confirmed", "armed", "refused"])
def test_a_stage_one_whose_transaction_the_controller_knows_is_refused(
    state: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The transaction of the plan must be new to the domain controller.

    The agent writes a stage 1 whose step carries the transaction of an
    earlier change of the same controller: the controller knows it, and
    the stage 1 is refused before the typed line.  No bind file and no
    approval are written.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _the_controller_holds(lab, str(record["steps"][0]["txid"]), state)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch, send=lab.send)

    assert not ok
    assert refusal == approve.STAGE_ONE_TXID_USED
    assert calls == {"typed": 0, "getpass": 0}
    assert not recipe.bind_path(recipe_id).exists()
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_stage_one_whose_transaction_the_controller_does_not_know_is_approved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A transaction the controller does not hold is a new one.

    The controller answers ``not_found``: the step of the stage 1 was
    never applied, and the stage 1 is approved as it always is.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch, send=lab.send)

    assert ok, refusal
    assert calls == {"typed": 1, "getpass": 1}
    assert store.recipe_approval_path(recipe_id).exists()


def test_a_stage_one_without_the_login_of_the_owner_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The stage 1 asks the controller too: it needs the login of the owner.

    The login comes from the config of the owner and never from the
    inventory, which the agent may write: without it the controller is
    never asked, and the stage 1 is refused.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    monkeypatch.setenv(
        "NEWTON_AD_APPROVE_CONFIG", str(tmp_path / "there-is-no-config.toml")
    )
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch, send=lab.send)

    assert not ok
    assert refusal == approve.STAGE_ONE_NO_DC_LOGIN
    assert calls == {"typed": 0, "getpass": 0}
    assert not recipe.bind_path(recipe_id).exists()
    assert not store.recipe_approval_path(recipe_id).exists()


def test_a_stage_one_whose_controller_did_not_answer_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A controller that did not answer is not one that says not_found."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc(silent=True)

    ok, refusal, calls = _approve(recipe_id, monkeypatch, send=dc)

    assert not ok
    assert refusal == approve.STAGE_ONE_DC_SILENT
    assert calls == {"typed": 0, "getpass": 0}
    assert not recipe.bind_path(recipe_id).exists()
    assert not store.recipe_approval_path(recipe_id).exists()


# ---- one stage 2 of a parent, once (1.6.3) ----------------------------------


def _the_markers_dir(owner_config: Path) -> Path:
    """The directory of the markers of the stage 2s that were approved."""
    return owner_config.parent / "ad-approve.used"


def test_a_stage_two_of_a_parent_that_already_had_one_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage 2 of a parent is approved once.

    The first stage 2 of the parent ran, its approval is gone and the
    agent deleted its receipt: nothing on the disk says that a stage 2 of
    this parent was approved any more.  The marker of the parent says it,
    and the second stage 2 is refused.
    """
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    first = _stage_two_record(lab, parent)
    first_id = _write_record(first)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc().knows(str(parent["steps"][0]["txid"]))
    ok, refusal, _calls = _approve(first_id, monkeypatch, send=dc)
    assert ok, refusal

    # The first stage 2 ran: the run deleted its approval, and the agent
    # deleted its receipt.
    store.recipe_approval_path(first_id).unlink()
    store.write_json(
        store.recipe_receipt_path(first_id),
        {
            "recipe_id": first_id,
            "outcome": "confirmed",
            "created_at": "2026-12-04T00:00:00+00:00",
        },
    )
    store.recipe_receipt_path(first_id).unlink()

    second = _second_stage_two_record(lab, parent)
    second_id = _write_record(second)
    ok, refusal, calls = _approve(second_id, monkeypatch, send=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_USED
    assert calls == {"typed": 1, "getpass": 1}
    assert not store.recipe_approval_path(second_id).exists()


def test_the_marker_of_a_stage_two_names_the_child_and_the_time(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The marker holds the child that was approved and the time.

    It is a file of the owner alone: the directory is his and the file is
    his, and Newton never deletes it.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert ok, refusal
    directory = _the_markers_dir(owner_config)
    marker = directory / str(parent["recipe_id"])
    assert marker.exists()
    assert marker.stat().st_mode & 0o777 == 0o600
    assert directory.stat().st_mode & 0o022 == 0
    body = marker.read_text(encoding="ascii")
    assert body.startswith(f"{child['id']} ")


def test_a_stage_two_whose_marker_directory_is_group_writable_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The directory of the markers is the owner's alone.

    A directory another user may write holds no marker that Newton can
    trust: the approval of the stage 2 is refused, and no token is
    written.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)
    directory = _the_markers_dir(owner_config)
    directory.mkdir(mode=0o700)
    directory.chmod(0o770)

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_MARKER
    assert not store.recipe_approval_path(child["id"]).exists()


def test_a_stage_two_whose_marker_cannot_be_written_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A marker that cannot be written refuses the approval.

    The marker is the only thing that says that a stage 2 of the parent
    was already approved: without it the approval is not created, and no
    token is written.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)
    directory = _the_markers_dir(owner_config)
    directory.mkdir(mode=0o700)
    (directory / str(parent["recipe_id"])).mkdir()

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_MARKER
    assert not store.recipe_approval_path(child["id"]).exists()


# ---- the stage 2 holds the lock of its child (1.6.3) -------------------------


class ReplanningDc(FakeDc):
    """The controller that re-plans the stage 2 while the owner approves it.

    The agent writes another child, or deletes this one, while the
    approval asks the controller about the account of stage 1: the
    screen of the owner is of a child that is not there any more.
    """

    def __init__(
        self,
        child_id: str,
        record: dict[str, Any] | None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.child_id = child_id
        self.record = record

    def __call__(self, target: Any, body: Mapping[str, Any]) -> dict[str, Any]:
        answer = super().__call__(target, body)
        if self.record is None:
            store.recipe_path(self.child_id).unlink(missing_ok=True)
        else:
            store.write_json(store.recipe_path(self.child_id), self.record)
        return answer


def test_a_stage_two_that_was_planned_again_while_it_was_approved_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 that is approved is the one that was on the screen.

    The agent writes another child of the parent while the owner is
    approving this one: the record is read again under the lock of the
    child, it is not the one of the screen any more, and the approval is
    refused.  No marker is written and no token is minted.
    """
    lab = _onboard_lab()
    parent, child, _dc = _stage_two_with_a_dc(lab, monkeypatch)
    other = json.loads(json.dumps(child["record"]))
    other["created_at"] = "2026-12-04T00:00:00+00:00"
    other["steps"][0]["target"]["group_sam"] = "sales"
    replanning = ReplanningDc(child["id"], other)
    replanning.knows(str(parent["steps"][0]["txid"]))

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=replanning)

    assert not ok
    assert refusal == approve.STAGE_TWO_REPLANNED
    assert not store.recipe_approval_path(child["id"]).exists()
    marker = _the_markers_dir(owner_config) / str(parent["recipe_id"])
    assert not marker.exists()
    # The lock of the child was given back: it can be taken again.
    lock = recipe_apply._take_lock(child["id"])
    os.close(lock)


def test_a_stage_two_whose_record_vanished_while_it_was_approved_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A child that is gone when the approval takes its lock is refused.

    The re-plan deleted the child and wrote another one: the record of
    the child is read again under its lock, it is not there, and the
    approval is refused.  No marker is written and no token is minted.
    """
    lab = _onboard_lab()
    parent, child, _dc = _stage_two_with_a_dc(lab, monkeypatch)
    replanning = ReplanningDc(child["id"], None)
    replanning.knows(str(parent["steps"][0]["txid"]))

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=replanning)

    assert not ok
    assert refusal == approve.STAGE_TWO_REPLANNED
    assert not store.recipe_approval_path(child["id"]).exists()
    marker = _the_markers_dir(owner_config) / str(parent["recipe_id"])
    assert not marker.exists()
    # The lock of the child was given back: it can be taken again.
    lock = recipe_apply._take_lock(child["id"])
    os.close(lock)


def test_a_stage_two_whose_lock_is_held_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One approval of a stage 2 at a time on this host.

    The lock of the child is the one the run of it takes: a run that is
    under way holds it, and the approval is refused.  No marker is
    written and no token is minted.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)
    lock = recipe_apply._take_lock(child["id"])
    try:
        ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)
    finally:
        os.close(lock)

    assert not ok
    assert refusal == approve.STAGE_TWO_BUSY
    assert not store.recipe_approval_path(child["id"]).exists()
    marker = _the_markers_dir(owner_config) / str(parent["recipe_id"])
    assert not marker.exists()
    # The lock of the child is the one of the test: the approval took
    # none of its own, and the lock can be taken again.
    lock = recipe_apply._take_lock(child["id"])
    os.close(lock)


def test_the_lock_of_the_stage_two_is_released_after_the_approval(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock of the child is given back when the approval is done.

    The approval holds the lock of the child from the marker to the
    approval file: it gives it back on every path out of it.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert ok, refusal
    lock = recipe_apply._take_lock(child["id"])
    os.close(lock)


# ---- the approval re-checks the recipe under its lock (1.6.3) ----------------


#: The refusal of a recipe that was applied, or whose apply is under way.
RECIPE_APPLIED = (
    "this recipe was already applied, or an apply of it is under way; "
    "abort it with newton_ad_abort_recipe, or plan it again"
)

#: The refusal of a stage 1 or a recipe of one stage whose lock is held.
RECIPE_BUSY = (
    "a run or an abort of this recipe is under way; try again when it is over"
)


def _the_abort_lands_at_the_lock(
    monkeypatch: pytest.MonkeyPatch, recipe_id: str, mark: Any
) -> list[str]:
    """The abort of the recipe lands between the first check and the lock.

    The abort holds the lock of the recipe for the whole of it and leaves
    a receipt (or a run leaves its pending marker): the approval takes
    the lock after the abort gave it back.  The patched lock writes the
    file, as the abort would, and then takes the real lock.
    """
    real = approve._take_the_lock_of_the_child
    taken: list[str] = []

    def lock_after_the_abort(target: str) -> tuple[int | None, str]:
        if target == recipe_id:
            mark(target)
        taken.append(target)
        return real(target)

    monkeypatch.setattr(approve_recipe, "_take_the_lock_of_the_child", lock_after_the_abort)
    return taken


def _the_abort_lands_at_the_passphrase(
    monkeypatch: pytest.MonkeyPatch, recipe_id: str, mark: Any
) -> None:
    """The abort of the recipe lands while the owner types the passphrase.

    That is after the first check and after the typed line: the abort
    holds the lock of the recipe for the whole of it and gives it back
    before the approval takes it.
    """
    real = approve._ask_ad_passphrase

    def passphrase_then_abort(device: str) -> Any:
        answer = real(device)
        mark(recipe_id)
        return answer

    monkeypatch.setattr(approve_recipe, "_ask_ad_passphrase", passphrase_then_abort)


def _a_receipt(recipe_id: str) -> None:
    """The receipt the abort of a recipe leaves."""
    store.write_json(
        store.recipe_receipt_path(recipe_id),
        {
            "recipe_id": recipe_id,
            "outcome": "aborted",
            "created_at": "2026-12-04T00:00:00+00:00",
        },
    )


def _a_pending_marker(recipe_id: str) -> None:
    """The pending marker a run of a recipe writes."""
    store.write_json(store.recipe_pending_path(recipe_id), {"started": True})


def _the_lock_is_free(recipe_id: str) -> None:
    """The lock of the recipe can be taken again: the approval gave it back."""
    lock = recipe_apply._take_lock(recipe_id)
    os.close(lock)


def test_the_text_of_an_applied_recipe_says_to_abort_it() -> None:
    """A recipe that was refused before its send keeps its record until it
    is aborted: the refusal says to abort it, and not only to plan it
    again."""
    assert approve.RECIPE_APPLIED == RECIPE_APPLIED


def test_the_text_of_a_busy_recipe() -> None:
    """The refusal of a stage 1 or a recipe of one stage whose lock is held."""
    assert approve.RECIPE_BUSY == RECIPE_BUSY


@pytest.mark.parametrize("mark", [_a_receipt, _a_pending_marker])
def test_a_stage_two_aborted_before_its_lock_is_refused_under_the_lock(
    owner_config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mark: Any,
) -> None:
    """The abort of a stage 2 that lands before the lock refuses the approval.

    The first check of the receipt and the pending marker is long before
    the lock: under the lock the answer is final, and the approval writes
    no marker, no approval file and no token.
    """
    lab = _onboard_lab()
    parent, child, dc = _stage_two_with_a_dc(lab, monkeypatch)
    taken = _the_abort_lands_at_the_lock(monkeypatch, child["id"], mark)
    capsys.readouterr()

    ok, refusal, _calls = _approve(child["id"], monkeypatch, send=dc)

    assert taken == [child["id"]]
    assert not ok
    assert refusal == RECIPE_APPLIED
    assert not store.recipe_approval_path(child["id"]).exists()
    marker = _the_markers_dir(owner_config) / str(parent["recipe_id"])
    assert not marker.exists()
    assert "Approved recipe" not in capsys.readouterr().out
    _the_lock_is_free(child["id"])


@pytest.mark.parametrize("mark", [_a_receipt, _a_pending_marker])
def test_a_stage_one_aborted_before_its_lock_is_refused_under_the_lock(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mark: Any,
) -> None:
    """A stage 1 takes the lock of its recipe and checks it again under it.

    The abort lands while the owner types the passphrase, and the
    approval writes no bind file and no approval file, and no password is shown.
    """
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    _the_abort_lands_at_the_passphrase(monkeypatch, recipe_id, mark)
    capsys.readouterr()

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == RECIPE_APPLIED
    assert calls == {"typed": 1, "getpass": 1}
    assert not store.recipe_approval_path(recipe_id).exists()
    assert not recipe.bind_path(recipe_id).exists()
    assert "Approved recipe" not in capsys.readouterr().out
    _the_lock_is_free(recipe_id)


@pytest.mark.parametrize("mark", [_a_receipt, _a_pending_marker])
def test_a_recipe_of_one_stage_aborted_before_its_lock_is_refused_under_the_lock(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mark: Any,
) -> None:
    """A recipe of one stage takes its lock and checks it again under it."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    _the_abort_lands_at_the_passphrase(monkeypatch, recipe_id, mark)
    capsys.readouterr()

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == RECIPE_APPLIED
    assert calls == {"typed": 1, "getpass": 1}
    assert not store.recipe_approval_path(recipe_id).exists()
    assert "Approved recipe" not in capsys.readouterr().out
    _the_lock_is_free(recipe_id)


def test_a_stage_one_whose_lock_is_held_is_refused_busy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run or an abort of the stage 1 holds its lock: the approval is
    refused with the busy text, and nothing is written."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    lock = recipe_apply._take_lock(recipe_id)
    try:
        ok, refusal, _calls = _approve(recipe_id, monkeypatch)
    finally:
        os.close(lock)

    assert not ok
    assert refusal == RECIPE_BUSY
    assert not store.recipe_approval_path(recipe_id).exists()
    assert not recipe.bind_path(recipe_id).exists()
    _the_lock_is_free(recipe_id)


def test_a_recipe_of_one_stage_whose_lock_is_held_is_refused_busy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run or an abort of a recipe of one stage holds its lock: the
    approval is refused with the busy text, and nothing is written."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    lock = recipe_apply._take_lock(recipe_id)
    try:
        ok, refusal, _calls = _approve(recipe_id, monkeypatch)
    finally:
        os.close(lock)

    assert not ok
    assert refusal == RECIPE_BUSY
    assert not store.recipe_approval_path(recipe_id).exists()
    _the_lock_is_free(recipe_id)


def test_a_stage_one_gives_its_lock_back_after_the_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The happy path of a stage 1 is unchanged, and it gives its lock back."""
    lab = _onboard_lab()
    result = _plan_stage_one(lab)
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    assert calls == {"typed": 1, "getpass": 1}
    assert store.recipe_approval_path(recipe_id).exists()
    assert recipe.bind_path(recipe_id).exists()
    _the_lock_is_free(recipe_id)


def test_a_recipe_of_one_stage_gives_its_lock_back_after_the_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The happy path of a recipe of one stage is unchanged, and it gives
    its lock back."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert ok, refusal
    assert calls == {"typed": 1, "getpass": 1}
    assert store.recipe_approval_path(recipe_id).exists()
    _the_lock_is_free(recipe_id)


def test_a_recipe_of_one_stage_that_fails_to_write_gives_its_lock_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The lock is given back on the path where the approval file cannot
    be written."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)

    def no_write(path: Path, data: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(store, "write_json", no_write)

    ok, refusal, _calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal.startswith("could not write approval")
    _the_lock_is_free(recipe_id)


def test_a_second_child_of_a_parent_whose_running_child_was_rewritten_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The used marker refuses a second stage 2, whatever the first says.

    The first child C1 was approved for the parent P and it runs: the
    agent rewrites the ``parent`` field of C1, so the check of the live
    children no longer sees it.  The marker of P was written at the
    approval of C1 with O_EXCL, and the approval of C2 for P is refused
    under it.  Two approvals of two children of one parent in two
    sessions are serialised by the same marker.
    """
    lab = _onboard_lab()
    parent = _approved_stage_one(lab, monkeypatch, group1="engineering")
    first = _stage_two_record(lab, parent)
    first_id = _write_record(first)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc().knows(str(parent["steps"][0]["txid"]))
    ok, refusal, _calls = _approve(first_id, monkeypatch, send=dc)
    assert ok, refusal

    # C1 runs: its approval is consumed and its pending marker is on the
    # disk, and the agent rewrites the parent of C1.
    store.recipe_approval_path(first_id).unlink()
    _a_pending_marker(first_id)
    rewritten = store.read_json(store.recipe_path(first_id))
    rewritten["parent"] = "e" * 32
    store.write_json(store.recipe_path(first_id), rewritten)
    assert approve._live_children_of(str(parent["recipe_id"]), "d" * 32) == []

    second = _second_stage_two_record(lab, parent)
    second_id = _write_record(second)
    ok, refusal, calls = _approve(second_id, monkeypatch, send=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_USED
    assert calls == {"typed": 1, "getpass": 1}
    assert not store.recipe_approval_path(second_id).exists()
