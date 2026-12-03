"""The approval of one Active Directory recipe (newton-approve ad-recipe).

The owner approves every step of a recipe on one screen: one typed
line, one passphrase and one token per step.  The digest of every step
is computed by the approver, so an edited digest in the record changes
nothing.
"""

from __future__ import annotations

import dataclasses
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import harness
import pytest

from newton_mcp import approve
from newton_mcp.ad.write import apply as ad_apply
from newton_mcp.ad.write import plan, recipe, request, store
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

    monkeypatch.setattr(approve, "_confirm_typed", typed)
    monkeypatch.setattr(approve, "_getpass", getpass)
    ok, refusal = approve.approve_ad_recipe(
        recipe_id, now=datetime(2027, 1, 1, tzinfo=timezone.utc)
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
        "plan it again"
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
        "plan it again"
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


def test_a_record_with_a_user_create_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The onboarding is not built yet: its password handling is not."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    path = store.recipe_path(recipe_id)
    record = store.read_json(path)
    record["steps"][0]["verb"] = "user-create"
    path.write_text(json.dumps(record), encoding="utf-8")
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, calls = _approve(recipe_id, monkeypatch)

    assert not ok
    assert refusal == "onboarding is not built yet"
    assert calls == {"typed": 0, "getpass": 0}


def test_the_command_is_the_ad_recipe_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """newton-approve ad-recipe <recipe_id> is the way in."""
    lab = _lab()
    result = _plan(lab, group1="engineering", group2="sales")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    monkeypatch.setattr(
        approve, "_getpass", lambda prompt: PASSPHRASE, raising=True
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
        approve, "_getpass", lambda prompt: pytest.fail("no passphrase"), raising=True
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
