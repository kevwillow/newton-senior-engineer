"""The onboarding of a user in two approvals (1.6.3).

The account is created disabled and its password is shown once, at the
first approval.  The groups of the account and its enable are a second
approval: stage 2 is a record of its own, planned after the domain
controller confirms stage 1.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import harness
import pytest

from newton_mcp import approve
from newton_mcp.approve import ad_recipe as approve_recipe
from newton_mcp.approve import ad_change as approve_change
from newton_mcp.ad import recipes
from newton_mcp.ad.write import recipe as ad_recipe
from newton_mcp.ad.write import recipe_apply
from newton_mcp.ad.write import request, store, transport
from newton_mcp.ad.write.errors import WriteError


#: The GUID of the delegated OU the account is created in.
OU_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The SID of the delegated OU of the lab.
OU_SID = "S-1-5-21-1-2-3-1110"

#: The groups of the lab: the account is added to them.
GROUPS = {
    "engineering": ("119619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1108"),
    "sales": ("229619ff-8b86-d011-b42d-00c04fc964ff", "S-1-5-21-1-2-3-1109"),
}

#: The sAMAccountName of the new account.
NEW_SAM = "newuser"

#: The not-before of the approval of the tests.
NBF = 1800000000


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _lab(**fields: Any) -> harness.Lab:
    """The lab of the onboarding tests: a delegated OU and two groups."""
    lab = harness.Lab()
    lab.helpers["win-dc1"].add(
        OU_GUID,
        OU_SID,
        "onboarding-ou",
        kind="group",
        object_class=["organizationalUnit"],
        **fields,
    )
    for sam, (guid, sid) in GROUPS.items():
        lab.add_group(guid=guid, sid=sid, sam=sam)
    return lab


def _devices(
    lab: harness.Lab, *, platform: str = "ad-samba-write"
) -> dict[str, Any]:
    """The inventory of the lab, with the delegated OU of the entry."""
    return {
        name: dataclasses.replace(
            device,
            platform=platform,
            delegated_ous=(OU_GUID,),
        )
        for name, device in lab.devices.items()
    }


def _values(**extra: str) -> dict[str, str]:
    """The values of the onboarding recipe."""
    values = {"user": NEW_SAM, "ou": OU_GUID}
    values.update(extra)
    return values


def _plan(lab: harness.Lab, values: dict[str, str], **kwargs: Any) -> dict[str, Any]:
    """Plan the onboarding recipe in the lab."""
    return ad_recipe.plan_recipe(
        harness.DOMAIN,
        "ad-onboard-user",
        values,
        send=lab.send,
        devices=_devices(lab),
        **kwargs,
    )


class Fake:
    """The sender of the onboarding tests.

    It records every request the run sends and lets a test answer one of
    them its own way.
    """

    def __init__(self, lab: harness.Lab) -> None:
        self.lab = lab
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.answer: Callable[[str, dict[str, Any]], dict[str, Any] | None] | None = None

    def __call__(self, target: Any, body: Mapping[str, Any]) -> dict[str, Any]:
        request_body = dict(body)
        name = str(getattr(target, "name", ""))
        self.sent.append((name, request_body))
        if self.answer is not None:
            given = self.answer(name, request_body)
            if given is not None:
                return given
        return self.lab.send(target, request_body)

    def requests(self, kind: str) -> list[dict[str, Any]]:
        """The requests of one mode, in order."""
        return [body for _name, body in self.sent if str(body["mode"]) == kind]

    def modes(self) -> list[str]:
        """The modes of every request, in order."""
        return [str(body["mode"]) for _name, body in self.sent]


class FakeClock:
    """A clock a test drives: it moves only when the test sleeps."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _approval(record: Mapping[str, Any]) -> dict[str, Any]:
    """The approval of a recipe: one token per step."""
    not_after = NBF + len(record["steps"]) * 150 + 120
    signed: list[dict[str, Any]] = []
    for step in record["steps"]:
        digest = request.digest(step)
        signed.append(
            {
                "plan_id": step["plan_id"],
                "digest": digest,
                "token": request.token(harness.KEY_HEX, digest, NBF, not_after),
            }
        )
    return {
        "recipe_id": record["recipe_id"],
        "device": record["device"],
        "nbf": NBF,
        "exp": not_after,
        "steps": signed,
        "created_at": "2026-12-03T00:00:00+00:00",
        "approved_by": "owner",
    }


def _written(record: Mapping[str, Any], approval: Mapping[str, Any]) -> None:
    """Write the record of a recipe and its approval on disk."""
    store.write_json(store.recipe_path(str(record["recipe_id"])), dict(record))
    store.write_json(
        store.recipe_approval_path(str(record["recipe_id"])), dict(approval)
    )


def _run(
    record: Mapping[str, Any],
    approval: Mapping[str, Any],
    fake: Fake,
    clock: FakeClock,
    devices: dict[str, Any],
) -> dict[str, Any]:
    """Run one recipe with the fake sender and the fake clock."""
    _written(record, approval)
    return recipe_apply.apply_recipe(
        harness.DOMAIN,
        str(record["recipe_id"]),
        send=fake,
        devices=devices,
        clock=clock,
        sleep=clock.sleep,
        now=datetime.fromtimestamp(NBF, tz=timezone.utc),
    )


def _created_guid(sam: str = NEW_SAM) -> str:
    """The guid the lab gives the account it creates."""
    digest = hashlib.sha256(sam.encode("utf-8")).hexdigest()
    return "-".join(
        (digest[:8], digest[8:12], digest[12:16], digest[16:20], digest[20:32])
    )


def _records() -> list[dict[str, Any]]:
    """Every recipe record on the disk."""
    return [
        store.read_json(path)
        for path in sorted(store.recipes_state_dir().glob("*.json"))
        if not path.name.endswith(
            (".approval.json", ".pending.json", ".receipt.json", ".bind.json")
        )
    ]


def _bind_of(record: Mapping[str, Any], k_hex: str = harness.KEY_HEX) -> dict[str, Any]:
    """The bind file of a stage 1, as its approval writes it."""
    step = record["steps"][0]
    recipe_id = str(record["recipe_id"])
    device = str(record["device"])
    plan_id = str(step["plan_id"])
    txid = str(step["txid"])
    return {
        "recipe_id": recipe_id,
        "device": device,
        "plan_id": plan_id,
        "txid": txid,
        "approved_at": NBF,
        "mac": ad_recipe.bind_mac(
            k_hex, recipe_id, device, plan_id, txid, NBF, record["values"]
        ),
    }


def _write_bind(record: Mapping[str, Any], k_hex: str = harness.KEY_HEX) -> None:
    """Write the bind file of a stage 1 on the disk."""
    store.write_json(
        ad_recipe.bind_path(str(record["recipe_id"])), _bind_of(record, k_hex)
    )


# ---- the recipe file --------------------------------------------------------


def test_the_shipped_onboard_recipe_loads() -> None:
    """The onboarding recipe of the installer loads and says what it does."""
    recipe = recipes.load_recipe("ad-onboard-user")

    assert recipe["id"] == "ad-onboard-user"
    assert recipe["platform"] == "ad"
    assert recipe["version"] == 1
    assert recipe["tier"] == "newton"
    assert recipe["title"] == "Onboard a user"
    assert len(recipe["title"]) <= 80
    assert len(recipe["summary"]) <= 400


def test_the_shipped_onboard_recipe_names_its_params() -> None:
    """The onboarding recipe takes the account, the OU and five groups."""
    recipe = recipes.load_recipe("ad-onboard-user")

    params = recipe["params"]
    assert params["user"]["kind"] == "sam"
    assert params["ou"]["kind"] == "ou"
    for index in range(1, 6):
        group = params[f"group{index}"]
        assert group["kind"] == "group"
        assert group["optional"] is True
    assert params["user"]["optional"] is False
    assert params["ou"]["optional"] is False


def test_the_shipped_onboard_recipe_says_what_it_does() -> None:
    """The summary of the onboarding recipe says what the two approvals do."""
    summary = " ".join(recipes.load_recipe("ad-onboard-user")["summary"].split())

    assert "disabled" in summary
    assert "password" in summary
    assert "once" in summary
    assert "second approval" in summary
    assert "confirms" in summary


def test_the_shipped_onboard_recipe_creates_the_account_in_stage_one() -> None:
    """The account is created in stage 1 and the rest is stage 2."""
    recipe = recipes.load_recipe("ad-onboard-user")

    stages = {step["verb"]: step["stage"] for step in recipe["steps"]}

    assert stages["user-create"] == 1
    assert stages["enable"] == 2
    assert stages["member-add"] == 2


def test_the_shipped_onboard_recipe_resolves_its_two_stages() -> None:
    """The steps of stage 1 and of stage 2 are the steps of the file."""
    recipe = recipes.load_recipe("ad-onboard-user")
    values = {
        "user": "jsmith",
        "ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
        "group1": "engineering",
    }

    first = recipes.resolve_stage(recipe, 1, values, ("af9619ff-8b86-d011-b42d-00c04fc964ff",))
    second = recipes.resolve_stage(recipe, 2, values, ("af9619ff-8b86-d011-b42d-00c04fc964ff",))

    assert [step["verb"] for step in first] == ["user-create"]
    assert first[0]["names"] == ["jsmith"]
    assert first[0]["value"] == "af9619ff-8b86-d011-b42d-00c04fc964ff"
    assert [step["verb"] for step in second] == ["member-add", "enable"]
    assert second[0]["names"] == ["engineering", "jsmith"]
    assert second[1]["names"] == ["jsmith"]


def test_the_shipped_onboard_recipe_keeps_the_order_of_the_file() -> None:
    """The groups of stage 2 come in the order of the file, then the enable."""
    recipe = recipes.load_recipe("ad-onboard-user")
    values = {
        "user": "jsmith",
        "ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
        "group2": "sales",
        "group1": "engineering",
    }

    second = recipes.resolve_stage(
        recipe, 2, values, ("af9619ff-8b86-d011-b42d-00c04fc964ff",)
    )

    assert [step["names"] for step in second] == [
        ["engineering", "jsmith"],
        ["sales", "jsmith"],
        ["jsmith"],
    ]


# ---- the stage rules of the file --------------------------------------------


#: A recipe of the tests with a stage 2 step and no stage 1 step.
STAGE_TWO_ONLY = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe changes."

[[steps]]
kind = "ad"
verb = "enable"
names = ["user"]
stage = 2
"""


def _recipe_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The recipes directory of a test, with the manifest moved to it."""
    root = tmp_path / "profiles"
    (root / "openwrt").mkdir(parents=True, exist_ok=True)
    manifest = root / "openwrt" / "manifest.toml"
    manifest.write_text("", encoding="utf-8")
    monkeypatch.setenv("NEWTON_MANIFEST", str(manifest))
    directory = root / "ad" / "recipes"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _write_recipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    """One recipe file of a test."""
    directory = _recipe_dir(tmp_path, monkeypatch)
    (directory / "test-recipe.toml").write_text(text, encoding="utf-8")


def test_a_recipe_with_a_stage_two_step_and_no_stage_one_step_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe that holds stage 2 holds stage 1 too."""
    _write_recipe(tmp_path, monkeypatch, STAGE_TWO_ONLY)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "stage 2" in message
    assert "stage 1" in message


def test_a_recipe_that_creates_a_user_in_stage_two_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The account is created in stage 1: a user-create is no stage 2 step."""
    text = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe creates."

[params.ou]
kind = "ou"
help = "The OU the account is created in."

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]

[[steps]]
kind = "ad"
verb = "user-create"
names = ["user"]
value = "ou"
stage = 2
"""
    _write_recipe(tmp_path, monkeypatch, text)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "user-create" in message
    assert "stage 2" in message


def test_a_recipe_with_a_stage_one_step_after_a_stage_two_step_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The steps of stage 1 come first in the file."""
    text = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe changes."

[[steps]]
kind = "ad"
verb = "enable"
names = ["user"]
stage = 2

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]
"""
    _write_recipe(tmp_path, monkeypatch, text)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "the step 1" in message
    assert "stage 1" in message
    assert "stage 2" in message


def test_a_recipe_with_a_verb_that_stage_two_does_not_hold_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stage 2 holds a member-add and an enable, and nothing else."""
    text = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe changes."

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]
stage = 2
"""
    _write_recipe(tmp_path, monkeypatch, text)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "the step 1" in message
    assert "disable" in message
    assert "stage 2" in message


def test_a_recipe_with_an_unknown_verb_in_stage_two_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verb that is no recipe verb is refused, stage 2 or not."""
    text = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe changes."

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]

[[steps]]
kind = "ad"
verb = "uac-clear"
names = ["user"]
stage = 2
"""
    _write_recipe(tmp_path, monkeypatch, text)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "uac-clear" in message
    assert "the step 1" in message


def test_a_step_with_a_stage_that_is_not_a_stage_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step carries the stage 1 or the stage 2, and nothing else."""
    text = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe changes."

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]
stage = 3
"""
    _write_recipe(tmp_path, monkeypatch, text)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "stage" in message
    assert "1, 2" in message


# ---- the planning of stage 1 -----------------------------------------------


def test_the_plan_of_the_onboarding_recipe_holds_only_the_user_create() -> None:
    """Stage 1 is the account: the groups and the enable are stage 2."""
    lab = _lab()

    result = _plan(lab, _values(group1="engineering"))

    assert result["result"] == "ok"
    assert result["recipe"] == "ad-onboard-user"
    assert [step["verb"] for step in result["steps"]] == ["user-create"]
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    assert [step["verb"] for step in record["steps"]] == ["user-create"]
    assert record["stage"] == 1
    assert record["stages"] == 2
    assert result["stage"] == 1
    assert result["stages"] == 2


def test_the_plan_of_the_onboarding_recipe_names_the_second_stage() -> None:
    """The answer says that stage 2 is planned after stage 1 confirms."""
    lab = _lab()

    result = _plan(lab, _values(group1="engineering"))

    note = " ".join(str(result["note"]).split())
    assert "Stage 2" in note
    assert "confirms" in note


def test_the_record_of_the_onboarding_recipe_holds_the_password() -> None:
    """The password of the new account is planned into the record.

    The record is signed by the digest of the step, and the digest holds
    the hash of the password of the account; the owner approves the
    password the account gets.
    """
    lab = _lab()

    result = _plan(lab, _values())

    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    step = record["steps"][0]
    assert isinstance(step.get("secret"), str)
    assert len(step["secret"]) == 24
    assert step["digest"] == request.digest(step)


def test_a_group_named_twice_is_refused_and_nothing_is_written() -> None:
    """The same group twice is refused before the account is planned.

    The refusal names the params and never the value: a name of the
    directory is data that never reaches a message.
    """
    lab = _lab()

    with pytest.raises(WriteError) as caught:
        _plan(lab, _values(group1="engineering", group2="engineering"))

    message = str(caught.value)
    assert "the same group is named twice" in message
    assert "group1" in message
    assert "group2" in message
    assert "engineering" not in message
    assert _records() == []


def test_a_group_named_twice_in_another_spelling_is_refused() -> None:
    """The same group with two spellings is refused before the account is
    planned.

    The directory compares names without their case, so the read of the
    two params answers one group: the refusal names the params and never
    the value.
    """
    lab = _lab()

    with pytest.raises(WriteError) as caught:
        _plan(lab, _values(group1="Sales", group2="sales"))

    message = str(caught.value)
    assert "the same group is named twice" in message
    assert "group1" in message
    assert "group2" in message
    assert "sales" not in message
    assert _records() == []


def test_a_privileged_group_is_refused_before_the_record_is_written() -> None:
    """A privileged group is never a group of the onboarding."""
    lab = _lab()
    lab.helpers["win-dc1"].objects[GROUPS["engineering"][0]]["privileged"] = True

    with pytest.raises(WriteError) as caught:
        _plan(lab, _values(group1="engineering"))

    assert "privileged" in str(caught.value)
    assert _records() == []


def test_a_group_that_is_not_there_is_refused_before_the_record_is_written() -> None:
    """A group the domain does not hold stops the planning."""
    lab = _lab()

    with pytest.raises(WriteError) as caught:
        _plan(lab, _values(group1="nosuchgroup"))

    assert "nosuchgroup" not in str(caught.value)
    assert _records() == []


def test_a_name_that_is_not_a_group_is_refused() -> None:
    """A group param that names an account is refused."""
    lab = _lab()
    lab.helpers["win-dc1"].add(
        "339619ff-8b86-d011-b42d-00c04fc964ff",
        "S-1-5-21-1-2-3-1111",
        "notagroup",
    )

    with pytest.raises(WriteError) as caught:
        _plan(lab, _values(group1="notagroup"))

    assert "notagroup" not in str(caught.value)
    assert _records() == []


def test_the_offboard_recipe_is_planned_as_it_was() -> None:
    """A recipe that is not two-stage is planned whole, as before."""
    lab = _lab()
    lab.add_user(uac=4260352, parent=harness.DOMAIN_GUID)
    for guid, _sid in GROUPS.values():
        lab.helpers["win-dc1"].objects[guid]["members"] = [harness.SEED_GUID]

    result = ad_recipe.plan_recipe(
        harness.DOMAIN,
        "ad-offboard-user",
        {"user": "seed-asrep", "disabled_ou": OU_GUID, "group1": "engineering"},
        send=lab.send,
        devices=_devices(lab),
    )

    assert [step["verb"] for step in result["steps"]] == [
        "disable",
        "member-remove",
        "move",
    ]
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    assert "stage" not in record
    assert "stages" not in record


# ---- the run of stage 1 -----------------------------------------------------


def _run_stage_one(
    lab: harness.Lab, values: dict[str, str] | None = None
) -> tuple[dict[str, Any], Fake, dict[str, Any]]:
    """Plan stage 1, approve it and run it: the answer, the fake and the
    devices."""
    result = _plan(lab, values if values is not None else _values())
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    approval = _approval(record)
    fake = Fake(lab)
    clock = FakeClock()
    devices = _devices(lab)
    answer = _run(record, approval, fake, clock, devices)
    return answer, fake, devices


def test_the_run_of_stage_one_sends_the_password_to_the_domain_controller() -> None:
    """The password of the new account goes out with the apply."""
    lab = _lab()

    answer, fake, _devices_ = _run_stage_one(lab)

    assert answer["outcome"] == "confirmed"
    applies = fake.requests("apply")
    assert len(applies) == 1
    assert isinstance(applies[0].get("secret"), str)
    assert len(applies[0]["secret"]) == 24


def test_the_record_of_stage_one_holds_no_password_after_the_send() -> None:
    """The password leaves the record the moment the apply goes out."""
    lab = _lab()

    result = _plan(lab, _values())
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    new_pw = record["steps"][0]["secret"]
    fake = Fake(lab)
    _run(record, _approval(record), fake, FakeClock(), _devices(lab))

    kept = store.read_json(store.recipe_path(str(result["recipe_id"])))
    assert "secret" not in kept["steps"][0]
    assert new_pw not in json.dumps(kept)


def test_no_file_of_the_run_holds_the_password() -> None:
    """The password is in no receipt, no answer and no file of the run."""
    lab = _lab()

    result = _plan(lab, _values())
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    new_pw = record["steps"][0]["secret"]
    fake = Fake(lab)
    answer = _run(record, _approval(record), fake, FakeClock(), _devices(lab))

    assert new_pw not in json.dumps(answer, default=str)
    for path in store.state_dir().rglob("*"):
        if path.is_file():
            assert new_pw.encode("utf-8") not in path.read_bytes(), path


def test_the_run_of_stage_one_plans_the_second_stage() -> None:
    """A confirmed stage 1 plans stage 2 and names it in the answer."""
    lab = _lab()

    answer, _fake, _devices_ = _run_stage_one(lab, _values(group1="engineering"))

    assert answer["outcome"] == "confirmed"
    next_stage = answer["next_stage"]
    assert next_stage["result"] == "ok"
    assert next_stage["stage"] == 2
    assert next_stage["stages"] == 2
    assert next_stage["parent"] == answer["recipe_id"]
    assert next_stage["approve"] == (
        "sudo -u newton /usr/local/bin/newton-approve ad-recipe "
        + str(next_stage["recipe_id"])
    )


def test_the_record_of_stage_two_holds_the_groups_and_the_enable() -> None:
    """Stage 2 is a record of its own: the groups, then the enable."""
    lab = _lab()

    answer, _fake, _devices_ = _run_stage_one(
        lab, _values(group1="engineering", group2="sales")
    )

    child = store.read_json(store.recipe_path(str(answer["next_stage"]["recipe_id"])))
    assert [step["verb"] for step in child["steps"]] == ["member-add", "member-add", "enable"]
    assert child["stage"] == 2
    assert child["stages"] == 2
    assert child["parent"] == answer["recipe_id"]
    assert child["values"]["user"] == NEW_SAM


def test_the_steps_of_stage_two_target_the_account_stage_one_created() -> None:
    """Every step of stage 2 aims at the account of stage 1."""
    lab = _lab()

    answer, _fake, _devices_ = _run_stage_one(lab, _values(group1="engineering"))

    child = store.read_json(store.recipe_path(str(answer["next_stage"]["recipe_id"])))
    guid = _created_guid()
    assert child["account"]["guid"] == guid
    for step in child["steps"]:
        target = step["target"]
        if step["verb"] == "member-add":
            assert target["member_guid"] == guid
            assert target["member_sam"] == NEW_SAM
        else:
            assert target["guid"] == guid
            assert target["sam"] == NEW_SAM


def test_the_enable_of_stage_two_starts_from_the_disabled_account() -> None:
    """The enable of stage 2 reads the account as stage 1 left it."""
    lab = _lab()

    answer, _fake, _devices_ = _run_stage_one(lab)

    child = store.read_json(store.recipe_path(str(answer["next_stage"]["recipe_id"])))
    enable = child["steps"][-1]
    assert enable["verb"] == "enable"
    assert enable["before"]["uac"] == 514


def test_a_stage_one_that_is_not_confirmed_plans_no_stage_two() -> None:
    """A stage 1 that stops plans no stage 2."""
    lab = _lab()

    result = _plan(lab, _values())
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    fake = Fake(lab)

    def refuse(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "apply":
            return {"v": 1, "code": "conflict", "live": {"object": "absent"}}
        return None

    fake.answer = refuse
    answer = _run(record, _approval(record), fake, FakeClock(), _devices(lab))

    assert answer["outcome"] != "confirmed"
    assert "next_stage" not in answer


def test_the_outcome_of_stage_one_does_not_change_when_stage_two_fails() -> None:
    """A stage 2 that cannot be planned leaves stage 1 confirmed.

    The account stays disabled and the answer says how to plan stage 2
    again.
    """
    lab = _lab()

    result = _plan(lab, _values())
    record = store.read_json(store.recipe_path(str(result["recipe_id"])))
    fake = Fake(lab)

    def refuse(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "status":
            return {"v": 1, "code": "ok", "state": "armed"}
        return None

    fake.answer = refuse
    answer = _run(record, _approval(record), fake, FakeClock(), _devices(lab))

    assert answer["outcome"] == "confirmed"
    next_stage = answer["next_stage"]
    assert next_stage["result"] == "error"
    assert "stage 2" in next_stage["message"]
    assert "disabled" in next_stage["message"]
    assert "after=" in next_stage["message"]
    assert next_stage["error"]


# ---- the planning of stage 2 -----------------------------------------------


def _confirmed_parent(lab: harness.Lab, values: dict[str, str] | None = None) -> str:
    """A stage 1 that ran and confirmed: the id of its record."""
    answer, _fake, _devices_ = _run_stage_one(lab, values)
    assert answer["outcome"] == "confirmed"
    return str(answer["recipe_id"])


def test_stage_two_is_refused_when_the_parent_is_not_confirmed() -> None:
    """Stage 2 is planned after the parent confirmed."""
    lab = _lab()
    result = _plan(lab, _values())
    parent_id = str(result["recipe_id"])

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(
            parent_id, send=lab.send, devices=_devices(lab)
        )

    assert "confirmed" in str(caught.value)
    assert _records() == [store.read_json(store.recipe_path(parent_id))]


def test_stage_two_is_refused_when_the_domain_controller_holds_no_confirmed_step() -> None:
    """The domain controller must hold the account of stage 1 confirmed."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    lab.helpers["win-dc1"].records.clear()

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(
            parent_id, send=lab.send, devices=_devices(lab)
        )

    assert "confirmed" in str(caught.value)


def test_stage_two_is_refused_when_the_domain_controller_does_not_answer() -> None:
    """A controller that did not answer is not one that did not confirm.

    The answer says that nothing was planned, and it never repeats the
    error of the transport.
    """
    lab = _lab()
    parent_id = _confirmed_parent(lab)

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "status":
            raise transport.TransportError("unavailable", "the session failed")
        return lab.send(target, body)

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(parent_id, send=broken, devices=_devices(lab))

    message = str(caught.value)
    assert "did not answer" in message
    assert "nothing was planned" in message
    assert "plan stage 2 again" in message
    assert "the session failed" not in message


def test_stage_two_is_refused_when_the_domain_controller_holds_it_armed() -> None:
    """A controller that holds the step armed did not confirm it."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)

    def armed(target: Any, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "status":
            return {"v": 1, "code": "ok", "state": "armed"}
        return lab.send(target, body)

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(parent_id, send=armed, devices=_devices(lab))

    message = str(caught.value)
    assert "does not hold the account of stage 1 confirmed" in message
    assert "did not answer" not in message


def test_stage_two_is_refused_when_the_account_is_not_disabled() -> None:
    """The account must be as stage 1 left it: disabled."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    created = lab.helpers["win-dc1"].objects[_created_guid()]
    created["uac"] = 512

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(
            parent_id, send=lab.send, devices=_devices(lab)
        )

    assert str(caught.value) == "the new account is not as stage 1 left it"


def test_stage_two_is_refused_when_the_steps_target_two_accounts() -> None:
    """Every step of stage 2 aims at the same account."""
    lab = _lab()
    parent_id = _confirmed_parent(lab, _values(group1="engineering"))
    other = "449619ff-8b86-d011-b42d-00c04fc964ff"

    def answer(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "read" and body.get("verb") == "member-add":
            given = lab.send(lab.devices[name], body)
            ids = dict(given.get("ids") or {})
            ids["member_guid"] = other
            return {**given, "ids": ids}
        return None

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(
            parent_id, send=answer, devices=_devices(lab)
        )

    assert "account" in str(caught.value)


def test_stage_two_is_refused_when_two_groups_are_one_group() -> None:
    """Two params that name one group are refused before the child is
    written.

    The directory compares names without their case, so two names may be
    one group: the id of the group is what tells them apart, and the id
    of the two of them is one.
    """
    lab = _lab()
    parent_id = _confirmed_parent(
        lab, _values(group1="engineering", group2="sales")
    )
    one_guid, one_sid = GROUPS["engineering"]

    def answer(target: Any, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "read" and body.get("verb") == "member-add":
            # The controller answers one group for the two reads.
            given = lab.send(target, body)
            ids = dict(given.get("ids") or {})
            ids["group_guid"] = one_guid
            ids["group_sid"] = one_sid
            ids["group_sam"] = "engineering"
            return {**given, "ids": ids}
        return lab.send(target, body)

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(parent_id, send=answer, devices=_devices(lab))

    message = str(caught.value)
    assert "the same group is named twice" in message
    assert "group1" in message
    assert "group2" in message
    assert len(_records()) == 2


def test_stage_two_is_refused_when_a_child_is_alive() -> None:
    """One stage 2 at a time: a live child is never replaced."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))
    child_id = str(child["recipe_id"])
    store.write_json(
        store.recipe_approval_path(child_id), {"recipe_id": child_id, "steps": []}
    )

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))

    assert "stage 2" in str(caught.value)
    assert store.recipe_path(child_id).exists()
    assert store.recipe_approval_path(child_id).exists()


def test_a_child_that_is_only_planned_is_replaced() -> None:
    """A child that was never approved is planned again."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))
    child_id = str(child["recipe_id"])
    store.write_json(
        store.recipe_approval_path(child_id), {"recipe_id": child_id, "steps": []}
    )
    store.recipe_approval_path(child_id).unlink()

    again = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))

    assert again["recipe_id"] != child_id
    assert not store.recipe_path(child_id).exists()
    assert not store.recipe_approval_path(child_id).exists()
    assert store.recipe_path(str(again["recipe_id"])).exists()


def test_a_re_plan_refuses_a_child_whose_lock_is_held() -> None:
    """A child that is being approved or that runs is never replaced.

    The approval of a child and the run of it hold the lock of that
    child: a re-plan that finds the lock held refuses, and none of the
    files of the old child is deleted.
    """
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))
    child_id = str(child["recipe_id"])
    lock = recipe_apply._take_lock(child_id)
    try:
        with pytest.raises(WriteError) as caught:
            ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))
    finally:
        os.close(lock)

    assert str(caught.value) == ad_recipe.CHILD_ALIVE
    # Nothing of the old child is deleted, and the child that was just
    # written stays.
    assert store.recipe_path(child_id).exists()
    assert not store.recipe_approval_path(child_id).exists()
    assert len(_records()) == 3


def test_the_lock_of_a_replaced_child_is_released() -> None:
    """The lock of a child that was replaced is given back.

    The replace takes the lock of the old child and gives it back when
    it is done: the lock of that child can be taken again.
    """
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))
    child_id = str(child["recipe_id"])

    ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))

    lock = recipe_apply._take_lock(child_id)
    os.close(lock)


def test_a_re_plan_that_fails_keeps_the_child_that_was_planned() -> None:
    """A re-plan that fails leaves the child that was planned in place.

    The child that was planned is deleted only when the new one is
    written: a re-plan that fails leaves the owner with the child it had.
    """
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))
    child_id = str(child["recipe_id"])

    def broken(target: Any, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "read" and body.get("verb") == "enable":
            # The read of the account of stage 1 fails.
            return {"v": 1, "code": "error"}
        return lab.send(target, body)

    with pytest.raises(WriteError):
        ad_recipe.plan_stage_two(parent_id, send=broken, devices=_devices(lab))

    assert store.recipe_path(child_id).exists()
    assert not store.recipe_approval_path(child_id).exists()
    # The parent and the child that was planned: no new child was written.
    assert len(_records()) == 2


def test_the_plan_of_stage_two_names_the_approval_of_the_child() -> None:
    """The answer of stage 2 names the command that approves it."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)

    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))

    assert child["result"] == "ok"
    assert child["stage"] == 2
    assert child["parent"] == parent_id
    assert child["approve"] == (
        "sudo -u newton /usr/local/bin/newton-approve ad-recipe "
        + str(child["recipe_id"])
    )
    assert [step["verb"] for step in child["steps"]] == ["enable"]


# ---- the status and the abort ----------------------------------------------


def test_the_status_of_stage_one_names_the_next_stage() -> None:
    """The status of stage 1 names the stage 2 and where it stands."""
    lab = _lab()
    answer, _fake, devices = _run_stage_one(lab, _values(group1="engineering"))
    parent_id = str(answer["recipe_id"])
    child_id = str(answer["next_stage"]["recipe_id"])

    status = recipe_apply.recipe_status(
        harness.DOMAIN, parent_id, send=lab.send, devices=devices
    )

    assert status["stage"] == 1
    assert status["stages"] == 2
    assert status["next_stage"]["recipe_id"] == child_id
    assert status["next_stage"]["phase"] == "planned"


def test_the_status_of_a_recipe_of_one_stage_names_no_stage() -> None:
    """A recipe of one stage holds no stage at all."""
    lab = _lab()
    lab.add_user(uac=4260352, parent=harness.DOMAIN_GUID)
    for guid, _sid in GROUPS.values():
        lab.helpers["win-dc1"].objects[guid]["members"] = [harness.SEED_GUID]
    result = ad_recipe.plan_recipe(
        harness.DOMAIN,
        "ad-offboard-user",
        {"user": "seed-asrep", "disabled_ou": OU_GUID, "group1": "engineering"},
        send=lab.send,
        devices=_devices(lab),
    )

    status = recipe_apply.recipe_status(
        harness.DOMAIN,
        str(result["recipe_id"]),
        send=lab.send,
        devices=_devices(lab),
    )

    assert "stage" not in status
    assert "next_stage" not in status


def test_the_abort_of_a_confirmed_stage_one_names_the_owner_action() -> None:
    """The abort of a confirmed stage 1 is refused: the owner deletes the
    account."""
    lab = _lab()
    answer, _fake, devices = _run_stage_one(lab)
    parent_id = str(answer["recipe_id"])

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, parent_id, send=lab.send, devices=devices
    )

    assert result["result"] == "error"
    assert result["outcome"] == "confirmed"
    reverse = result["reverse"]
    assert len(reverse) == 1
    assert reverse[0]["verb"] == "user-create"
    assert "the owner runs" in reverse[0]["reverse"]


def test_the_abort_of_stage_two_puts_its_own_steps_back_in_reverse() -> None:
    """The abort of the stage 2 puts the enable back, then the groups.

    The account of stage 1 stays: the stage 2 never touches it.
    """
    lab = _lab()
    answer, fake, devices = _run_stage_one(lab, _values(group1="engineering"))
    child_id = str(answer["next_stage"]["recipe_id"])
    child = store.read_json(store.recipe_path(child_id))

    def broken(name: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if body.get("mode") == "confirm" or (
            body.get("mode") == "abort" and running["in_the_run"]
        ):
            # The run stops before its confirms, and its own undo fails:
            # the steps stay armed at the domain controller.
            return {"v": 1, "code": "error"}
        return None

    running = {"in_the_run": True}
    fake.answer = broken
    _run(child, _approval(child), fake, FakeClock(), devices)
    running["in_the_run"] = False
    fake.sent.clear()

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, child_id, send=fake, devices=devices
    )

    assert result["outcome"] == "aborted"
    aborts = [body for _name, body in fake.sent if body["mode"] == "abort"]
    assert [body["txid"] for body in aborts] == [
        child["steps"][-1]["txid"],
        child["steps"][0]["txid"],
    ]
    # the account of stage 1 is still there, and still disabled
    created = lab.helpers["win-dc1"].objects[_created_guid()]
    assert created["uac"] == 514


# ---- the password of a stage 1 that never ran --------------------------------


def _password_of(recipe_id: str) -> str:
    """The password the record of a stage 1 holds."""
    record = store.read_json(store.recipe_path(recipe_id))
    step_secret = record["steps"][0]["secret"]
    assert isinstance(step_secret, str)
    return step_secret


def _no_password_on_the_disk(new_pw: str) -> None:
    """The password is in no file of the state directory."""
    for path in store.state_dir().rglob("*"):
        if path.is_file():
            assert new_pw.encode("utf-8") not in path.read_bytes(), path


def test_the_abort_of_an_approved_stage_one_leaves_no_password() -> None:
    """The password of a stage 1 that never ran leaves the record.

    The account was never created, so the password is of no use to anyone
    but the owner, and it does not stay on the disk.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    new_pw = _password_of(recipe_id)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))

    outcome = recipe_apply.abort_recipe(
        harness.DOMAIN, recipe_id, send=lab.send, devices=_devices(lab)
    )

    assert outcome["outcome"] == "aborted"
    kept = store.read_json(store.recipe_path(recipe_id))
    assert "secret" not in kept["steps"][0]
    _no_password_on_the_disk(new_pw)


def test_the_recovery_of_an_interrupted_stage_one_leaves_no_password() -> None:
    """An interrupted stage 1 leaves no password on the disk either.

    The recovery shares the abort of a recipe, and it drops the password
    of the new account the same way.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    new_pw = _password_of(recipe_id)
    store.write_json(
        store.recipe_pending_path(recipe_id),
        {
            "v": 1,
            "recipe_id": recipe_id,
            "started_at": "2026-12-03T00:00:00+00:00",
            "steps": [],
        },
    )

    recovered = recipe_apply.recover_interrupted_recipes(
        send=lab.send, devices=_devices(lab)
    )

    assert recovered[0]["result"] == "ok"
    kept = store.read_json(store.recipe_path(recipe_id))
    assert "secret" not in kept["steps"][0]
    _no_password_on_the_disk(new_pw)


def test_a_stage_one_refused_before_its_send_keeps_the_password() -> None:
    """A run that sent nothing keeps the password of the new account.

    The owner may still apply the stage 1, so the password stays in the
    record until the apply goes out.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    new_pw = _password_of(recipe_id)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))

    with pytest.raises(WriteError):
        recipe_apply.apply_recipe(
            "other-dc", recipe_id, send=lab.send, devices=_devices(lab)
        )

    kept = store.read_json(store.recipe_path(recipe_id))
    assert kept["steps"][0]["secret"] == new_pw


def _refuse_the_record(recipe_id: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The record of the recipe cannot be written on the disk.

    The state directory may be full or read-only: the write of the record
    of the recipe fails, and every other file of the state directory is
    written as usual.
    """
    written = store.write_json

    def refuse(path: Path, value: Any) -> None:
        if Path(path) == store.recipe_path(recipe_id):
            raise OSError("no space left on device")
        written(path, value)

    monkeypatch.setattr(store, "write_json", refuse)


def test_the_abort_that_cannot_rewrite_the_record_says_the_password_stays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A record that cannot be rewritten says that the password stays.

    The password never left this host and it is still on the disk: the
    answer of the abort says so, and it names the state directory.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    new_pw = _password_of(recipe_id)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))
    _refuse_the_record(recipe_id, monkeypatch)

    outcome = recipe_apply.abort_recipe(
        harness.DOMAIN, recipe_id, send=lab.send, devices=_devices(lab)
    )

    assert isinstance(outcome.get("secret_error"), str)
    assert "password" in str(outcome["secret_error"])
    kept = store.read_json(store.recipe_path(recipe_id))
    assert kept["steps"][0]["secret"] == new_pw


def test_the_abort_that_fails_after_the_drop_leaves_no_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The abort drops the password before it deletes the approval.

    A failure right after the drop leaves no password on the disk, and
    the approval of the recipe is still there: the password of the new
    account never stays on the disk with no approval of it.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    new_pw = _password_of(recipe_id)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(store.read_json(store.recipe_path(recipe_id))))

    def refuse(recipe_id: str) -> str | None:
        raise OSError("the disk is full")

    monkeypatch.setattr(recipe_apply, "_delete_approval", refuse)

    with pytest.raises(OSError):
        recipe_apply.abort_recipe(
            harness.DOMAIN, recipe_id, send=lab.send, devices=_devices(lab)
        )

    _no_password_on_the_disk(new_pw)
    assert store.recipe_approval_path(recipe_id).exists()


def test_the_recovery_that_cannot_rewrite_the_record_says_the_password_stays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The recovery says the same when it cannot rewrite the record.

    The recovery shares the abort of a recipe, and it carries the answer
    of the abort: the owner is told that the password is still stored.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    new_pw = _password_of(recipe_id)
    store.write_json(
        store.recipe_pending_path(recipe_id),
        {
            "v": 1,
            "recipe_id": recipe_id,
            "started_at": "2026-12-03T00:00:00+00:00",
            "steps": [],
        },
    )
    _refuse_the_record(recipe_id, monkeypatch)

    recovered = recipe_apply.recover_interrupted_recipes(
        send=lab.send, devices=_devices(lab)
    )

    assert isinstance(recovered[0].get("secret_error"), str)
    kept = store.read_json(store.recipe_path(recipe_id))
    assert kept["steps"][0]["secret"] == new_pw


# ---- the bind file of a stage 1 (1.6.3) ---------------------------------------


def test_a_finished_run_leaves_the_bind_file_of_its_stage_one() -> None:
    """The bind file is not a token: a finished run never deletes it.

    The file proves a past approval of the owner: the stage 2 of the
    recipe is checked against it long after the run of stage 1 is over.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _write_bind(record)
    fake = Fake(lab)

    answer = _run(record, _approval(record), fake, FakeClock(), _devices(lab))

    assert answer["outcome"] == "confirmed"
    assert ad_recipe.bind_path(recipe_id).exists()


def test_the_abort_of_a_stage_one_leaves_the_bind_file() -> None:
    """The abort of a stage 1 never deletes the bind file."""
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _write_bind(record)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))

    outcome = recipe_apply.abort_recipe(
        harness.DOMAIN, recipe_id, send=lab.send, devices=_devices(lab)
    )

    assert outcome["outcome"] == "aborted"
    assert ad_recipe.bind_path(recipe_id).exists()


def test_the_recovery_of_a_stage_one_leaves_the_bind_file() -> None:
    """The start-up recovery never deletes the bind file."""
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _write_bind(record)
    store.write_json(
        store.recipe_pending_path(recipe_id),
        {
            "v": 1,
            "recipe_id": recipe_id,
            "started_at": "2026-12-03T00:00:00+00:00",
            "steps": [],
        },
    )

    recovered = recipe_apply.recover_interrupted_recipes(
        send=lab.send, devices=_devices(lab)
    )

    assert recovered[0]["result"] == "ok"
    assert ad_recipe.bind_path(recipe_id).exists()


# ---- the password that left the record keeps the digest (1.6.3) ---------------


def _interrupted_stage_one(lab: harness.Lab) -> tuple[str, str]:
    """A stage 1 that sent its apply and was cut off.

    The record holds the hash of the password and not the password, and
    the approval of the owner is still on the disk: this is the state a
    crash right after the send leaves.
    """
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    step = record["steps"][0]
    new_pw = str(step["secret"])
    step["secret_sha256"] = hashlib.sha256(new_pw.encode("ascii")).hexdigest()
    del step["secret"]
    store.write_json(store.recipe_path(recipe_id), record)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))
    store.write_json(
        store.recipe_pending_path(recipe_id),
        {
            "v": 1,
            "recipe_id": recipe_id,
            "started_at": "2026-12-03T00:00:00+00:00",
            "steps": [],
        },
    )
    return recipe_id, new_pw


def test_the_digest_of_a_step_survives_the_drop_of_its_password() -> None:
    """The digest of the step is the digest the owner approved.

    The password of the new account leaves the record the moment its
    apply goes out, and the record keeps the hash of it: the canonical
    bytes of the step hold that hash, so the digest of the step does not
    move.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    approved = request.digest(record["steps"][0])
    new_pw = str(record["steps"][0]["secret"])

    assert recipe_apply._drop_the_password(record, recipe_id, "failed") is None

    step = record["steps"][0]
    assert "secret" not in step
    assert step["secret_sha256"] == hashlib.sha256(
        new_pw.encode("ascii")
    ).hexdigest()
    assert step["digest"] == approved
    assert request.digest(step) == approved


def test_the_status_of_a_stage_one_whose_password_was_dropped_answers() -> None:
    """The status of an interrupted stage 1 answers.

    The approval of the owner is still on the disk and the record holds
    the hash of the password, the step is the one the owner approved, so
    the status answers instead of refusing the record.
    """
    lab = _lab()
    recipe_id, _new_pw = _interrupted_stage_one(lab)

    status = recipe_apply.recipe_status(
        harness.DOMAIN, recipe_id, send=lab.send, devices=_devices(lab)
    )

    assert status["result"] == "ok"
    assert status["phase"] == "interrupted"


def test_the_abort_of_a_stage_one_whose_password_was_dropped_aborts() -> None:
    """The abort of an interrupted stage 1 aborts it.

    The tokens of the approval leave the disk and the marker of the run
    goes with them: the recipe is never stuck.
    """
    lab = _lab()
    recipe_id, _new_pw = _interrupted_stage_one(lab)

    result = recipe_apply.abort_recipe(
        harness.DOMAIN, recipe_id, send=lab.send, devices=_devices(lab)
    )

    assert result["outcome"] == "aborted"
    assert not store.recipe_approval_path(recipe_id).exists()
    assert not store.recipe_pending_path(recipe_id).exists()


def test_the_recovery_of_a_stage_one_whose_password_was_dropped_aborts() -> None:
    """The start-up recovery aborts an interrupted stage 1."""
    lab = _lab()
    recipe_id, _new_pw = _interrupted_stage_one(lab)

    recovered = recipe_apply.recover_interrupted_recipes(
        send=lab.send, devices=_devices(lab)
    )

    assert recovered[0]["result"] == "ok"
    assert recovered[0]["outcome"] == "aborted"
    assert not store.recipe_approval_path(recipe_id).exists()
    assert not store.recipe_pending_path(recipe_id).exists()


def test_the_password_of_a_stage_one_that_was_dropped_is_in_no_file() -> None:
    """The password of the new account is in no file once it is dropped."""
    lab = _lab()
    _recipe_id, new_pw = _interrupted_stage_one(lab)

    _no_password_on_the_disk(new_pw)


def test_a_step_whose_password_was_dropped_is_never_sent() -> None:
    """A record that holds the hash of a password and not the password is
    refused before anything goes out.

    The request of the step would carry no password at all, and the
    domain controller would create an account with none.
    """
    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    step = record["steps"][0]
    step["secret_sha256"] = hashlib.sha256(
        str(step["secret"]).encode("ascii")
    ).hexdigest()
    del step["secret"]
    store.write_json(store.recipe_path(recipe_id), record)
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError) as caught:
        recipe_apply.apply_recipe(
            harness.DOMAIN,
            recipe_id,
            send=fake,
            devices=_devices(lab),
            clock=clock,
            sleep=clock.sleep,
            now=datetime.fromtimestamp(NBF, tz=timezone.utc),
        )

    assert "the password of the new account is no longer in the record" in str(
        caught.value
    )
    assert fake.requests("apply") == []


def test_a_request_that_carries_the_hash_of_a_password_is_never_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The body of a request never carries the hash of a password.

    The hash stays in the record of the recipe: the helper is given the
    password itself or nothing at all.
    """
    from newton_mcp.ad.write import apply as ad_apply

    lab = _lab()
    result = _plan(lab, _values())
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    store.write_json(store.recipe_approval_path(recipe_id), _approval(record))
    built = ad_apply._request_of

    def with_the_hash(plan: Mapping[str, Any], approval: Mapping[str, Any]) -> dict[str, Any]:
        payload = built(plan, approval)
        payload["secret_sha256"] = "a" * 64
        return payload

    monkeypatch.setattr(ad_apply, "_request_of", with_the_hash)
    fake = Fake(lab)
    clock = FakeClock()

    with pytest.raises(WriteError):
        recipe_apply.apply_recipe(
            harness.DOMAIN,
            recipe_id,
            send=fake,
            devices=_devices(lab),
            clock=clock,
            sleep=clock.sleep,
            now=datetime.fromtimestamp(NBF, tz=timezone.utc),
        )

    assert fake.requests("apply") == []


# ---- the stage 2 reads the account of the step of stage 1 (1.6.3) -----------


@pytest.mark.parametrize("rewritten", ["values", "step"])
def test_stage_two_is_refused_when_the_account_of_the_parent_was_rewritten(
    rewritten: str,
) -> None:
    """The account of stage 2 is the account the step of stage 1 created.

    The record of the parent is a file the agent may write: the account
    of stage 2 is the account of the step that creates it, and it must
    be the account of the values of the parent.
    """
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    path = store.recipe_path(parent_id)
    parent = store.read_json(path)
    if rewritten == "values":
        parent["values"]["user"] = "otheruser"
    else:
        parent["steps"][0]["target"]["sam"] = "otheruser"
    store.write_json(path, parent)

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))

    assert str(caught.value) == ad_recipe.PARENT_INVALID


# ---- a file under the recipes that names no recipe (1.6.3) --------------------


def _planted_files(parent_id: str) -> None:
    """Two files under the recipes that name no record of a recipe.

    One of them has a name that is not the name of a record, and the
    other one has a name that is one but holds a record of another id.
    """
    store.write_json(
        store.recipes_state_dir() / "!planted.json",
        {"parent": parent_id, "recipe_id": "x"},
    )
    store.write_json(
        store.recipes_state_dir() / f"{'0' * 32}.json",
        {"parent": parent_id, "recipe_id": "b" * 32},
    )


def test_a_file_that_names_no_recipe_never_breaks_the_planning_of_a_stage_two() -> None:
    """A file the agent wrote under the recipes is skipped.

    The children of a parent are the records that name it: a file whose
    name is not the name of a record is not one of them, and it never
    breaks the planning of a stage 2.
    """
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    _planted_files(parent_id)

    child = ad_recipe.plan_stage_two(parent_id, send=lab.send, devices=_devices(lab))

    assert child["result"] == "ok"


def test_a_file_that_names_no_recipe_never_breaks_the_status() -> None:
    """The status of a recipe skips a file that names no recipe."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)
    _planted_files(parent_id)

    status = recipe_apply.recipe_status(
        harness.DOMAIN, parent_id, send=lab.send, devices=_devices(lab)
    )

    assert status["result"] == "ok"


# ---- the after= of a plan names the stage 1 on its own device (1.6.3) --------


def test_the_plan_of_stage_two_refuses_another_device() -> None:
    """The after= of a plan names the stage 1 of the onboarding, and that
    stage 1 is on its own device."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(
            parent_id, device="other-dc", send=lab.send, devices=_devices(lab)
        )

    assert "device" in str(caught.value)


def test_the_plan_of_stage_two_refuses_another_recipe() -> None:
    """The after= of a plan names the stage 1 of the onboarding recipe."""
    lab = _lab()
    parent_id = _confirmed_parent(lab)

    with pytest.raises(WriteError) as caught:
        ad_recipe.plan_stage_two(
            parent_id,
            recipe="ad-offboard-user",
            send=lab.send,
            devices=_devices(lab),
        )

    assert "ad-onboard-user" in str(caught.value)


def _inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An inventory with two Samba write entries of the same domain."""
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
        f'delegated_ous = ["{OU_GUID}"]\n'
        'domain = "win.newton.test"\n'
    )
    path.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))


def test_the_plan_tool_refuses_an_after_that_names_another_recipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The after= of the plan tool names the onboarding recipe."""
    import newton_mcp.server as server

    lab = _lab()
    parent_id = _confirmed_parent(lab)
    _inventory(tmp_path, monkeypatch)

    result = server.newton_ad_plan_recipe(
        harness.DOMAIN, "ad-offboard-user", after=parent_id
    )

    assert "error" in result
    assert "ad-onboard-user" in str(result["error"])


def test_the_plan_tool_refuses_an_after_that_names_another_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The after= of the plan tool names the stage 1 on its own device."""
    import newton_mcp.server as server

    lab = _lab()
    parent_id = _confirmed_parent(lab)
    _inventory(tmp_path, monkeypatch)

    result = server.newton_ad_plan_recipe(
        "win-dc2", "ad-onboard-user", after=parent_id
    )

    assert "error" in result
    assert "device" in str(result["error"])


# ---- the stage 2 asks about the transaction the owner approved (1.6.3) ------


#: The passphrase of the owner in the approvals of this file.
OWNER_PHRASE = "made-up-binding-pass"

#: The refusal of a stage 2 whose stage 1 was not approved with the
#: values the stage 2 asks for.
STAGE_TWO_NOT_BOUND = (
    "the stage 1 of this recipe was not approved with these values on this "
    "device; approval not created"
)


def _owner_key() -> str:
    """The key of the owner of the approvals of this file."""
    return approve.derive_k(OWNER_PHRASE.encode("utf-8"), harness.DOMAIN)


def _approve_recipe(
    recipe_id: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    send: Any = None,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """Approve a recipe with a fixed terminal and the passphrase of the owner."""
    k_hex = _owner_key()
    path = store.state_dir() / "approval-fp" / harness.DOMAIN
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(
        f"v1 {approve.approval_fingerprint(k_hex)}\n", encoding="ascii"
    )
    monkeypatch.setattr(approve_recipe, "_confirm_typed", lambda expected: None)
    monkeypatch.setattr(approve_change, "_getpass", lambda prompt: OWNER_PHRASE)
    return approve.approve_ad_recipe(recipe_id, now=now, send=send)


def test_a_stage_two_whose_parent_transaction_was_swapped_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stage 2 asks about the transaction the owner approved.

    The stage 1 confirmed its account, and the agent swaps the
    transaction of the step that creates it for another one and computes
    the digest of the step again: the record of the recipe agrees with
    itself, and the bind file of the stage 1 holds the transaction the
    owner approved.  The stage 2 is refused, and nothing is written.
    """
    lab = _lab()
    result = _plan(lab, _values(group1="engineering"))
    recipe_id = str(result["recipe_id"])
    record = store.read_json(store.recipe_path(recipe_id))
    _write_bind(record, _owner_key())
    fake = Fake(lab)

    answer = _run(record, _approval(record), fake, FakeClock(), _devices(lab))

    assert answer["outcome"] == "confirmed"
    parent = store.read_json(store.recipe_path(recipe_id))
    step = parent["steps"][0]
    step["txid"] = "e" * 32
    step["digest"] = request.digest(step)
    store.write_json(store.recipe_path(recipe_id), parent)

    child_id = str(answer["next_stage"]["recipe_id"])
    ok, refusal = _approve_recipe(child_id, monkeypatch)

    assert not ok
    assert refusal == STAGE_TWO_NOT_BOUND
    assert not store.recipe_approval_path(child_id).exists()




# ---- the stage 2 asks the domain controller (1.6.3) ------------------------


#: The approve config of the owner: the login of the domain controller of
#: the lab.
APPROVE_CONFIG = """
version = 1

[domains.win-dc1]
host = "192.0.2.11"
port = 22
user = "newton-ops"
key_file = "/home/owner/.ssh/newton"
known_hosts = "/home/owner/.config/newton/ad-approve.known_hosts"
"""


@pytest.fixture
def owner_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The approve config of the owner: the login of the domain controller."""
    path = tmp_path / "ad-approve.toml"
    path.write_text(APPROVE_CONFIG, encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("NEWTON_AD_APPROVE_CONFIG", str(path))
    return path


def test_the_stage_two_is_approved_after_the_stage_one_confirmed(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 asks the controller about the account of stage 1.

    The stage 1 ran and the controller holds its transaction confirmed:
    the stage 2 asks the controller about the transaction and about the
    account, and it is approved with one token per step.
    """
    lab = _lab()
    answer, _fake, _devices_ = _run_stage_one(lab, _values(group1="engineering"))
    parent = store.read_json(store.recipe_path(str(answer["recipe_id"])))
    _write_bind(parent, _owner_key())
    child_id = str(answer["next_stage"]["recipe_id"])

    ok, refusal = _approve_recipe(
        child_id,
        monkeypatch,
        send=lab.send,
        now=datetime.fromtimestamp(NBF + 86400, tz=timezone.utc),
    )

    assert ok, refusal
    approval = store.read_json(store.recipe_approval_path(child_id))
    child = store.read_json(store.recipe_path(child_id))
    assert len(approval["steps"]) == len(child["steps"]) == 2
