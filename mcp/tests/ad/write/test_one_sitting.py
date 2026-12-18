"""The approval of an onboarding in one sitting (1.6.3).

The owner types one passphrase and approves both stages of an onboarding
in one session: the session waits for the domain controller to confirm
stage 1 and for the plan of stage 2, and stage 2 is then approved on its
own screen, with its own typed line.

The session asks the domain controller itself, through the login of the
owner's approve config: the inventory is a file the agent may write.
"""

from __future__ import annotations

import dataclasses
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import harness
import pytest

from newton_mcp import approve
from newton_mcp.approve import ad_recipe as approve_recipe
from newton_mcp.approve import ad_change as approve_change
from newton_mcp.approve import terminal as approve_terminal
from newton_mcp.ad.write import plan, recipe, recipe_apply, request, store
from newton_mcp.ad.write import transport


#: The passphrase of the owner in the approvals of this file.
OWNER_PHRASE = "correct horse battery staple"

#: The GUID of the delegated OU the account is created in.
OU_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The GUID and the SID of the account of stage 1.
ACCOUNT_GUID = "b39619ff-8b86-d011-b42d-00c04fc964ff"
ACCOUNT_SID = "S-1-5-21-1-2-3-1112"

#: The name of the new account.
NEW_SAM = "newuser"

#: The group of the lab.
GROUP_GUID = "119619ff-8b86-d011-b42d-00c04fc964ff"
GROUP_SID = "S-1-5-21-1-2-3-1108"

#: The not-before of the approvals of this file.
NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)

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


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


@pytest.fixture
def owner_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The approve config of the owner: the login of the domain controller."""
    path = tmp_path / "ad-approve.toml"
    path.write_text(APPROVE_CONFIG, encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("NEWTON_AD_APPROVE_CONFIG", str(path))
    return path


def _lab() -> harness.Lab:
    """The lab of the one-sitting tests: the delegated OU and a group."""
    lab = harness.Lab()
    lab.helpers["win-dc1"].add(
        OU_GUID,
        "S-1-5-21-1-2-3-1110",
        "onboarding-ou",
        kind="group",
        object_class=["organizationalUnit"],
    )
    lab.add_group(guid=GROUP_GUID, sid=GROUP_SID, sam="engineering")
    return lab


def _devices(lab: harness.Lab) -> dict[str, Any]:
    """The inventory of the lab, with the delegated OU of the entry."""
    return {
        name: dataclasses.replace(
            device,
            platform="ad-samba-write",
            delegated_ous=(OU_GUID,),
        )
        for name, device in lab.devices.items()
    }


def _plan(lab: harness.Lab, **extra: str) -> dict[str, Any]:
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
    """A stage-2 record of the onboarding, planned against the lab."""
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


def _write_fingerprint(domain: str, owner_phrase: str = OWNER_PHRASE) -> None:
    """Write the fingerprint of the key of the domain, as the setup does."""
    k_hex = approve.derive_k(owner_phrase.encode("utf-8"), domain)
    path = store.state_dir() / "approval-fp" / domain
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(f"v1 {approve.approval_fingerprint(k_hex)}\n", encoding="ascii")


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


class FakeClock:
    """A clock a test drives: it moves only when the test sleeps."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class Terminal:
    """The terminal of the one-sitting tests: it counts the prompts."""

    def __init__(self, recipe_id: str) -> None:
        self.recipe_id = recipe_id
        self.calls: list[str] = []
        self.after_passphrase: Any = None

    def typed(self, expected: str) -> str | None:
        """The typed line of stage 1."""
        self.calls.append("typed")
        assert expected == f"approve {self.recipe_id[:8]}"
        return None

    def getpass(self, prompt: str) -> str:
        """The passphrase of the owner."""
        self.calls.append("getpass")
        if self.after_passphrase is not None:
            self.after_passphrase()
        return OWNER_PHRASE

    def second(self, timeout: float) -> str | None:
        """The typed line of stage 2."""
        self.calls.append("second")
        return f"approve stage 2 of {self.recipe_id[:8]}"


def _one_sitting(
    recipe_id: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    dc: FakeDc | None = None,
    clock: FakeClock | None = None,
    second: Any = None,
) -> tuple[bool, str, Terminal]:
    """Run the one-sitting approval with a fixed terminal and a fake clock."""
    the_dc = dc if dc is not None else FakeDc()
    terminal = Terminal(recipe_id)
    record = store.read_json(store.recipe_path(recipe_id))
    txid = str(record["steps"][0]["txid"])

    def learn() -> None:
        """The controller learns the transaction when the recipe is applied.

        The stage 1 asks the controller about the transaction before
        that, and the controller must not know it yet.
        """
        if txid not in the_dc.known:
            the_dc.knows(txid)

    terminal.after_passphrase = learn
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)
    monkeypatch.setattr(
        approve_recipe,
        "_read_the_typed_line",
        second if second is not None else terminal.second,
    )
    the_clock = clock if clock is not None else FakeClock()
    ok, refusal = approve.approve_ad_recipe_one_sitting(
        recipe_id,
        now=NOW,
        clock=the_clock,
        sleep=the_clock.sleep,
        send=the_dc,
    )
    return ok, refusal, terminal


def test_the_one_sitting_approves_both_stages_with_one_passphrase(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One passphrase, two approvals: the tokens of both stages are written.

    The stage 1 is approved as it always is, and the stage 2 is approved
    on its own screen with its own typed line, in the same session.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc()

    ok, refusal, terminal = _one_sitting(recipe_id, monkeypatch, dc=dc)

    assert ok, refusal
    assert terminal.calls.count("getpass") == 1
    assert store.recipe_approval_path(recipe_id).exists()
    assert store.recipe_approval_path(child_id).exists()
    stage_one = store.read_json(store.recipe_approval_path(recipe_id))
    stage_two = store.read_json(store.recipe_approval_path(child_id))
    assert len(stage_one["steps"]) == 1
    assert len(stage_two["steps"]) == 2
    k_hex = approve.derive_k(OWNER_PHRASE.encode("utf-8"), harness.DOMAIN)
    for signed, step in zip(stage_two["steps"], child["steps"]):
        digest = request.digest(step)
        assert signed["digest"] == digest
        assert signed["token"] == request.token(
            k_hex, digest, stage_two["nbf"], stage_two["exp"]
        )


def test_the_one_sitting_asks_the_domain_controller_about_the_account(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The session asks the controller about the transaction of stage 1.

    The status of the transaction the bind file holds must read
    ``confirmed``, and the read of the name must answer the ids of the
    account.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc()

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, dc=dc)

    assert ok, refusal
    modes = [str(body["mode"]) for body in dc.requests]
    assert "status" in modes
    assert "read" in modes
    statuses = [body for body in dc.requests if str(body["mode"]) == "status"]
    assert statuses[0]["txid"] == parent["steps"][0]["txid"]


def test_the_one_sitting_that_waits_too_long_says_the_second_approval_is_normal(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A wait of fifteen minutes ends with the normal second approval.

    The stage 2 was never planned, so the session says that the stage 2
    is the normal second approval and no token of it is written.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    clock = FakeClock()
    dc = FakeDc(state="armed")

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, dc=dc, clock=clock)

    assert ok, refusal
    out = capsys.readouterr().out
    assert "newton-approve ad-recipe" in out
    assert clock.now >= 1000.0 + approve.ONE_SITTING_WAIT_S
    approvals = sorted(
        path.name for path in store.recipes_state_dir().glob("*.approval.json")
    )
    assert approvals == [f"{recipe_id}.approval.json"]


def test_the_one_sitting_refuses_a_child_with_other_groups(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 holds the groups the owner was shown at stage 1.

    The agent writes another group in the record of the stage 2: the
    session compares the groups with what it showed at stage 1, and it
    refuses.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child["steps"][0]["target"]["group_sam"] = "sales"
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert not ok
    assert refusal == approve.STAGE_TWO_GROUPS
    assert not store.recipe_approval_path(child_id).exists()


def test_the_one_sitting_refuses_a_child_on_another_account(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 aims at the account the controller holds.

    The agent writes the ids of another account in the record of the
    stage 2: the read of the name at the controller does not answer them.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc(guid="449619ff-8b86-d011-b42d-00c04fc964ff")

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, dc=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_ACCOUNT_CHANGED
    assert not store.recipe_approval_path(child_id).exists()


def test_the_one_sitting_refuses_a_child_whose_account_is_not_disabled(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The account of stage 1 is disabled as stage 1 left it."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc(uac=512)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, dc=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_ACCOUNT_CHANGED
    assert not store.recipe_approval_path(child_id).exists()


def test_the_one_sitting_refuses_a_child_the_controller_does_not_confirm(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The controller must hold the transaction of stage 1 confirmed.

    A name that was already there makes the create of the account fail,
    so its transaction never reads confirmed: the stage 2 of a stage 1
    that never ran is refused.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc(state="armed")

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, dc=dc)

    assert not ok
    assert refusal == approve.STAGE_TWO_NOT_CONFIRMED
    assert not store.recipe_approval_path(child_id).exists()


def test_the_one_sitting_prompt_of_stage_two_ends_after_two_minutes(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The typed line of stage 2 is asked for two minutes, and no more.

    The owner walks away after the password of the account was shown:
    the session ends with the normal second approval and no token of the
    stage 2.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _terminal = _one_sitting(
        recipe_id, monkeypatch, second=lambda timeout: None
    )

    assert ok, refusal
    out = capsys.readouterr().out
    assert "newton-approve ad-recipe" in out
    assert not store.recipe_approval_path(child_id).exists()


def test_the_one_sitting_forbids_the_core_dump_before_the_passphrase(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The core dump is forbidden before the passphrase is asked.

    The key of the owner is in the memory of this process: the process
    may not write a core dump, and it may not be dumped by another
    process.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    order: list[str] = []
    dc = FakeDc()

    def core_limit() -> str:
        order.append("core")
        return ""

    def dumpable() -> str:
        order.append("dumpable")
        return ""

    def getpass(prompt: str) -> str:
        order.append("getpass")
        # The controller learns the transaction when the recipe is applied.
        dc.knows(str(parent["steps"][0]["txid"]))
        return OWNER_PHRASE

    monkeypatch.setattr(approve_terminal, "_set_the_core_limit", core_limit)
    monkeypatch.setattr(approve_terminal, "_set_the_dumpable", dumpable)
    monkeypatch.setattr(approve_change, "_getpass", getpass)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", lambda expected: None)
    monkeypatch.setattr(
        approve_recipe, "_read_the_typed_line", lambda timeout: f"approve stage 2 of {recipe_id[:8]}"
    )

    ok, refusal = approve.approve_ad_recipe_one_sitting(
        recipe_id,
        now=NOW,
        clock=FakeClock(),
        sleep=lambda seconds: None,
        send=dc,
    )

    assert ok, refusal
    assert order[:3] == ["core", "dumpable", "getpass"]


def test_a_record_that_is_not_a_stage_one_is_refused_before_the_passphrase(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one-sitting approval is for the stage 1 of the onboarding.

    A stage 2 is approved on its own, and a recipe of one stage has no
    second stage: both are refused before the owner is asked for the
    passphrase.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    terminal = Terminal(recipe_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)

    ok, refusal = approve.approve_ad_recipe_one_sitting(child_id, now=NOW)

    assert not ok
    assert refusal == approve.ONE_SITTING_RECORD
    assert terminal.calls == []
    assert not store.recipe_approval_path(child_id).exists()


def test_a_recipe_of_one_stage_is_refused_before_the_passphrase(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe of one stage has no stage 2: it is not a one-sitting."""
    lab = _lab()
    lab.add_user(sam="seed-asrep", parent=harness.DOMAIN_GUID)
    result = recipe.plan_recipe(
        harness.DOMAIN,
        "ad-offboard-user",
        {"user": "seed-asrep", "disabled_ou": OU_GUID},
        send=lab.send,
        devices=_devices(lab),
    )
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    terminal = Terminal(recipe_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)

    ok, refusal = approve.approve_ad_recipe_one_sitting(recipe_id, now=NOW)

    assert not ok
    assert refusal == approve.ONE_SITTING_RECORD
    assert terminal.calls == []
    assert not store.recipe_approval_path(recipe_id).exists()


def test_the_one_sitting_writes_the_approval_of_the_stage_two(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The approval of the stage 2 holds one token per step of it.

    The token is minted with the key of the owner, over the digest of
    the step: the helper checks it against the step it runs.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert ok, refusal
    approval = store.read_json(store.recipe_approval_path(child_id))
    assert approval["recipe_id"] == child_id
    assert approval["device"] == harness.DOMAIN
    assert approval["nbf"] < approval["exp"]
    assert len(approval["steps"]) == len(child["steps"])


def test_the_one_sitting_drops_the_key_before_it_ends(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key of the owner leaves the memory of the session.

    The session keeps the key for the wait, and it wipes it before it
    ends: the buffer that holds it is overwritten.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    kept: list[bytes] = []
    original = approve._KeyBuffer

    class Watched(original):  # type: ignore[misc, valid-type]
        def drop(self) -> None:
            super().drop()
            kept.append(bytes(self.buffer))

    monkeypatch.setattr(approve_recipe, "_KeyBuffer", Watched)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert ok, refusal
    assert kept
    assert all(buffer == bytes(len(buffer)) for buffer in kept)


def test_the_command_of_the_one_sitting_refuses_a_record_that_is_not_a_stage_one(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``newton-approve ad-recipe <id> --one-sitting`` is the way in.

    A record that is not the stage 1 of the onboarding is refused by the
    command itself, before the owner is asked for anything.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)
    terminal = Terminal(child_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)

    code = approve.main(["ad-recipe", child_id, "--one-sitting"])

    assert code == 1
    err = capsys.readouterr().err
    assert approve.ONE_SITTING_RECORD in err
    assert terminal.calls == []
    assert not store.recipe_approval_path(child_id).exists()


def test_the_command_of_the_one_sitting_refuses_an_unknown_flag(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only ``--one-sitting`` is a flag of the command."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = approve.main(["ad-recipe", "a" * 32, "--one-sitting-too"])

    assert code == 2
    assert "usage: newton-approve ad-recipe" in capsys.readouterr().err


def test_the_command_of_the_one_sitting_refuses_an_id_that_is_not_one(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The id of the recipe is 32 lowercase hexadecimal characters."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=True)

    code = approve.main(["ad-recipe", "not-an-id", "--one-sitting"])

    assert code == 2
    assert "recipe id must be 32 lowercase hexadecimal characters" in (
        capsys.readouterr().err
    )


# ---- the stage 1 of the one-sitting asks the controller (1.6.3) ---------------


def test_the_one_sitting_refuses_a_stage_one_whose_transaction_is_known(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one-sitting approval asks the controller that the transaction is new.

    The agent writes a stage 1 whose step carries the transaction of an
    earlier change: the controller knows it, and the session refuses
    before the owner is asked for anything.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    _write_fingerprint(harness.DOMAIN)
    dc = FakeDc().knows(str(parent["steps"][0]["txid"]))

    ok, refusal, terminal = _one_sitting(recipe_id, monkeypatch, dc=dc)

    assert not ok
    assert refusal == approve.STAGE_ONE_TXID_USED
    assert terminal.calls == []
    assert not store.recipe_approval_path(recipe_id).exists()


def test_the_one_sitting_without_the_login_of_the_owner_is_refused(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The one-sitting approval needs the login of the owner too.

    The login comes from the config of the owner: without it the
    controller is never asked, and the session refuses before the
    passphrase.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    monkeypatch.setenv(
        "NEWTON_AD_APPROVE_CONFIG", str(tmp_path / "there-is-no-config.toml")
    )
    terminal = Terminal(recipe_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)

    ok, refusal = approve.approve_ad_recipe_one_sitting(recipe_id, now=NOW)

    assert not ok
    assert refusal == approve.STAGE_ONE_NO_DC_LOGIN
    assert terminal.calls == []
    assert not store.recipe_approval_path(recipe_id).exists()


# ---- one stage 2 of a parent, once (1.6.3) ----------------------------------


def _the_markers_dir(owner_config: Path) -> Path:
    """The directory of the markers of the stage 2s that were approved."""
    return owner_config.parent / "ad-approve.used"


def test_the_one_sitting_writes_the_marker_of_the_stage_two(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one-sitting approval writes the marker of the stage 2.

    The marker is a file of the owner alone: the directory is his and the
    file is his, and it says that a stage 2 of this parent was approved.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert ok, refusal
    marker = _the_markers_dir(owner_config) / recipe_id
    assert marker.exists()
    assert marker.stat().st_mode & 0o777 == 0o600
    assert marker.read_text(encoding="ascii").startswith(f"{child_id} ")


def test_the_one_sitting_refuses_a_stage_two_that_was_already_approved(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage 2 of a parent is approved once, in one sitting too.

    The marker of the parent says that a stage 2 of it was already
    approved: the session refuses, and no token of the stage 2 is
    written.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    directory = _the_markers_dir(owner_config)
    directory.mkdir(mode=0o700)
    marker = directory / recipe_id
    marker.write_text("c" * 32 + " 1800000000\n", encoding="ascii")
    marker.chmod(0o600)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert not ok
    assert refusal == approve.STAGE_TWO_USED
    assert not store.recipe_approval_path(child_id).exists()


# ---- the key of the owner leaves the memory of the session (1.6.3) -----------


def test_the_one_sitting_drops_the_key_when_the_wait_fails(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key of the owner leaves the memory of the session, always.

    The wait of the stage 2 failed and the session ends with an
    exception: the buffer that holds the key is overwritten all the
    same.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    held: list[Any] = []
    original = approve._KeyBuffer

    class Watched(original):  # type: ignore[misc, valid-type]
        def __init__(self, k_hex: str = "") -> None:
            super().__init__(k_hex)
            held.append(self)

    monkeypatch.setattr(approve_recipe, "_KeyBuffer", Watched)
    terminal = Terminal(recipe_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)
    monkeypatch.setattr(approve_recipe, "_read_the_typed_line", terminal.second)

    def boom(seconds: float) -> None:
        raise RuntimeError("the wait of the stage 2 failed")

    with pytest.raises(RuntimeError):
        approve.approve_ad_recipe_one_sitting(
            recipe_id,
            now=NOW,
            clock=FakeClock(),
            sleep=boom,
            send=FakeDc(),
        )

    assert held
    assert all(
        bytes(buffer.buffer) == bytes(len(buffer.buffer)) for buffer in held
    )


# ---- the typed line of stage 2 is not typed ahead (1.6.3) --------------------


def test_the_one_sitting_flushes_the_terminal_before_the_stage_two_prompt(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The line that answers the stage 2 is read after the screen.

    The owner may type or paste during the wait of the stage 2: the
    terminal is flushed before the prompt, so a line that was typed
    before cannot answer it.
    """
    import termios

    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    order: list[str] = []

    def tcflush(fd: int, when: int) -> None:
        order.append("flush")

    monkeypatch.setattr(termios, "tcflush", tcflush)

    class FakeStdin:
        """The terminal of the owner: a tty with nothing typed in it."""

        def isatty(self) -> bool:
            return True

        def fileno(self) -> int:
            return 7

    monkeypatch.setattr("sys.stdin", FakeStdin())

    def second(timeout: float) -> str | None:
        order.append("prompt")
        return f"approve stage 2 of {recipe_id[:8]}"

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, second=second)

    assert ok, refusal
    assert order == ["flush", "prompt"]


# ---- the typed line of every prompt is read after a flush (1.6.3) -----------


def test_the_terminal_is_flushed_before_the_typed_line_is_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A line that was typed before the screen cannot answer the prompt.

    The screen of a stage 1 is shown, and the approval then asks the
    domain controller about the transaction of the plan: the owner may
    type or paste during that wait.  The terminal is flushed before the
    line is read, so a line that was typed before cannot answer a
    screen the owner may not have read.
    """
    import termios

    order: list[str] = []

    def tcflush(fd: int, when: int) -> None:
        order.append("flush")

    monkeypatch.setattr(termios, "tcflush", tcflush)

    class FakeStdin:
        """The terminal of the owner: a tty with one line typed in it."""

        def isatty(self) -> bool:
            return True

        def fileno(self) -> int:
            return 7

        def readline(self) -> str:
            order.append("read")
            return "approve abc12345\n"

    monkeypatch.setattr("sys.stdin", FakeStdin())

    refusal = approve._confirm_typed("approve abc12345")

    assert refusal is None
    assert order == ["flush", "read"]


def test_the_terminal_of_a_prompt_that_is_not_one_is_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stdin that is not a terminal is never flushed.

    The flush is a thing of a terminal: a pipe or a file is left alone,
    and the line that is in it is read.
    """
    import termios

    order: list[str] = []

    def tcflush(fd: int, when: int) -> None:
        order.append("flush")

    monkeypatch.setattr(termios, "tcflush", tcflush)

    class FakeStdin:
        """The input of the owner: a pipe with one line in it."""

        def isatty(self) -> bool:
            return False

        def fileno(self) -> int:
            return 7

        def readline(self) -> str:
            order.append("read")
            return "approve abc12345\n"

    monkeypatch.setattr("sys.stdin", FakeStdin())

    refusal = approve._confirm_typed("approve abc12345")

    assert refusal is None
    assert order == ["read"]


# ---- the stage 2 of the one sitting holds the lock of its child (1.6.3) -----


def test_the_one_sitting_refuses_a_stage_two_that_was_planned_again(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stage 2 that is approved is the one that was on the screen.

    The agent plans the stage 2 again while the owner reads the screen
    of it: the record of the child is read again under its lock, it is
    not the one of the screen any more, and the session refuses.  No
    marker is written and no token is minted.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    def second(timeout: float) -> str | None:
        """The agent plans the stage 2 again while the owner reads it."""
        other = dict(child)
        other["created_at"] = "2026-12-04T00:00:00+00:00"
        store.write_json(store.recipe_path(child_id), other)
        return f"approve stage 2 of {recipe_id[:8]}"

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch, second=second)

    assert not ok
    assert refusal == approve.STAGE_TWO_REPLANNED
    assert not store.recipe_approval_path(child_id).exists()
    marker = owner_config.parent / "ad-approve.used" / recipe_id
    assert not marker.exists()
    # The lock of the child was given back: it can be taken again.
    lock = recipe_apply._take_lock(child_id)
    os.close(lock)


def test_the_one_sitting_refuses_a_stage_two_whose_lock_is_held(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One approval of a stage 2 at a time on this host.

    The lock of the child is the one the run of it takes: a run that is
    under way holds it, and the session refuses.  No marker is written
    and no token is minted.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    lock = recipe_apply._take_lock(child_id)
    try:
        ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)
    finally:
        os.close(lock)

    assert not ok
    assert refusal == approve.STAGE_TWO_BUSY
    assert not store.recipe_approval_path(child_id).exists()
    marker = owner_config.parent / "ad-approve.used" / recipe_id
    assert not marker.exists()
    # The lock of the child is the one of the test: the session took
    # none of its own, and the lock can be taken again.
    lock = recipe_apply._take_lock(child_id)
    os.close(lock)


def test_the_one_sitting_releases_the_lock_of_the_stage_two(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock of the child is given back when the session is done."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert ok, refusal
    lock = recipe_apply._take_lock(child_id)
    os.close(lock)


# ---- the key of the owner is wiped from the start of the session (1.6.3) ----


def test_the_one_sitting_drops_the_key_when_the_stage_one_approval_fails(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key of the owner leaves the memory of the session, always.

    The approval of stage 1 fails after the key was derived: the buffer
    that holds the key is overwritten all the same.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    held: list[Any] = []
    original = approve._KeyBuffer

    class Watched(original):  # type: ignore[misc, valid-type]
        def __init__(self, k_hex: str = "") -> None:
            super().__init__(k_hex)
            held.append(self)

    monkeypatch.setattr(approve_recipe, "_KeyBuffer", Watched)

    def boom(k_hex: str, digest: str, not_before: int, not_after: int) -> str:
        raise RuntimeError("the approval of stage 1 failed")

    monkeypatch.setattr(request, "token", boom)
    terminal = Terminal(recipe_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)

    with pytest.raises(RuntimeError):
        approve.approve_ad_recipe_one_sitting(
            recipe_id,
            now=NOW,
            clock=FakeClock(),
            sleep=lambda seconds: None,
            send=FakeDc(),
        )

    assert held
    # The key was derived before the failure: the buffer that held it is
    # 64 bytes long, and it holds nothing but zeroes now.
    assert any(len(buffer.buffer) == 64 for buffer in held)
    assert all(
        bytes(buffer.buffer) == bytes(len(buffer.buffer)) for buffer in held
    )


def test_the_one_sitting_drops_the_key_when_the_stage_one_approval_is_cut(
    owner_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Ctrl-C after the key was derived wipes the key all the same."""
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    _write_fingerprint(harness.DOMAIN)
    held: list[Any] = []
    original = approve._KeyBuffer

    class Watched(original):  # type: ignore[misc, valid-type]
        def __init__(self, k_hex: str = "") -> None:
            super().__init__(k_hex)
            held.append(self)

    monkeypatch.setattr(approve_recipe, "_KeyBuffer", Watched)

    def boom(k_hex: str, digest: str, not_before: int, not_after: int) -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr(request, "token", boom)
    terminal = Terminal(recipe_id)
    monkeypatch.setattr(approve_recipe, "_confirm_typed", terminal.typed)
    monkeypatch.setattr(approve_change, "_getpass", terminal.getpass)

    with pytest.raises(KeyboardInterrupt):
        approve.approve_ad_recipe_one_sitting(
            recipe_id,
            now=NOW,
            clock=FakeClock(),
            sleep=lambda seconds: None,
            send=FakeDc(),
        )

    assert held
    # The key was derived before the interruption: the buffer that held
    # it is 64 bytes long, and it holds nothing but zeroes now.
    assert any(len(buffer.buffer) == 64 for buffer in held)
    assert all(
        bytes(buffer.buffer) == bytes(len(buffer.buffer)) for buffer in held
    )


def test_a_stream_that_says_tty_but_has_no_descriptor_is_left_alone() -> None:
    """The flush never raises: a stream that says it is a terminal but
    has no descriptor (a test double, a wrapped stdin) is left alone.

    The lab tests drive newton-approve with such a stream; the flush
    raised TypeError there and stopped every typed prompt.
    """

    class _SaysTty:
        def isatty(self) -> bool:
            return True

    approve._flush_the_typed_ahead(_SaysTty())


# ---- the stage 2 is checked again under its lock (1.6.3) ---------------------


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


@pytest.mark.parametrize("mark", [_a_receipt, _a_pending_marker])
def test_the_one_sitting_refuses_a_stage_two_aborted_before_its_lock(
    owner_config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mark: Any,
) -> None:
    """An abort of the stage 2 that lands before its lock refuses it.

    The abort holds the lock of the child for the whole of it: the
    session takes the lock after it, checks the receipt and the pending
    marker again under it, and writes no marker, no approval file and
    no token.
    """
    lab = _lab()
    result = _plan(lab, group1="engineering")
    recipe_id = str(result["recipe_id"])
    parent = store.read_json(store.recipe_path(recipe_id))
    child = _stage_two_record(lab, parent)
    child_id = _write_record(child)
    _write_fingerprint(harness.DOMAIN)
    real = approve._take_the_lock_of_the_child
    taken: list[str] = []

    def lock_after_the_abort(target: str) -> tuple[int | None, str]:
        if target == child_id:
            mark(target)
        taken.append(target)
        return real(target)

    monkeypatch.setattr(approve_recipe, "_take_the_lock_of_the_child", lock_after_the_abort)

    ok, refusal, _terminal = _one_sitting(recipe_id, monkeypatch)

    assert child_id in taken
    assert not ok
    assert refusal == approve.RECIPE_APPLIED
    assert not store.recipe_approval_path(child_id).exists()
    marker = owner_config.parent / "ad-approve.used" / recipe_id
    assert not marker.exists()
    assert f"Approved recipe {child_id}" not in capsys.readouterr().out
    # The lock of the child and the lock of the stage 1 were given back.
    for target in (child_id, recipe_id):
        lock = recipe_apply._take_lock(target)
        os.close(lock)
