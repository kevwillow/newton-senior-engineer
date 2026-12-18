"""A recipe that must be applied with ``hold=true``: the ``requires_hold`` key.

A recipe whose undo cannot catch a lockout says so in its header
(``requires_hold = true``): the plan record carries the flag, the plan result
tells the agent that the owner has to test the change before confirming it,
and the apply refuses that plan unless it is called with ``hold=true``.  A
recipe without the key plans, hashes and applies exactly as it did before.

The rules these tests hold:

* the loader reads ``requires_hold`` as a TOML boolean, an absent key means
  false, and any other value refuses the file;
* the plan record of such a recipe carries ``recipe.requires_hold`` (so the
  plan hash binds it) and its result carries ``requires_hold`` and
  ``hold_note``; the record of a recipe without the key carries no such key,
  so its canonical payload is the one it always was;
* apply refuses the plan without ``hold=true`` before any device call, and
  goes on to the router with it;
* a record whose flag was taken out on disk no longer verifies, so the flag
  cannot be stripped;
* a router Newton cannot install on is refused the recipe before any device
  call, because only the installed mode can leave a change armed;
* every recipe the repo ships still loads, and none of them asks for a hold.

The recipes here are fixtures in a tmp recipes dir: ``recipes.recipes_dir()``
sits next to the manifest, so ``NEWTON_MANIFEST`` points at a manifest of a
tmp dir.  The router is faked: no device is ever contacted.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from exhelp import explained

import newton_mcp.server as server
from newton_mcp import recipes as recipes_mod
from newton_mcp.plan import canonical_plan_json, compute_plan_hash
from newton_mcp.recipes import RecipeError
import release_answers


#: The manifest of the repo: the recipes it ships sit next to it.
REPO_MANIFEST = (
    Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "manifest.toml"
)

SID = "fd595e20f2cd6c2b928fe3156f82d5db"
BASE_HASH = "8" * 64
ROUTER_DIGEST = "3" * 64
PROBES_SHA = "1" * 64

#: The fixture recipe that asks for a hold, and the one that does not.
HOLD_RECIPE_ID = "hold-reservation"
PLAIN_RECIPE_ID = "plain-reservation"
#: The fixture whose ``requires_hold`` is not a boolean.
BAD_RECIPE_ID = "bad-hold"

#: The values of both fixture recipes, and the batch they resolve to.
VALUES = {"name": "laptop", "mac": "aa:bb:cc:dd:ee:ff"}
BATCH = "set dhcp.laptop=host\nset dhcp.laptop.mac='aa:bb:cc:dd:ee:ff'\n"

#: The refusal of an apply that does not hold a change the recipe needs held.
APPLY_REFUSAL = (
    "this plan's recipe requires hold=true: apply it with hold=true, "
    "test the change, then confirm it; nothing applied"
)
#: The refusal of a no-install router, which has no hold to give.
NO_INSTALL_REFUSAL = (
    f"recipe {HOLD_RECIPE_ID}: this recipe needs hold=true, which only the "
    "installed mode has; nothing planned"
)
#: The sentence the plan result carries for such a recipe.
HOLD_NOTE = (
    "This recipe must be applied with hold=true: test the change "
    "(for example log in again) before you confirm it."
)
#: The refusal of a record that no longer says what was sealed.
TAMPERED_RECORD = "plan record was modified or is invalid; plan again"

#: What the faked router answers when the change is staged.
PLAN_OUTPUT = (
    "BACKUP /tmp/fake.tar.gz (2 config files)\n"
    f"STAGED session={SID}\n"
    f"BASEHASH {BASE_HASH}\n"
    f"PROBES 1 {PROBES_SHA}\n"
    "PROFILE lab\n"
    "SECTION dhcp cfg01 dnsmasq dnsmasq\n"
    "LEASH wan-rule firewall.wan_rule\n"
    "APPROVAL not-required\n"
    f"PLANDIGEST {ROUTER_DIGEST}\n"
    "----- diff -----\n"
    "dhcp.laptop='host'\n"
    "----------------\n"
)

#: What the faked router answers when the change is applied and held.
HELD = (
    f"APPLYING session={SID}\n"
    f"APPLIED session={SID} rollback=90s\n"
    f"HELD session={SID} until=1794000000 (3 consecutive passes; NOT confirmed) "
    f"confirm: owrt-change.sh confirm root@192.0.2.1 {SID} abort: owrt-change.sh "
    f"abort root@192.0.2.1 {SID}\n"
)


def _recipe(recipe_id: str, header: str = "") -> str:
    """A small reservation recipe, with the given extra header keys."""
    return (
        f'id = "{recipe_id}"\n'
        f'title = "Reservation {recipe_id}"\n'
        'summary = "One device always gets the same IPv4 address."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one host entry; nothing else changes."\n'
        f"{header}"
        "\n"
        "[params.name]\n"
        'kind = "name"\n'
        'help = "UCI section name for the reservation"\n'
        "\n"
        "[params.mac]\n"
        'kind = "mac"\n'
        'help = "the device\'s MAC address"\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.{name}=host\n"
        "set dhcp.{name}.mac='{mac}'\n"
        '"""\n'
        "\n"
        "[[checks]]\n"
        'probe = ["uci-equals", "dhcp.{name}.mac", "{mac}"]\n'
    )


# ---- fixtures --------------------------------------------------------------


@pytest.fixture
def recipes_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A tmp recipes dir with the two fixture recipes in it.

    The recipes dir sits next to the manifest, so the manifest of a tmp dir
    moves it: the tests never read the recipes the repo ships (the last test
    does, on purpose).
    """
    profiles = tmp_path / "profiles" / "openwrt"
    recipes = profiles / "recipes"
    recipes.mkdir(parents=True, exist_ok=True)
    manifest = profiles / "manifest.toml"
    manifest.write_text("", encoding="utf-8")
    monkeypatch.setenv("NEWTON_MANIFEST", str(manifest))
    (recipes / f"{HOLD_RECIPE_ID}.toml").write_text(
        _recipe(HOLD_RECIPE_ID, "requires_hold = true\n"), encoding="utf-8"
    )
    (recipes / f"{PLAIN_RECIPE_ID}.toml").write_text(
        _recipe(PLAIN_RECIPE_ID), encoding="utf-8"
    )
    return recipes


@pytest.fixture
def configured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An inventory with one installed lab router and one no-install router."""
    # A synthetic pin (the sha256 of a fixed string): the shape matters, the
    # value does not, and no lab certificate belongs in git.
    pin = base64.b64encode(
        hashlib.sha256(b"newton-noinstall-test-pin").digest()
    ).decode()
    pw_file = tmp_path / "rpcd-password"
    pw_file.write_text("synthetic-password\n", encoding="utf-8")
    pw_file.chmod(0o600)
    inventory = tmp_path / "devices.toml"
    inventory.write_text(
        '[devices.quasar]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'
        'profile = "lab"\nlab = true\n'
        '[devices.lab-r1]\nplatform = "openwrt"\nhost = "192.0.2.2"\nuser = "root"\n'
        'access = "no-install"\n'
        f'rpcd_password_file = "{pw_file}"\n'
        f'https_spki = "{pin}"\n'
    )
    inventory.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


# ---- the fakes -------------------------------------------------------------


def _fake_script(calls: list[tuple[str, ...]], outputs: dict[str, str]) -> Any:
    """A fake of the change script: it records every call and answers by subcommand."""

    def fake_run(self: Any, device: Any, *args: str, **kwargs: Any) -> Any:
        calls.append(args)
        return subprocess.CompletedProcess(list(args), 0, outputs.get(args[0], ""), "")

    return fake_run


def _fake_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
    """A read lane that answers nothing: the fixture recipes read nothing.

    The release read is the one exception: it answers with the measured
    bytes of a 25.12.5 router, so the release gate lets the plan through.
    """
    if command == "ubus call system board":
        return release_answers.read_result(release_answers.BOARD_TEXT)
    return {
        "exit_code": 1,
        "stdout": {
            "kind": "untrusted-device-data",
            "source": f"{device_name}:read",
            "text": "",
        },
        "stderr": {
            "kind": "untrusted-device-data",
            "source": f"{device_name}:read",
            "text": "",
        },
        "truncated": False,
    }


def _plan(monkeypatch: pytest.MonkeyPatch, recipe_id: str) -> dict[str, Any]:
    """Plan one fixture recipe on the installed router, and return the result."""
    monkeypatch.setattr(
        server.NewtonService, "run_script", _fake_script([], {"plan": PLAN_OUTPUT})
    )
    monkeypatch.setattr(server.NewtonService, "read", _fake_read)
    service = server.NewtonService()
    return service.plan_recipe("quasar", recipe_id, values=VALUES, **explained(BATCH))


def _record(root: Path) -> dict[str, Any]:
    """The plan record the fake router's session left on disk."""
    path = root / "state" / "plans" / f"{SID}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _write_approval(root: Path, record: dict[str, Any]) -> None:
    """The owner's out-of-band approval of a plan that needs one."""
    created = datetime(2099, 1, 1, tzinfo=timezone.utc)
    expires = created + timedelta(minutes=30)
    approvals = root / "state" / "approvals"
    approvals.mkdir(parents=True, exist_ok=True)
    (approvals / f"{record['session_id']}.json").write_text(
        json.dumps(
            {
                "plan_id": record["session_id"],
                "plan_hash": record["plan_hash"],
                "device": record["device"],
                "base_hash": record["base_hash"],
                "approved_by": "operator",
                "created_at": created.isoformat(),
                "expires_at": expires.isoformat(),
                "not_before": int(created.timestamp()),
                "not_after": int(expires.timestamp()),
                "token": "e" * 64,
            }
        ),
        encoding="utf-8",
    )


def _ready_to_apply(
    root: Path, monkeypatch: pytest.MonkeyPatch, recipe_id: str
) -> list[tuple[str, ...]]:
    """Plan one fixture recipe, then fake the change script for its apply.

    The list returned holds the calls the apply makes to the change script:
    the device write lane.  It is empty until the apply runs.
    """
    _plan(monkeypatch, recipe_id)
    record = _record(root)
    if record["requires_approval"] is True:
        _write_approval(root, record)
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(
        server.NewtonService, "run_script", _fake_script(calls, {"apply": HELD})
    )
    return calls


# ---- the loader ------------------------------------------------------------


def test_a_recipe_that_requires_a_hold_loads_as_true(recipes_dir: Path) -> None:
    """``requires_hold = true`` is read by the loader as True."""
    recipe = recipes_mod.load_recipe(HOLD_RECIPE_ID)

    assert recipe["requires_hold"] is True, recipe


def test_a_recipe_without_the_key_loads_as_false(recipes_dir: Path) -> None:
    """A recipe that does not name the key loads, and says False."""
    recipe = recipes_mod.load_recipe(PLAIN_RECIPE_ID)

    assert recipe["requires_hold"] is False, recipe


@pytest.mark.parametrize("value", ['"yes"', "1"])
def test_the_loader_refuses_a_requires_hold_that_is_not_a_boolean(
    recipes_dir: Path, value: str
) -> None:
    """Only the TOML booleans are allowed: a string or a number refuses the file."""
    (recipes_dir / f"{BAD_RECIPE_ID}.toml").write_text(
        _recipe(BAD_RECIPE_ID, f"requires_hold = {value}\n"), encoding="utf-8"
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe(BAD_RECIPE_ID)

    assert str(exc.value) == (
        f"recipe {BAD_RECIPE_ID}: requires_hold must be true or false"
    )


# ---- the plan record and the plan result ------------------------------------


def test_the_plan_of_a_recipe_that_requires_a_hold_carries_the_flag(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record says the recipe needs a hold, the plan hash binds it, and the
    result tells the agent so in ``requires_hold`` and in ``hold_note``."""
    result = _plan(monkeypatch, HOLD_RECIPE_ID)
    record = _record(configured)

    assert record["recipe"]["requires_hold"] is True, record["recipe"]
    assert "requires_hold" in canonical_plan_json(record)
    assert compute_plan_hash(record) == record["plan_hash"]
    assert result["requires_hold"] is True, result
    assert result["hold_note"] == HOLD_NOTE, result


def test_the_plan_of_a_recipe_without_the_key_carries_no_flag(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe that does not need a hold plans as it always did: the record's
    recipe carries no ``requires_hold`` key, so its canonical payload and its
    hash are the ones every plan already on disk has."""
    result = _plan(monkeypatch, PLAIN_RECIPE_ID)
    record = _record(configured)

    assert "requires_hold" not in record["recipe"], record["recipe"]
    assert "requires_hold" not in canonical_plan_json(record)
    assert compute_plan_hash(record) == record["plan_hash"]
    assert "requires_hold" not in result, result
    assert "hold_note" not in result, result


# ---- the apply -------------------------------------------------------------


def test_apply_without_hold_refuses_and_writes_nothing(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan of a recipe that requires a hold is refused without
    ``hold=true``, and the refusal comes before the router is asked: the
    change script is never run."""
    calls = _ready_to_apply(configured, monkeypatch, HOLD_RECIPE_ID)

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().apply("quasar", SID, hold=False)

    assert str(exc.value) == APPLY_REFUSAL
    assert calls == []


def test_apply_with_hold_goes_past_the_refusal(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With ``hold=true`` the same plan is applied: the change script runs
    with the hold flag and the change stays armed for the owner's test."""
    calls = _ready_to_apply(configured, monkeypatch, HOLD_RECIPE_ID)

    result = server.NewtonService().apply("quasar", SID, hold=True)

    assert calls, result
    assert calls[0][0] == "apply", calls
    assert "--hold" in calls[0], calls
    assert result["result"] == "held", result


def test_a_record_whose_hold_flag_was_removed_no_longer_verifies(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Taking ``recipe.requires_hold`` out of the record on disk breaks the
    plan hash, so the flag cannot be stripped: the apply refuses before the
    router is asked, whatever hold the caller passes."""
    calls = _ready_to_apply(configured, monkeypatch, HOLD_RECIPE_ID)
    path = configured / "state" / "plans" / f"{SID}.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    del record["recipe"]["requires_hold"]
    path.write_text(json.dumps(record), encoding="utf-8")
    # the hash was not recomputed: the record on disk is not the sealed one
    assert compute_plan_hash(record) != record["plan_hash"]

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().apply("quasar", SID, hold=True)

    assert str(exc.value) == TAMPERED_RECORD
    assert calls == []


# ---- the no-install mode ----------------------------------------------------


def test_a_no_install_device_is_refused_the_recipe_that_requires_a_hold(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the installed mode can leave a change armed and confirm it later,
    so a recipe that needs a hold is refused on a router Newton cannot
    install on, before any device call."""
    from newton_mcp.openwrt import noinstall_flow

    def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a recipe that requires a hold must not reach the device")

    monkeypatch.setattr(server.NewtonService, "read", fail_if_called)
    monkeypatch.setattr(server.NewtonService, "run_script", fail_if_called)
    monkeypatch.setattr(server.NewtonService, "plan", fail_if_called)
    monkeypatch.setattr(noinstall_flow, "plan", fail_if_called)

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "lab-r1", HOLD_RECIPE_ID, values=VALUES, **explained(BATCH)
        )

    assert str(exc.value) == NO_INSTALL_REFUSAL


# ---- the recipes the repo ships ---------------------------------------------


def test_every_shipped_recipe_still_loads_without_a_hold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every recipe file of the repo still loads, and only the recipes named
    here ask for a hold (ssh-key-only, which cuts password logins): any other
    shipped recipe that gains or loses a hold fails this test."""
    monkeypatch.setenv("NEWTON_MANIFEST", str(REPO_MANIFEST))

    paths = sorted(recipes_mod.recipes_dir().glob("*.toml"))

    assert paths
    holds = {path.stem for path in paths if recipes_mod.load_recipe(path.stem)["requires_hold"] is True}
    for path in paths:
        assert recipes_mod.load_recipe(path.stem)["requires_hold"] in (True, False), path.stem
    assert holds == {"ssh-key-only"}


def test_a_no_install_device_refuses_a_read_that_is_not_rpcds_not_found(
    configured: Path, recipes_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On a router Newton cannot install on, a path the recipe needs absent
    is read (``uci show``, as that mode reads a section).  That lane answers
    a refused read with the same exit code and empty stdout as a missing
    path, so only its "not found" text counts as absent: a read without it
    refuses the plan, and nothing reaches the no-install flow."""
    from newton_mcp.openwrt import noinstall_flow

    (recipes_dir / "unset-reservation.toml").write_text(
        _recipe("unset-reservation", 'requires_unset = ["dhcp.@host[1]"]\n'),
        encoding="utf-8",
    )
    reads: list[str] = []
    planned: list[str] = []

    def record_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
        reads.append(command)
        if command == "ubus call system board":
            # the release read: the measured answer of a 25.12.5 router
            return release_answers.read_result(release_answers.BOARD_TEXT)
        return {"exit_code": 1, "stdout": ""}

    def fake_noinstall_plan(svc: Any, device_name: str, uci_batch: str, *a: Any, **k: Any) -> dict[str, Any]:
        planned.append(uci_batch)
        return {"session_id": SID, "plan_hash": "0" * 64, "mode": "auto"}

    monkeypatch.setattr(server.NewtonService, "read", record_read)
    monkeypatch.setattr(noinstall_flow, "plan", fake_noinstall_plan)

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "lab-r1", "unset-reservation", values=VALUES, **explained(BATCH)
        )

    assert str(exc.value) == (
        "recipe unset-reservation: Newton could not check dhcp.@host[1]; nothing planned"
    )
    assert reads == ["ubus call system board", "uci show dhcp.@host[1]"]
    assert planned == []
