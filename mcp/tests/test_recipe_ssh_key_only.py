"""The ``ssh-key-only`` recipe of the repo: the router's SSH takes keys only.

This recipe is the first one to use the ``requires_hold`` header key: Newton's
own login is a key, so its verify passes and the router would keep the change
even when the owner has no working key.  The guard cannot catch that, so the
recipe says ``requires_hold = true`` and the owner applies it with
``hold=true``, tests a fresh key login, then confirms.

The rules these tests hold:

* the file loads: its id, the platform ``openwrt``, version 1, no params, one
  step and two checks;
* the header says ``requires_hold = true``, and the risk text is at most 200
  characters and starts with ``HIGH``;
* the golden batch and the golden probes are pinned line by line: the recipe
  takes no values, so it resolves with none;
* a value the recipe does not declare is refused by the name of the value, and
  the value itself is never echoed;
* the golden batch is accepted by the touched check the plan path runs on the
  resolved lines (ADR-010), and its probes pass the router's own probe
  grammar;
* the plan record of the recipe carries ``recipe.requires_hold``, so the plan
  hash binds it, and the plan result carries ``requires_hold`` and
  ``hold_note``;
* apply refuses that plan without ``hold=true`` before any device call, and
  goes on to the router with it;
* a router Newton cannot install on is refused the recipe before any device
  call, because only the installed mode can leave a change armed;
* a router that holds a second dropbear section is refused the plan at plan
  time, because the recipe changes only the first one, and a read Newton
  cannot read as "absent" refuses it too.

The recipe is the real file the repo ships (``profiles/openwrt/recipes``):
``recipes.recipes_dir()`` sits next to the manifest, so ``NEWTON_MANIFEST``
points at the repo's own manifest.  The router is faked: no device is ever
contacted, and every address is a documentation address.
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
from newton_mcp import probes
from newton_mcp import recipes as recipes_mod
from newton_mcp.openwrt import touched
from newton_mcp.plan import compute_plan_hash
from newton_mcp.recipes import RecipeError
import release_answers


#: The manifest of the repo: the recipe file it ships sits next to it.
REPO_MANIFEST = (
    Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "manifest.toml"
)

#: The recipe this file pins, and the id it must load under.
RECIPE_ID = "ssh-key-only"

SID = "fd595e20f2cd6c2b928fe3156f82d5db"
BASE_HASH = "8" * 64
ROUTER_DIGEST = "3" * 64
PROBES_SHA = "1" * 64

#: The golden batch of the recipe: it takes no values, so this is the whole
#: text the router is told to stage.
BATCH = (
    "set dropbear.@dropbear[0].PasswordAuth='0'\n"
    "set dropbear.@dropbear[0].RootPasswordAuth='0'\n"
)
#: The golden probes of the recipe: dropbear runs with its no-password flags.
GOLDEN_PROBES = [
    ["proc-args", "dropbear", "-s"],
    ["proc-args", "dropbear", "-g"],
]

#: The refusal of an apply that does not hold a change this recipe needs held.
APPLY_REFUSAL = (
    "this plan's recipe requires hold=true: apply it with hold=true, "
    "test the change, then confirm it; nothing applied"
)
#: The refusal of a no-install router, which has no hold to give.
NO_INSTALL_REFUSAL = (
    f"recipe {RECIPE_ID}: this recipe needs hold=true, which only the "
    "installed mode has; nothing planned"
)
#: The sentence the plan result carries for such a recipe.
HOLD_NOTE = (
    "This recipe must be applied with hold=true: test the change "
    "(for example log in again) before you confirm it."
)

#: The read the ``requires_unset`` key of the recipe makes at plan time: the
#: second dropbear section must not be on the router.
SECOND_DROPBEAR_READ = "uci get dropbear.@dropbear[1]"

#: The refusal of a router that holds a second dropbear section.
SECOND_DROPBEAR_REFUSAL = (
    f"recipe {RECIPE_ID}: dropbear.@dropbear[1] exists on the router, and "
    "this recipe needs it absent; nothing planned"
)
#: The refusal of a read Newton cannot read as "the path is not there".
UNCHECKABLE_REFUSAL = (
    f"recipe {RECIPE_ID}: Newton could not check dropbear.@dropbear[1]; "
    "nothing planned"
)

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
    "dropbear.@dropbear[0].PasswordAuth='0'\n"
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


# ---- fixtures --------------------------------------------------------------


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest of
    the repo is pointed at: every test below reads the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(REPO_MANIFEST))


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
    """A read lane that answers nothing: the recipe reads nothing.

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


def _read_answer(exit_code: int | None, text: str = "") -> dict[str, Any]:
    """One answer of the read lane; ``exit_code`` is left out when it is None."""
    answer: dict[str, Any] = {
        "stdout": {
            "kind": "untrusted-device-data",
            "source": "quasar:read",
            "text": text,
        },
        "stderr": {
            "kind": "untrusted-device-data",
            "source": "quasar:read",
            "text": "",
        },
        "truncated": False,
    }
    if exit_code is not None:
        answer["exit_code"] = exit_code
    return answer


def _fake_read_with_second_dropbear(answer: dict[str, Any]) -> Any:
    """A read lane that answers the second-dropbear read as given.

    Every other read keeps the answer of ``_fake_read``: the recipe needs
    no package and names no ``requires_set`` path, so this read is the only
    one its preconditions make.
    """

    def fake_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
        if command == SECOND_DROPBEAR_READ:
            return answer
        return _fake_read(self, device_name, command)

    return fake_read


def _fake_plan_lanes(
    monkeypatch: pytest.MonkeyPatch, read: Any
) -> list[tuple[str, ...]]:
    """Fake the change script and the read lane of a plan of the recipe.

    The list returned holds the calls the plan makes to the change script:
    it stays empty while nothing is staged.
    """
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(
        server.NewtonService, "run_script", _fake_script(calls, {"plan": PLAN_OUTPUT})
    )
    monkeypatch.setattr(server.NewtonService, "read", read)
    return calls


def _resolve() -> dict[str, Any]:
    """The recipe of the repo, resolved with no values (it takes none)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, None)


def _plan(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Plan the recipe on the installed router, and return the result."""
    monkeypatch.setattr(
        server.NewtonService, "run_script", _fake_script([], {"plan": PLAN_OUTPUT})
    )
    monkeypatch.setattr(server.NewtonService, "read", _fake_read)
    service = server.NewtonService()
    return service.plan_recipe("quasar", RECIPE_ID, values=None, **explained(BATCH))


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
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> list[tuple[str, ...]]:
    """Plan the recipe, then fake the change script for its apply.

    The list returned holds the calls the apply makes to the change script:
    the device write lane.  It is empty until the apply runs.
    """
    _plan(monkeypatch)
    record = _record(root)
    if record["requires_approval"] is True:
        _write_approval(root, record)
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(
        server.NewtonService, "run_script", _fake_script(calls, {"apply": HELD})
    )
    return calls


# ---- the file --------------------------------------------------------------


def test_the_recipe_loads() -> None:
    """The file loads: its id, the platform ``openwrt``, version 1, no params,
    one step and two checks."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID, recipe
    assert recipe["platform"] == "openwrt", recipe
    assert recipe["version"] == 1, recipe
    assert recipe["params"] == {}, recipe
    assert len(recipe["steps"]) == 1, recipe
    assert len(recipe["checks"]) == 2, recipe


def test_the_recipe_requires_a_hold_and_says_why() -> None:
    """``requires_hold = true`` is read by the loader as True, and the risk text
    the owner reads is at most 200 characters and starts with ``HIGH``."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["requires_hold"] is True, recipe
    risk = recipe["risk"]
    assert len(risk) <= 200, risk
    assert risk.startswith("HIGH"), risk


# ---- the golden batch ------------------------------------------------------


def test_the_golden_batch_of_the_recipe() -> None:
    """The recipe resolves, with no values, to the exact batch and the exact
    probes.

    The whole text is pinned: a recipe that drifts changes what the router is
    told to do.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == BATCH
    assert resolved["probes"] == GOLDEN_PROBES


def test_resolve_refuses_a_value_the_recipe_does_not_take() -> None:
    """The recipe declares no param, so a value is refused by its name; the
    value itself is never echoed."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"x": "1"})

    message = str(exc.value)
    assert "x" in message, message
    assert "1" not in message, message


def test_the_golden_batch_passes_the_touched_check() -> None:
    """The plan path derives the touched controls from the RESOLVED lines and
    seals their probes together with the recipe's own probes (ADR-010): the
    derivation accepts the golden batch, the seal does not refuse it, and the
    recipe's probes pass the router's own probe grammar."""
    resolved = _resolve()

    entries = touched.derive_touched_entries(resolved["uci_batch"])
    assert isinstance(entries, list)

    sealed, manifest_probes = touched.seal_manifest_ids(
        [], entries, extra_probes=resolved["probes"]
    )
    assert sealed == entries

    # the recipe's own probes are sealed with the manifest's, in the same
    # cap: a plan that does not fit is refused, never trimmed
    assert probes.validate_probes(resolved["probes"]) == resolved["probes"]
    assert len(manifest_probes) + len(resolved["probes"]) <= probes.MAX_PROBE_LINES
    assert (
        touched.sealed_probes_bytes(manifest_probes)
        + touched.sealed_probes_bytes(resolved["probes"])
        <= probes.MAX_PROBES_BYTES
    )


# ---- the plan record and the plan result ------------------------------------


def test_the_plan_of_the_recipe_carries_the_hold_flag(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record says the recipe needs a hold, the plan hash binds it, and the
    result tells the agent so in ``requires_hold`` and in ``hold_note``."""
    result = _plan(monkeypatch)
    record = _record(configured)

    assert record["recipe"]["requires_hold"] is True, record["recipe"]
    assert compute_plan_hash(record) == record["plan_hash"]
    assert result["requires_hold"] is True, result
    assert result["hold_note"] == HOLD_NOTE, result


# ---- the apply -------------------------------------------------------------


def test_apply_without_hold_refuses_and_writes_nothing(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan of this recipe is refused without ``hold=true``, and the refusal
    comes before the router is asked: the change script is never run."""
    calls = _ready_to_apply(configured, monkeypatch)

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().apply("quasar", SID, hold=False)

    assert str(exc.value) == APPLY_REFUSAL
    assert calls == []


def test_apply_with_hold_goes_past_the_refusal(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With ``hold=true`` the same plan is applied: the change script runs with
    the hold flag and the change stays armed for the owner's test."""
    calls = _ready_to_apply(configured, monkeypatch)

    result = server.NewtonService().apply("quasar", SID, hold=True)

    assert calls, result
    assert calls[0][0] == "apply", calls
    assert "--hold" in calls[0], calls
    assert result["result"] == "held", result


# ---- the no-install mode ----------------------------------------------------


def test_a_no_install_device_is_refused_the_recipe(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the installed mode can leave a change armed and confirm it later, so
    this recipe is refused on a router Newton cannot install on, before any
    device call."""
    from newton_mcp.openwrt import noinstall_flow

    def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a recipe that requires a hold must not reach the device")

    monkeypatch.setattr(server.NewtonService, "read", fail_if_called)
    monkeypatch.setattr(server.NewtonService, "run_script", fail_if_called)
    monkeypatch.setattr(server.NewtonService, "plan", fail_if_called)
    monkeypatch.setattr(noinstall_flow, "plan", fail_if_called)

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "lab-r1", RECIPE_ID, values=None, **explained(BATCH)
        )

    assert str(exc.value) == NO_INSTALL_REFUSAL


# ---- the second dropbear section --------------------------------------------


def test_a_second_dropbear_section_refuses_the_plan_and_stages_nothing(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A router that holds ``dropbear.@dropbear[1]`` is refused the plan: the
    recipe turns passwords off on the first dropbear section only, so a second
    one would keep password logins while the checks still pass.  The read
    answered exit 0, so the plan is refused and nothing is staged."""
    calls = _fake_plan_lanes(
        monkeypatch, _fake_read_with_second_dropbear(_read_answer(0, "dropbear"))
    )

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=None, **explained(BATCH)
        )

    assert str(exc.value) == SECOND_DROPBEAR_REFUSAL
    assert calls == []
    assert not list((configured / "state" / "plans").glob("*.json"))


def test_a_router_without_a_second_dropbear_section_is_planned(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that answers exit 1 with nothing on stdout means the path is not
    there, so the plan goes on and the change is staged."""
    calls = _fake_plan_lanes(
        monkeypatch, _fake_read_with_second_dropbear(_read_answer(1))
    )

    result = server.NewtonService().plan_recipe(
        "quasar", RECIPE_ID, values=None, **explained(BATCH)
    )

    assert result["session_id"] == SID, result
    assert result["recipe"] == RECIPE_ID, result
    assert calls, result
    assert calls[0][0] == "plan", calls
    assert _record(configured)["session_id"] == SID


def test_a_second_dropbear_read_that_fails_refuses_the_plan(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that answers another exit code (127: the router program is not
    there) is not an answer Newton can read as "absent", so the plan is
    refused and nothing is staged."""
    calls = _fake_plan_lanes(
        monkeypatch, _fake_read_with_second_dropbear(_read_answer(127))
    )

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=None, **explained(BATCH)
        )

    assert str(exc.value) == UNCHECKABLE_REFUSAL
    assert calls == []
    assert not list((configured / "state" / "plans").glob("*.json"))


def test_a_second_dropbear_read_without_an_exit_code_refuses_the_plan(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that carries no exit code at all is not an answer Newton can read
    as "absent", so the plan is refused and nothing is staged."""
    calls = _fake_plan_lanes(
        monkeypatch, _fake_read_with_second_dropbear(_read_answer(None))
    )

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=None, **explained(BATCH)
        )

    assert str(exc.value) == UNCHECKABLE_REFUSAL
    assert calls == []
    assert not list((configured / "state" / "plans").glob("*.json"))


def test_a_second_dropbear_read_that_answers_exit_1_with_text_refuses_the_plan(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that answers exit 1 WITH text on stdout is refused the plan.

    Only "exit 1 and nothing on stdout" means the path is not there.  A read
    that failed its own way (here ``uci`` answers exit 1 and says
    ``uci: Parse error``) is not an answer Newton can read as "absent", so
    the plan is refused and nothing is staged.  What the router sent is never
    shown: the refusal names the path only, and the text is not in it.
    """
    calls = _fake_plan_lanes(
        monkeypatch,
        _fake_read_with_second_dropbear(_read_answer(1, "uci: Parse error")),
    )

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=None, **explained(BATCH)
        )

    assert str(exc.value) == UNCHECKABLE_REFUSAL
    assert "uci: Parse error" not in str(exc.value)
    assert calls == []
    assert not list((configured / "state" / "plans").glob("*.json"))


def test_a_second_dropbear_read_that_answers_exit_1_with_whitespace_refuses_the_plan(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that answers exit 1 with only a newline on stdout is refused.

    What the code does today, pinned: the check is ``exit_code != 1 or
    _read_text(stdout)`` and the text is never stripped, so a stdout of
    ``"\\n"`` is a non-empty string, it is truthy, and the read is refused.
    Only a stdout that is exactly empty counts as absent; whitespace alone
    is refused like any other text, and nothing is staged.
    """
    calls = _fake_plan_lanes(
        monkeypatch, _fake_read_with_second_dropbear(_read_answer(1, "\n"))
    )

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=None, **explained(BATCH)
        )

    assert str(exc.value) == UNCHECKABLE_REFUSAL
    assert calls == []
    assert not list((configured / "state" / "plans").glob("*.json"))

