"""The ssh-hardening recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is the recipe it says it is;
* one golden test with every default (no values given at all): the exact
  ``uci_batch`` and the exact probes;
* one golden test with every value given: every value lands in its own
  line of the batch and in its own probe;
* every golden batch is accepted by the touched check the plan path runs
  on the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a value its kind refuses is refused by the name of its param, and the
  value itself is never echoed;
* the recipe checks port 22 only: it takes no port param, and a value
  named ``port`` is refused as a name the recipe does not have;
* on a router Newton cannot install on, the change becomes an owner
  script.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from exhelp import explained

import newton_mcp.server as server

from newton_mcp.openwrt import noinstall_checks
from newton_mcp import probes
from newton_mcp import recipes as recipes_mod
from newton_mcp.openwrt import touched
from newton_mcp.recipes import RecipeError
import release_answers


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "profiles" / "openwrt" / "manifest.toml"

#: The id of the recipe: the file stem and the ``id`` key are the same.
RECIPE_ID = "ssh-hardening"

#: The values of the second golden test: a full set, every param given.
VALUES: dict[str, str] = {
    "net": "lab",
    "tries": "5",
    "idle": "300",
}


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve(values: dict[str, str] | None = None) -> dict:
    """The recipe of the repo, resolved with the values given (every
    default of the file when none are given)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, values)


# ---- the golden batches -------------------------------------------------------


#: The batch of the recipe with every default: no value is given at all.
DEFAULT_BATCH = """\
set dropbear.@dropbear[0].Interface='lan'
set dropbear.@dropbear[0].MaxAuthTries='3'
set dropbear.@dropbear[0].IdleTimeout='600'
"""

#: The probes of the recipe with every default: both listen probes read
#: port 22, the only port this recipe checks, and the batch writes no port.
DEFAULT_PROBES = [
    ["listen", "tcp", "wildcard", "22", "dropbear", "absent"],
    ["listen", "tcp", "any", "22", "dropbear", "present"],
    ["proc-args", "dropbear", "-T 3"],
    ["proc-args", "dropbear", "-I 600"],
]

#: The batch of the recipe with every value given.
VALUES_BATCH = """\
set dropbear.@dropbear[0].Interface='lab'
set dropbear.@dropbear[0].MaxAuthTries='5'
set dropbear.@dropbear[0].IdleTimeout='300'
"""

#: The probes of the recipe with every value given: the listen probes
#: still read port 22, whatever values the params carry.
VALUES_PROBES = [
    ["listen", "tcp", "wildcard", "22", "dropbear", "absent"],
    ["listen", "tcp", "any", "22", "dropbear", "present"],
    ["proc-args", "dropbear", "-T 5"],
    ["proc-args", "dropbear", "-I 300"],
]

#: The values each golden batch resolves with, by the name of the golden.
GOLDEN_VALUES: dict[str, dict[str, str] | None] = {
    "every default": None,
    "every value given": VALUES,
}


# ---- the file -----------------------------------------------------------------


def test_the_ssh_hardening_recipe_loads() -> None:
    """The recipe file of the repo loads: a file that does not load is
    listed with its error and never planned."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1
    assert sorted(recipe["params"]) == ["idle", "net", "tries"]
    assert len(recipe["steps"]) == 1
    assert len(recipe["checks"]) == 4
    assert recipe["requires_unset"] == ["dropbear.@dropbear[1]"]


# ---- the golden batches -------------------------------------------------------


def test_the_golden_batch_with_every_default() -> None:
    """The recipe resolves to the exact batch and the exact probes when no
    value is given at all.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.  Both listen probes read port 22, the only port
    this recipe checks, and the batch writes no port.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == DEFAULT_BATCH
    assert resolved["probes"] == DEFAULT_PROBES
    assert "Port" not in resolved["uci_batch"]


def test_the_golden_batch_with_every_value_given() -> None:
    """With every value given, each one lands in its own line of the batch
    and in its own probe: the interface in the Interface line, the tries
    and the idle seconds in their own lines and in their own proc-args
    probe.  The two listen probes still read port 22: the recipe checks
    port 22 only, whatever values are given.
    """
    resolved = _resolve(VALUES)

    assert resolved["uci_batch"] == VALUES_BATCH
    assert resolved["probes"] == VALUES_PROBES

    lines = resolved["uci_batch"].splitlines()
    assert lines == [
        "set dropbear.@dropbear[0].Interface='lab'",
        "set dropbear.@dropbear[0].MaxAuthTries='5'",
        "set dropbear.@dropbear[0].IdleTimeout='300'",
    ]
    assert ["listen", "tcp", "wildcard", "22", "dropbear", "absent"] \
        in resolved["probes"]
    assert ["listen", "tcp", "any", "22", "dropbear", "present"] \
        in resolved["probes"]
    assert ["proc-args", "dropbear", "-T 5"] in resolved["probes"]
    assert ["proc-args", "dropbear", "-I 300"] in resolved["probes"]


# ---- the plan path's touched check ---------------------------------------------


@pytest.mark.parametrize("golden", sorted(GOLDEN_VALUES))
def test_every_golden_batch_passes_the_touched_check(golden: str) -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts every golden batch, the seal does
    not refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve(GOLDEN_VALUES[golden])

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


# ---- the values a recipe may take ----------------------------------------------


#: A value each kind refuses, by the param it is given for: an int below
#: its min, an int above its max, and a name that is not a UCI section
#: name.
REFUSED_VALUES: tuple[tuple[str, str], ...] = (
    ("tries", "0"),
    ("tries", "11"),
    ("idle", "59"),
    ("net", "my lan"),
)


@pytest.mark.parametrize("param,value", REFUSED_VALUES)
def test_a_value_its_kind_refuses_is_refused_by_the_name_of_its_param(
    param: str, value: str
) -> None:
    """A value outside the range the recipe gives, or one that is not a
    UCI section name, is refused, and the refusal names the param, never
    the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, **{param: value}))

    message = str(exc.value)
    assert param in message, message
    assert value not in message, message


def test_a_port_value_is_refused_as_a_name_the_recipe_does_not_have() -> None:
    """The recipe checks port 22 only and declares no port param: a value
    named ``port`` given to the resolve call is refused the way the
    resolver refuses any name the recipe does not have, and the message
    is the resolver's own.
    """
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, port="2222"))

    assert str(exc.value) == "value name(s) not in this recipe: port"


# ---- the no-install decision ----------------------------------------------------


def test_the_no_install_decision_of_ssh_hardening_is_not_auto() -> None:
    """A change to the SSH service is not on the list Newton applies
    itself: the change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="high")

    assert auto is False, reason


# ---- the second dropbear section ------------------------------------------------
#
# The recipe changes the first dropbear section only, and its checks read
# port 22 only: a second SSH server on another port would still answer on
# every interface while every check passes.  So, like ssh-key-only, the
# recipe needs ``dropbear.@dropbear[1]`` absent.

#: The read the ``requires_unset`` key of the recipe makes at plan time.
SECOND_DROPBEAR_READ = "uci get dropbear.@dropbear[1]"

#: The refusal of a router that holds a second dropbear section.
SECOND_DROPBEAR_REFUSAL = (
    f"recipe {RECIPE_ID}: dropbear.@dropbear[1] exists on the router, and "
    "this recipe needs it absent; nothing planned"
)

SID = "fd595e20f2cd6c2b928fe3156f82d5db"

#: What the faked router answers when the change is staged.
PLAN_OUTPUT = (
    "BACKUP /tmp/fake.tar.gz (2 config files)\n"
    f"STAGED session={SID}\n"
    f"BASEHASH {'8' * 64}\n"
    f"PROBES 4 {'1' * 64}\n"
    "PROFILE lab\n"
    "SECTION dhcp cfg01 dnsmasq dnsmasq\n"
    "LEASH wan-rule firewall.wan_rule\n"
    "APPROVAL not-required\n"
    f"PLANDIGEST {'3' * 64}\n"
    "----- diff -----\n"
    "dropbear.@dropbear[0].Interface='lan'\n"
    "----------------\n"
)


@pytest.fixture
def configured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An inventory with one installed lab router."""
    inventory = tmp_path / "devices.toml"
    inventory.write_text(
        '[devices.quasar]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'
        'profile = "lab"\nlab = true\n'
    )
    inventory.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _read_answer(exit_code: int, text: str = "") -> dict[str, Any]:
    """One answer of the read lane."""
    out = {"kind": "untrusted-device-data", "source": "quasar:read", "text": text}
    err = {"kind": "untrusted-device-data", "source": "quasar:read", "text": ""}
    return {"exit_code": exit_code, "stdout": out, "stderr": err, "truncated": False}


def _fake_plan_lanes(
    monkeypatch: pytest.MonkeyPatch, second_dropbear: dict[str, Any]
) -> tuple[list[tuple[str, ...]], list[str]]:
    """Fake the change script and the read lane; return the script calls and
    the reads.  The second-dropbear read answers as given, every other read
    answers "not there"."""
    calls: list[tuple[str, ...]] = []
    reads: list[str] = []

    def fake_run(self: Any, device: Any, *args: str, **kwargs: Any) -> Any:
        calls.append(args)
        out = PLAN_OUTPUT if args[0] == "plan" else ""
        return subprocess.CompletedProcess(list(args), 0, out, "")

    def fake_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
        reads.append(command)
        if command == SECOND_DROPBEAR_READ:
            return second_dropbear
        return _read_answer(1)

    monkeypatch.setattr(server.NewtonService, "run_script", fake_run)
    # the release read answers the measured bytes of a 25.12.5 router
    monkeypatch.setattr(server.NewtonService, "read", release_answers.with_release(fake_read))
    return calls, reads


def test_a_second_dropbear_section_refuses_the_plan_and_stages_nothing(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``uci get dropbear.@dropbear[1]`` answers exit 0: the section is
    there, so the plan is refused, the change script is never run and no
    plan record is written."""
    calls, reads = _fake_plan_lanes(monkeypatch, _read_answer(0, "dropbear"))

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=None, **explained(DEFAULT_BATCH)
        )

    assert str(exc.value) == SECOND_DROPBEAR_REFUSAL
    assert SECOND_DROPBEAR_READ in reads, reads
    assert calls == []
    assert not list((configured / "state" / "plans").glob("*.json"))


def test_a_router_without_a_second_dropbear_section_is_planned(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The read answers exit 1 with nothing on stdout: the section is not
    there, so the plan goes on and the change is staged."""
    calls, reads = _fake_plan_lanes(monkeypatch, _read_answer(1))

    result = server.NewtonService().plan_recipe(
        "quasar", RECIPE_ID, values=None, **explained(DEFAULT_BATCH)
    )

    assert result["session_id"] == SID, result
    assert SECOND_DROPBEAR_READ in reads, reads
    assert calls and calls[0][0] == "plan", calls
