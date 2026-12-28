"""A recipe's ``requires_set`` paths on a router Newton cannot install on.

``newton_plan_recipe`` checks the two preconditions of a recipe before
anything is planned: the packages it needs, and the UCI paths that must
hold a value.  A router Newton cannot install on cannot have its
packages read (that mode refuses ``apk`` by name), so they are never
checked there and the result says so; the UCI paths CAN be read, over
the router's own web API, so they are checked in both modes and refuse
with the same message: the owner's own command.

The read lane is faked here.  What a real session on a router answers is
pinned by the read lane's own tests; these tests pin the plan path: the
commands it asks for, what it does with the answer, and that nothing is
planned when the answer is not a value.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest

from exhelp import explained

import newton_mcp.server as server
import newton_mcp.service.plan as service_plan
from newton_mcp.openwrt import noinstall_flow
from newton_mcp.openwrt import noinstall_read
from newton_mcp import recipes as recipes_mod
from newton_mcp import redact as _redact
from noinstall_fakes import FakeRouter
from test_recipe_files import VALUES as SHIPPED_VALUES
import release_answers


SID = "fd595e20f2cd6c2b928fe3156f82d5db"

#: The manifest of the repo: the recipes it ships sit next to it.
REPO_MANIFEST = (
    Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "manifest.toml"
)

#: The values of the shipped recipe that deletes a forwarding.
ZONE_VALUES = {"zone": "guest"}

#: The path that recipe needs to find, and the one command that reads it.
ZONE_PATH = "firewall.guest_fwd.dest"
ZONE_READ = f"uci get {ZONE_PATH}"

#: The path the shipped tunnel recipe needs to find, and the fingerprint
#: the real read lane answers with for a secret-looking option.
WG_PATH = "network.wg0.private_key"
WG_READ = f"uci get {WG_PATH}"
WG_REDACTED_VALUE = "<redacted:0123abcd>"

#: A recipe that needs nothing to be there already: no packages and no
#: ``requires_set``, so no precondition read at all.
PLAIN_RECIPE_ID = "plain-set"

PLAIN_RECIPE = '''id = "plain-set"
title = "Plain set"
summary = "One section that needs nothing to be there already."
platform = "openwrt"
version = 1
risk = "LOW: adds one line; nothing else changes."

[params.name]
kind = "name"
help = "UCI section name"

[[steps]]
kind = "uci"
text = """
set dhcp.{name}=host
"""
'''

PLAIN_VALUES = {"name": "laptop"}
PLAIN_BATCH = "set dhcp.laptop=host\n"


# ---- the fakes -------------------------------------------------------------


def _read_result(text: str, exit_code: int = 0, stderr: str = "") -> dict:
    """One read's answer, in the shape both lanes return."""
    return {
        "exit_code": exit_code,
        "stdout": {"kind": "untrusted-device-data", "source": "router:read", "text": text},
        "stderr": {"kind": "untrusted-device-data", "source": "router:read", "text": stderr},
        "truncated": False,
    }


def _fake_read(calls, *, set_paths=(), value="lan", installed=(), error=None):
    """A read lane that records every command and answers the two forms
    the recipe path uses: an installed package, and a path that holds a
    value.  A path outside ``set_paths`` answers what the router's own
    web API answers for an entry that is not there: exit 1, no output."""

    def fake_read(self, device_name, command):
        calls.append(command)
        if command == "ubus call system board":
            # the release read: the measured answer of a 25.12.5 router
            return release_answers.read_result(release_answers.BOARD_TEXT)
        if error is not None:
            raise error
        if command.startswith("apk list -I "):
            package = command[len("apk list -I "):]
            if package in installed:
                return _read_result(
                    f"{package}-1.0-r1 x86_64 {{origin}} (GPL) [installed]\n"
                )
            return _read_result("", exit_code=1)
        if command.startswith(("uci get ", "uci show ")):
            path = command.split(" ", 2)[2]
            if path in set_paths:
                return _read_result(f"{value}\n")
            return _read_result("", exit_code=1, stderr="uci: Entry not found\n")
        return _read_result("", exit_code=1)

    return fake_read


def _fake_read_answer(calls, answer):
    """A read lane that records every command and answers every one of
    them with the same answer, whatever the command."""

    def fake_read(self, device_name, command):
        calls.append(command)
        if command == "ubus call system board":
            # the release read: the measured answer of a 25.12.5 router
            return release_answers.read_result(release_answers.BOARD_TEXT)
        return answer

    return fake_read


def _fake_read_answers(calls, answers, *, installed=()):
    """A read lane that records every command and answers it from
    ``answers``, a map of command to read result.  A package read answers as
    installed for a package in ``installed``; anything else answers what the
    router's own web API answers for an entry that is not there: exit 1, no
    output, and for a ``uci`` read the "Entry not found" text on stderr."""

    def fake_read(self, device_name, command):
        calls.append(command)
        if command == "ubus call system board":
            # the release read: the measured answer of a 25.12.5 router
            return release_answers.read_result(release_answers.BOARD_TEXT)
        if command in answers:
            return dict(answers[command])
        if command.startswith("apk list -I "):
            package = command[len("apk list -I "):]
            if package in installed:
                return _read_result(
                    f"{package}-1.0-r1 x86_64 {{origin}} (GPL) [installed]\n"
                )
            return _read_result("", exit_code=1)
        if command.startswith(("uci get ", "uci show ")):
            return _read_result("", exit_code=1, stderr="uci: Entry not found\n")
        return _read_result("", exit_code=1)

    return fake_read


def _scrubbed_read_answer(raw: str, path: str = WG_PATH) -> dict:
    """The answer of a read whose router output was ``raw``: what the read
    lane itself makes of it for ``uci get <path>``, so that no fingerprint is
    ever written in this file."""
    stdout, _stderr, _truncated = server.scrub_read_text(
        ["uci", "get", path], raw, ""
    )
    return _read_result(stdout)


def _fake_installed_plan_recording(calls):
    """The installed flow's plan, recording what it was handed."""

    def fake_plan(self, *args, **kwargs):
        calls.append((args, kwargs))
        return {"session_id": SID, "plan_hash": "0" * 64}

    return fake_plan


def _fake_noinstall_plan(calls):
    """The no-install flow's plan, recording what it was handed."""

    def fake_plan(svc, device_name, uci_batch, window_s=180, **kwargs):
        calls.append((device_name, uci_batch, kwargs))
        return {"session_id": SID, "plan_hash": "0" * 64, "mode": "auto"}

    return fake_plan


def _fake_installed_plan(self, *args, **kwargs):
    """The installed flow's plan: nothing reaches a router here."""
    return {"session_id": SID, "plan_hash": "0" * 64}


def _resolve(recipe_id: str, values: dict[str, str]) -> dict:
    """The recipe of the repo, resolved with the values given."""
    recipe = recipes_mod.load_recipe(recipe_id)
    return recipes_mod.resolve(recipe, values)


# ---- fixtures --------------------------------------------------------------


@pytest.fixture
def configured(tmp_path, monkeypatch):
    """An inventory with one installed router and one no-install router."""
    # A synthetic pin (the sha256 of a fixed string): the shape matters,
    # the value does not, and no lab certificate belongs in git.
    pin = base64.b64encode(
        hashlib.sha256(b"newton-noinstall-test-pin").digest()
    ).decode()
    pw_file = tmp_path / "rpcd-password"
    pw_file.write_text("synthetic-password\n", encoding="utf-8")
    pw_file.chmod(0o600)
    inventory = tmp_path / "devices.toml"
    inventory.write_text(
        '[devices.quasar]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'
        '[devices.lab-r1]\nplatform = "openwrt"\nhost = "192.0.2.2"\nuser = "root"\n'
        'access = "no-install"\n'
        f'rpcd_password_file = "{pw_file}"\n'
        f'https_spki = "{pin}"\n'
    )
    inventory.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


@pytest.fixture
def shipped_recipes(configured, monkeypatch):
    """The recipes the repo ships, in the inventory's own router."""
    monkeypatch.setenv("NEWTON_MANIFEST", str(REPO_MANIFEST))
    return configured


@pytest.fixture
def plain_recipe(configured, monkeypatch):
    """A recipe that needs no precondition, in a recipes dir of its own."""
    profiles = configured / "profiles" / "openwrt"
    recipes = profiles / "recipes"
    recipes.mkdir(parents=True, exist_ok=True)
    manifest = profiles / "manifest.toml"
    manifest.write_text("", encoding="utf-8")
    monkeypatch.setenv("NEWTON_MANIFEST", str(manifest))
    (recipes / f"{PLAIN_RECIPE_ID}.toml").write_text(PLAIN_RECIPE, encoding="utf-8")
    return recipes


# ---- the paths a no-install router must hold --------------------------------


def test_a_no_install_router_missing_a_required_path_is_refused_with_the_owner_command(
    shipped_recipes, monkeypatch
) -> None:
    """A router Newton cannot install on that does not hold a path the
    recipe needs is refused with the owner's own command, and nothing is
    planned: the answer of the read lane decides, not the mode."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(server.NewtonService, "read", _fake_read(reads))
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert result["error"] == (
        f"recipe zone-no-internet: {ZONE_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


def test_a_no_install_router_holding_the_required_path_plans(
    shipped_recipes, monkeypatch
) -> None:
    """A router Newton cannot install on that holds the path the recipe
    needs gets the plan: the batch goes to the no-install flow, and the
    result says nothing was left unchecked (the recipe needs no package)."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read(reads, set_paths=(ZONE_PATH,), value="lan"),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert planned, planned
    assert planned[0][0] == "lab-r1"
    assert planned[0][1] == resolved["uci_batch"]
    assert result["preconditions_unchecked"] == [], result


def test_the_no_install_read_is_a_uci_get_of_exactly_the_required_paths(
    shipped_recipes, monkeypatch
) -> None:
    """The no-install precondition is one ``uci get`` per ``requires_set``
    path, the firewall's default for a recipe that keeps networks apart, and
    nothing else: no package read, which that mode refuses by name."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read(reads, set_paths=(ZONE_PATH,), value="lan"),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert reads == [
        "ubus call system board", ZONE_READ, "uci get firewall.@defaults[0].forward",
    ], reads


def test_a_no_install_wireguard_checks_the_key_path_and_leaves_the_packages_unchecked(
    shipped_recipes, monkeypatch
) -> None:
    """The shipped tunnel recipe needs a key on the router and two
    packages: the key path is read on a router Newton cannot install on
    (the lane answers a fingerprint for a secret-looking option, which
    counts as set), the packages are not read and the result says so.

    With that path unset the plan is refused with the owner's command
    and nothing is planned.
    """
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read(reads, set_paths=(WG_PATH,), value=WG_REDACTED_VALUE),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    values = SHIPPED_VALUES["wireguard"]
    resolved = _resolve("wireguard", values)
    result = server.newton_plan_recipe(
        "lab-r1", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    assert reads == ["ubus call system board", WG_READ, "uci show network.wg_peer"], reads
    assert planned, planned
    assert planned[0][1] == resolved["uci_batch"]
    assert result["preconditions_unchecked"] == [
        "wireguard-tools",
        "kmod-wireguard",
    ], result

    # the same recipe with the key path unset: refused, nothing planned
    planned.clear()
    monkeypatch.setattr(server.NewtonService, "read", _fake_read(reads))

    result = server.newton_plan_recipe(
        "lab-r1", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    # the answer of a tool is redacted, and the owner's command names a
    # secret-looking option: the refusal is compared as the owner sees it
    assert result["error"] == _redact.redact_text(
        f"recipe wireguard: {WG_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


def test_a_no_install_read_that_cannot_reach_the_router_refuses_the_plan(
    shipped_recipes, monkeypatch
) -> None:
    """A read that cannot reach the router refuses the plan with the
    lane's own reason: it is never read as a path that holds a value,
    and nothing is planned (fail closed)."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read(
            reads, error=server.NewtonError("the router could not be reached")
        ),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert result["error"] == "the router could not be reached", result
    assert planned == [], planned


def test_a_recipe_without_requires_set_makes_no_read_on_a_no_install_router(
    plain_recipe, monkeypatch
) -> None:
    """A recipe that needs nothing reads nothing: the read lane is never
    called, the plan goes to the no-install flow, and the result says
    nothing was left unchecked."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(server.NewtonService, "read", _fake_read(reads))
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    result = server.newton_plan_recipe(
        "lab-r1", PLAIN_RECIPE_ID, values=PLAIN_VALUES,
        **explained(PLAIN_BATCH),
    )

    # the release read, and no read of the recipe's own
    assert reads == ["ubus call system board"], reads
    assert planned, planned
    assert planned[0][1] == PLAIN_BATCH
    assert result["preconditions_unchecked"] == [], result


# ---- the installed mode is unchanged ---------------------------------------


def test_the_installed_path_still_checks_packages_then_paths_in_order(
    shipped_recipes, monkeypatch
) -> None:
    """On an installed router the packages are read first and the paths
    after them, in that order, and a missing package still refuses the
    plan before any path is read."""
    reads: list[str] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read(
            reads,
            set_paths=(WG_PATH,),
            value=WG_REDACTED_VALUE,
            installed=("wireguard-tools", "kmod-wireguard"),
        ),
    )
    monkeypatch.setattr(server.NewtonService, "plan", _fake_installed_plan)

    values = SHIPPED_VALUES["wireguard"]
    resolved = _resolve("wireguard", values)
    server.newton_plan_recipe(
        "quasar", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    assert reads == [
        "ubus call system board",
        "apk list -I wireguard-tools",
        "apk list -I kmod-wireguard",
        WG_READ,
        "uci get network.wg_peer",
    ], reads

    # a package the router lacks refuses before any path is read
    reads.clear()
    monkeypatch.setattr(server.NewtonService, "read", _fake_read(reads))

    result = server.newton_plan_recipe(
        "quasar", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    assert reads == [
        "ubus call system board",
        "apk list -I wireguard-tools",
        "apk list -I kmod-wireguard",
    ], reads
    assert result["error"] == (
        "recipe wireguard: the router needs package(s) wireguard-tools, "
        "kmod-wireguard; the owner runs: apk add wireguard-tools "
        "kmod-wireguard; nothing planned"
    ), result


def test_the_no_install_refusal_text_equals_the_installed_one(
    shipped_recipes, monkeypatch
) -> None:
    """The same unset path refuses with the same words in both modes: the
    owner reads one refusal, whichever router it came from."""
    planned: list[tuple] = []
    monkeypatch.setattr(server.NewtonService, "read", _fake_read([]))
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))
    monkeypatch.setattr(server.NewtonService, "plan", _fake_installed_plan)

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    installed = server.newton_plan_recipe(
        "quasar", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )
    no_install = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert no_install["error"] == installed["error"], (no_install, installed)
    assert installed["error"] == (
        f"recipe zone-no-internet: {ZONE_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), installed


# ---- what the router answered decides "not set" ----------------------------


def test_a_read_that_failed_is_not_set_even_when_it_printed_a_value(
    shipped_recipes, monkeypatch
) -> None:
    """A read whose exit code says the command failed is refused as a path
    that is not set, whatever it printed: a failed read is never taken for
    a value the router holds, and nothing is planned."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read_answer(reads, _read_result("lan\n", exit_code=1)),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert reads == ["ubus call system board", ZONE_READ], reads
    assert result["error"] == (
        f"recipe zone-no-internet: {ZONE_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


@pytest.mark.parametrize("printed", ["", " \n\t\n"], ids=["nothing", "whitespace"])
def test_a_read_that_printed_no_value_is_not_set_whatever_its_exit_code(
    shipped_recipes, monkeypatch, printed: str
) -> None:
    """A read that answers a clean exit code but prints no value is refused
    as a path that is not set: empty output and whitespace-only output are
    both no value, and nothing is planned."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read_answer(reads, _read_result(printed)),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert reads == ["ubus call system board", ZONE_READ], reads
    assert result["error"] == (
        f"recipe zone-no-internet: {ZONE_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


def test_a_read_without_an_exit_code_is_not_set_even_when_it_printed_a_value(
    shipped_recipes, monkeypatch
) -> None:
    """A read that carries no exit code at all is refused as a path that is
    not set, whatever it printed: an answer whose outcome Newton cannot
    read is never taken for a value the router holds, and nothing is
    planned."""
    reads: list[str] = []
    planned: list[tuple] = []
    answer = _read_result("lan\n")
    del answer["exit_code"]
    monkeypatch.setattr(
        server.NewtonService, "read", _fake_read_answer(reads, answer)
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **explained(resolved["uci_batch"]),
    )

    assert reads == ["ubus call system board", ZONE_READ], reads
    assert result["error"] == (
        f"recipe zone-no-internet: {ZONE_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


def test_an_option_that_exists_but_is_empty_is_not_set_on_a_no_install_router(
    shipped_recipes, monkeypatch
) -> None:
    """An option that is there but holds nothing (`option private_key ''`)
    answers a clean exit code and a bare newline, which the read lane turns
    into the placeholder of an empty value.  That is no value: the plan is
    refused with the owner's command, and nothing is planned."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read_answers(reads, {WG_READ: _scrubbed_read_answer("\n")}),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))

    values = SHIPPED_VALUES["wireguard"]
    resolved = _resolve("wireguard", values)
    result = server.newton_plan_recipe(
        "lab-r1", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    assert reads == ["ubus call system board", WG_READ], reads
    assert result["error"] == _redact.redact_text(
        f"recipe wireguard: {WG_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


def test_an_option_that_exists_but_is_empty_is_not_set_on_an_installed_router(
    shipped_recipes, monkeypatch
) -> None:
    """The same on an installed router: with both packages there, a key path
    that is there but holds nothing still refuses the plan with the owner's
    command, and nothing is planned."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read_answers(
            reads,
            {WG_READ: _scrubbed_read_answer("\n")},
            installed=("wireguard-tools", "kmod-wireguard"),
        ),
    )
    monkeypatch.setattr(
        server.NewtonService, "plan", _fake_installed_plan_recording(planned)
    )

    values = SHIPPED_VALUES["wireguard"]
    resolved = _resolve("wireguard", values)
    result = server.newton_plan_recipe(
        "quasar", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    assert reads == [
        "ubus call system board",
        "apk list -I wireguard-tools",
        "apk list -I kmod-wireguard",
        WG_READ,
    ], reads
    assert result["error"] == _redact.redact_text(
        f"recipe wireguard: {WG_PATH} is not set; the owner runs on "
        f"the router: {resolved['owner_command']}; nothing planned"
    ), result
    assert planned == [], planned


def test_an_option_that_holds_a_value_is_still_set_in_both_modes(
    shipped_recipes, monkeypatch
) -> None:
    """A key path that holds a value answers the placeholder of that value,
    and that is a value: both modes go on to plan."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(
        server.NewtonService,
        "read",
        _fake_read_answers(
            reads,
            {WG_READ: _scrubbed_read_answer("a-value-the-router-holds\n")},
            installed=("wireguard-tools", "kmod-wireguard"),
        ),
    )
    monkeypatch.setattr(noinstall_flow, "plan", _fake_noinstall_plan(planned))
    monkeypatch.setattr(
        server.NewtonService, "plan", _fake_installed_plan_recording(planned)
    )

    values = SHIPPED_VALUES["wireguard"]
    resolved = _resolve("wireguard", values)
    no_install = server.newton_plan_recipe(
        "lab-r1", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )
    installed = server.newton_plan_recipe(
        "quasar", "wireguard", values=values,
        **explained(resolved["uci_batch"]),
    )

    assert "error" not in no_install, no_install
    assert "error" not in installed, installed
    assert no_install["preconditions_unchecked"] == [
        "wireguard-tools",
        "kmod-wireguard",
    ], no_install
    assert reads == [
        "ubus call system board",
        WG_READ,
        "uci show network.wg_peer",
        "ubus call system board",
        "apk list -I wireguard-tools",
        "apk list -I kmod-wireguard",
        WG_READ,
        "uci get network.wg_peer",
    ], reads
    assert planned, planned


# ---- the owner's yes comes before the router is read ------------------------


def test_a_request_without_the_owners_yes_never_reaches_the_router(
    shipped_recipes, monkeypatch
) -> None:
    """A plan request without the owner's yes in the chat is refused before
    the router is contacted at all: the fake router records no login and no
    read, and the refusal is the owner's-confirmation message the no-install
    flow answers with.

    The path the recipe needs is one the fake router holds, so the only
    reason left to refuse is the missing yes.
    """
    router = FakeRouter(answers={("uci", "get"): {"value": "lan"}})
    monkeypatch.setattr(
        noinstall_read, "default_client_factory", lambda _device: router
    )

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **{**explained(resolved["uci_batch"]), "owner_confirmed_in_chat": False},
    )

    assert result["error"] == _redact.redact_text(
        server.OWNER_CONFIRMATION_HELP
    ), result
    assert router.logins == [], router.logins
    assert router.calls == [], router.calls



def test_a_live_grant_lets_the_no_install_flow_decide_the_waiver(
    shipped_recipes, monkeypatch
) -> None:
    """With no chat yes but a live grant on disk, plan_recipe does not refuse
    up front: whether the grant covers the change can depend on the section
    types the router holds, which only the no-install flow reads.  So the
    request reaches that flow (here a fake that records the call) instead of
    being refused with the owner's-confirmation message before the read."""
    router = FakeRouter(answers={
        ("uci", "get"): lambda _obj, _fn, args: {
            "value": "REJECT" if args.get("section") == "@defaults[0]" else "wan"
        },
    })
    monkeypatch.setattr(
        noinstall_read, "default_client_factory", lambda _device: router
    )
    monkeypatch.setattr(service_plan, "_grant_can_waive_chat", lambda _device: True)
    monkeypatch.setattr(server, "_grant_waives_chat", lambda *_a, **_k: False)
    reached: list[str] = []

    def fake_flow_plan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        reached.append("noinstall_flow.plan")
        return {"session_id": "0" * 32}

    monkeypatch.setattr(noinstall_flow, "plan", fake_flow_plan)

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "lab-r1", "zone-no-internet", values=ZONE_VALUES,
        **{**explained(resolved["uci_batch"]), "owner_confirmed_in_chat": False},
    )

    assert result.get("error") != _redact.redact_text(
        server.OWNER_CONFIRMATION_HELP
    ), result
    assert reached == ["noinstall_flow.plan"], (reached, result)


def test_a_request_without_the_owners_yes_never_reaches_an_installed_router(
    shipped_recipes, monkeypatch
) -> None:
    """An installed router is not read before the owner's yes either: without
    a chat yes and without a live grant that could waive it, the request is
    refused with the owner's-confirmation message, the read lane records no
    read at all, and nothing is planned."""
    reads: list[str] = []
    planned: list[tuple] = []
    monkeypatch.setattr(server.NewtonService, "read", _fake_read(reads))
    monkeypatch.setattr(service_plan, "_grant_can_waive_chat", lambda _device: False)
    monkeypatch.setattr(
        server.NewtonService, "plan", _fake_installed_plan_recording(planned)
    )

    resolved = _resolve("zone-no-internet", ZONE_VALUES)
    result = server.newton_plan_recipe(
        "quasar", "zone-no-internet", values=ZONE_VALUES,
        **{**explained(resolved["uci_batch"]), "owner_confirmed_in_chat": False},
    )

    assert result["error"] == _redact.redact_text(
        server.OWNER_CONFIRMATION_HELP
    ), result
    assert reads == [], reads
    assert planned == [], planned
