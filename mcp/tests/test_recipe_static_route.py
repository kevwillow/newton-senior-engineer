"""The static-route recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is the recipe it says it is;
* one golden test without a metric and one with it: the exact
  ``uci_batch`` and the exact probes, from a full set of synthetic
  values;
* the metric is optional: without it the step and the check that name
  it are dropped, and the batch is four lines;
* both golden batches are accepted by the touched check the plan path
  runs on the resolved lines (ADR-010), and their probes pass the
  router's own probe grammar;
* a value its kind refuses is refused by the name of its param, and the
  value itself is never echoed; a target with host bits, a target with
  no prefix, a gateway that is not an address, a metric above the max
  and the default route are all refused;
* the recipe names ``network.{name}`` in ``requires_unset``, so the name
  of the route must be new: on an installed router a name the router
  already holds refuses the plan before anything is staged, a name it
  does not hold lets the plan go on, and on a router Newton cannot
  install on the path is listed as not checked;
* on a router Newton cannot install on, the change becomes an owner
  script.
"""

from __future__ import annotations

import base64
import hashlib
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
RECIPE_ID = "static-route"

#: The values of the recipe without the optional metric.
VALUES: dict[str, str] = {
    "name": "lab_net",
    "interface": "lan",
    "target": "192.0.2.0/24",
    "gateway": "192.168.50.2",
}

#: The values of the recipe with the optional metric.
METRIC_VALUES: dict[str, str] = dict(VALUES, metric="5")


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve(values: dict[str, str] | None = None) -> dict:
    """The recipe of the repo, resolved with the values given (the golden
    values when none are given)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, VALUES if values is None else values)


# ---- the golden batches -----------------------------------------------------


ROUTE_BATCH = """\
set network.lab_net=route
set network.lab_net.interface='lan'
set network.lab_net.target='192.0.2.0/24'
set network.lab_net.gateway='192.168.50.2'
"""

ROUTE_PROBES = [
    ["uci-equals", "network.lab_net.gateway", "192.168.50.2"],
    ["uci-equals", "network.lab_net.target", "192.0.2.0/24"],
]

#: The golden batch with a metric: the four lines above plus the one line
#: the optional step adds.
ROUTE_METRIC_BATCH = """\
set network.lab_net=route
set network.lab_net.interface='lan'
set network.lab_net.target='192.0.2.0/24'
set network.lab_net.gateway='192.168.50.2'
set network.lab_net.metric='5'
"""

ROUTE_METRIC_PROBES = [
    ["uci-equals", "network.lab_net.gateway", "192.168.50.2"],
    ["uci-equals", "network.lab_net.target", "192.0.2.0/24"],
    ["uci-equals", "network.lab_net.metric", "5"],
]


# ---- the file ---------------------------------------------------------------


def test_the_static_route_recipe_loads() -> None:
    """The recipe file of the repo loads: a file that does not load is
    listed with its error and never planned."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1
    assert sorted(recipe["params"]) == [
        "gateway",
        "interface",
        "metric",
        "name",
        "target",
    ]


# ---- the golden batches -----------------------------------------------------


def test_the_golden_batch_of_the_static_route_recipe() -> None:
    """The recipe without a metric resolves to the exact batch and the
    exact probes.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.  The metric is optional, so the step and the
    check that name it are dropped and the batch is four lines.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == ROUTE_BATCH
    assert resolved["probes"] == ROUTE_PROBES
    assert "metric" not in resolved["uci_batch"]


def test_the_golden_batch_of_the_static_route_recipe_with_a_metric() -> None:
    """A metric adds one line to the batch and one probe to the list: the
    route's preference is written after the gateway."""
    resolved = _resolve(METRIC_VALUES)

    assert resolved["uci_batch"] == ROUTE_METRIC_BATCH
    assert resolved["probes"] == ROUTE_METRIC_PROBES
    lines = resolved["uci_batch"].splitlines()
    assert lines[-1] == "set network.lab_net.metric='5'"
    assert lines[-2] == "set network.lab_net.gateway='192.168.50.2'"


# ---- the plan path's touched check ------------------------------------------


@pytest.mark.parametrize(
    "values",
    [VALUES, METRIC_VALUES],
    ids=["without-metric", "with-metric"],
)
def test_both_golden_batches_pass_the_touched_check(values: dict[str, str]) -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts both golden batches, the seal does
    not refuse them, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve(values)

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


# ---- the values a recipe may take -------------------------------------------


def test_a_target_with_host_bits_is_refused() -> None:
    """A network address with host bits set is not a network: it is
    refused, and the refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, target="192.0.2.1/24"))

    message = str(exc.value)
    assert "target" in message, message
    assert "192.0.2.1/24" not in message


def test_a_target_without_a_prefix_is_refused() -> None:
    """A target needs its prefix: an address alone is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, target="192.0.2.0"))

    message = str(exc.value)
    assert "target" in message, message
    assert "192.0.2.0" not in message


def test_a_gateway_that_is_not_an_address_is_refused() -> None:
    """A gateway that is not a dotted IPv4 address is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, gateway="192.168.50"))

    message = str(exc.value)
    assert "gateway" in message, message
    assert "192.168.50" not in message


def test_a_metric_above_the_max_is_refused() -> None:
    """A metric outside the range the recipe gives is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, metric="10000"))

    message = str(exc.value)
    assert "metric" in message, message
    assert "10000" not in message


def test_the_default_route_is_refused() -> None:
    """A target of ``0.0.0.0/0`` is the default route, which is a job for
    the WAN side and not for this recipe: the net4 kind takes a prefix of
    1 to 32, so a prefix of 0 is refused by the name of the param."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, target="0.0.0.0/0"))

    message = str(exc.value)
    assert "target" in message, message
    assert "0.0.0.0/0" not in message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_static_route_is_not_auto() -> None:
    """A route section is not on the list Newton applies itself: the
    change becomes an owner script."""
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason


# ---- the name of the route must be new --------------------------------------

#: The values of a route named ``wan``: a section name a router already
#: holds (``network.wan`` is an interface there), which the recipe must
#: refuse rather than retype into a route.
WAN_VALUES: dict[str, str] = dict(VALUES, name="wan", interface="wan")

#: The batch those values resolve to: a route section named ``wan``.
WAN_BATCH = """\
set network.wan=route
set network.wan.interface='wan'
set network.wan.target='192.0.2.0/24'
set network.wan.gateway='192.168.50.2'
"""

#: The read the ``requires_unset`` key of the recipe makes at plan time:
#: the section the route is named must not be on the router.
ROUTE_SECTION_READ = "uci get network.wan"

#: The refusal of a name the router already holds: the plan path writes
#: the same words for every path a recipe needs absent.
NAME_EXISTS_REFUSAL = (
    f"recipe {RECIPE_ID}: network.wan exists on the router, and "
    "this recipe needs it absent; nothing planned"
)

#: The session a faked plan answers with.
SID = "fd595e20f2cd6c2b928fe3156f82d5db"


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


def _fake_script(calls: list[tuple[str, ...]]) -> Any:
    """A fake of the change script: it records every call, so a staged
    change shows up in the list it fills."""

    def fake_run(self: Any, device: Any, *args: str, **kwargs: Any) -> Any:
        calls.append(args)
        return subprocess.CompletedProcess(list(args), 0, "", "")

    return fake_run


def _fake_plan(planned: list[tuple[tuple[Any, ...], dict[str, Any]]]) -> Any:
    """A fake of the plan path: it records the call it was handed and
    plans nothing on a device.

    What these tests pin is the precondition the recipe makes before the
    plan, not the plan itself (the route guard and the stage have tests
    of their own), so the plan path is recorded rather than run.
    """

    def fake_plan(self: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        planned.append((args, kwargs))
        return {"session_id": SID, "plan_hash": "0" * 64}

    return fake_plan


def _fake_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
    """A read lane that answers nothing: every path it is asked for is
    absent (exit 1, nothing on stdout)."""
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


def _fake_read_with_route_section(answer: dict[str, Any], reads: list[str]) -> Any:
    """A read lane that answers the route-section read as given and
    records every command it is asked.

    Every other read keeps the answer of ``_fake_read``: the recipe needs
    no package and names no ``requires_set`` path, so this read is the
    only one its preconditions make.
    """

    def fake_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
        reads.append(command)
        if command == ROUTE_SECTION_READ:
            return answer
        return _fake_read(self, device_name, command)

    return fake_read


def _fake_read_that_must_not_run(self: Any, device_name: str, command: str) -> Any:
    """A read lane that fails the test when it is asked anything."""
    raise AssertionError(
        f"the router was read for {command!r}, and this path reads nothing"
    )


def _fake_plan_lanes(
    monkeypatch: pytest.MonkeyPatch, read: Any
) -> tuple[list[tuple[str, ...]], list[tuple[tuple[Any, ...], dict[str, Any]]]]:
    """Fake the read lane, the change script and the plan of a recipe plan.

    ``calls`` holds the calls the plan makes to the change script (the
    device lane that stages a change) and ``planned`` the calls it makes
    to the plan path: both stay empty while nothing is planned.
    """
    calls: list[tuple[str, ...]] = []
    planned: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    monkeypatch.setattr(server.NewtonService, "run_script", _fake_script(calls))
    # the release read answers the measured bytes of a 25.12.5 router
    monkeypatch.setattr(server.NewtonService, "read", release_answers.with_release(read))
    monkeypatch.setattr(server.NewtonService, "plan", _fake_plan(planned))
    return calls, planned


# ---- the tests -------------------------------------------------------------


def test_the_recipe_names_the_route_section_as_one_that_must_not_exist() -> None:
    """The header of the recipe names ``network.{name}`` in
    ``requires_unset``: the section the route is named must not be on the
    router, and the path resolves with the name the caller gave."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    resolved = recipes_mod.resolve(recipe, VALUES)
    wan = recipes_mod.resolve(recipe, WAN_VALUES)

    assert recipe["requires_unset"] == ["network.{name}"], recipe
    assert resolved["requires_unset"] == ["network.lab_net"], resolved
    assert wan["requires_unset"] == ["network.wan"], wan


def test_a_name_the_router_already_holds_refuses_the_plan_and_stages_nothing(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name the router already holds refuses the plan before anything is
    staged.

    ``uci get network.wan`` answers exit 0 with ``interface`` on stdout,
    so the section is there: writing ``set network.wan=route`` would
    retype it, and the recipe changes only a section that is new.  The
    plan is refused with the message that names the path, the change
    script is never run, the plan path is never entered and no plan
    record is written.
    """
    reads: list[str] = []
    calls, planned = _fake_plan_lanes(
        monkeypatch, _fake_read_with_route_section(_read_answer(0, "interface"), reads)
    )

    with pytest.raises(server.NewtonError) as exc:
        server.NewtonService().plan_recipe(
            "quasar", RECIPE_ID, values=WAN_VALUES, **explained(WAN_BATCH)
        )

    assert str(exc.value) == NAME_EXISTS_REFUSAL
    assert reads == [ROUTE_SECTION_READ], reads
    assert calls == [], calls
    assert planned == [], planned
    assert not list((configured / "state" / "plans").glob("*.json"))


def test_a_name_the_router_does_not_hold_goes_on_to_the_plan(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same read answering exit 1 with nothing on stdout means the
    path is not there, so the precondition passes and the plan goes on:
    the resolved batch of the recipe reaches the plan path, which is
    handed the record of the recipe it came from."""
    reads: list[str] = []
    calls, planned = _fake_plan_lanes(
        monkeypatch, _fake_read_with_route_section(_read_answer(1), reads)
    )

    result = server.NewtonService().plan_recipe(
        "quasar", RECIPE_ID, values=WAN_VALUES, **explained(WAN_BATCH)
    )

    assert reads == [ROUTE_SECTION_READ], reads
    assert planned, result
    assert planned[0][0][0] == "quasar", planned
    assert planned[0][0][1] == WAN_BATCH, planned
    assert planned[0][1]["_recipe"]["id"] == RECIPE_ID, planned
    assert result["recipe"] == RECIPE_ID, result


def test_a_no_install_router_reads_the_route_section_and_plans_when_it_is_free(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A router Newton cannot install on is read for the route section too,
    as ``uci show`` (that mode reads a section that way).  Its "not found"
    answer means the name is free: the plan goes on, and nothing is left
    unchecked."""
    reads: list[str] = []
    not_found = _read_answer(1)
    not_found["stderr"]["text"] = "uci: Entry not found\n"

    def read(self: Any, device_name: str, command: str) -> dict[str, Any]:
        reads.append(command)
        return not_found

    calls, planned = _fake_plan_lanes(monkeypatch, read)

    result = server.NewtonService().plan_recipe(
        "lab-r1", RECIPE_ID, values=VALUES, **explained(ROUTE_BATCH)
    )

    assert reads == ["uci show network.lab_net"], reads
    assert result["preconditions_unchecked"] == [], result
    assert planned, result
    assert planned[0][0][0] == "lab-r1", planned
    assert planned[0][0][1] == ROUTE_BATCH, planned
    assert calls == [], calls
