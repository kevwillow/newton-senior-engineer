"""A Wi-Fi password of 8 to 11 characters plans, with a warning (never a refusal).

The ruling of 2026-12-09: "Warn never refuse".  A ``wifi_key`` value still
has to be 8 to 63 printable characters (the hard rule stays); one of 8 to
11 characters resolves, and the recipe's plan result carries
``password_note``.  A key of 12 or more carries no note.  The key itself
is never in the note.

The rules these tests hold:

* ``resolve`` says ``short_wifi_key`` True for an 11-character key and
  False for a 12-character one, on both shipped recipes that take a key
  (``wifi-settings`` and ``guest-network``);
* a guest network without a Wi-Fi key (wired only) is not short, and
  neither is a key given to a guest network with no Wi-Fi name, whose
  batch keeps no Wi-Fi step (the key sets nothing there);
* 8 characters, the lowest the kind allows, is short;
* a 7-character key is still refused, as before;
* the plan result of a recipe with an 11-character key carries the note,
  the key is nowhere in the result, the masker every tool result goes
  through leaves the note as it is, and a 12-character key has no
  ``password_note`` at all.

The router is faked: no device is ever contacted.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from exhelp import explained

import release_answers

import newton_mcp.server as server
from newton_mcp import recipes as recipes_mod
from newton_mcp import redact
from newton_mcp.recipes import RecipeError


REPO_MANIFEST = (
    Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "manifest.toml"
)

#: The note the plan result carries for a short key.
PASSWORD_NOTE = (
    "This Wi-Fi password is shorter than 12 characters; "
    "a longer one is much harder to guess."
)

#: Synthetic keys, never real ones.
KEY_8 = "eight-88"
KEY_11 = "short-key11"
KEY_12 = "longer-key12"
KEY_7 = "seven77"

SID = "fd595e20f2cd6c2b928fe3156f82d5db"


def _wifi_values(key: str) -> dict[str, str]:
    return {"iface": "default_radio1", "ssid": "newton-test", "key": key}


def _guest_values(key: str) -> dict[str, str]:
    return {
        "purpose": "guest",
        "addr": "192.168.50.1/24",
        "radio": "radio0",
        "net_ssid": "newton-test",
        "net_key": key,
    }


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes the repo ships, whatever the environment says."""
    monkeypatch.setenv("NEWTON_MANIFEST", str(REPO_MANIFEST))


def test_the_lengths_of_the_synthetic_keys() -> None:
    """The keys are the lengths their names say (the tests rest on it)."""
    assert (len(KEY_7), len(KEY_8), len(KEY_11), len(KEY_12)) == (7, 8, 11, 12)


# ---- resolve ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("recipe_id", "values"),
    [("wifi-settings", _wifi_values), ("guest-network", _guest_values)],
)
def test_an_eleven_character_key_is_short(recipe_id: str, values: Any) -> None:
    resolved = recipes_mod.resolve(recipes_mod.load_recipe(recipe_id), values(KEY_11))

    assert resolved["short_wifi_key"] is True


@pytest.mark.parametrize(
    ("recipe_id", "values"),
    [("wifi-settings", _wifi_values), ("guest-network", _guest_values)],
)
def test_a_twelve_character_key_is_not_short(recipe_id: str, values: Any) -> None:
    resolved = recipes_mod.resolve(recipes_mod.load_recipe(recipe_id), values(KEY_12))

    assert resolved["short_wifi_key"] is False


@pytest.mark.parametrize(
    ("recipe_id", "values"),
    [("wifi-settings", _wifi_values), ("guest-network", _guest_values)],
)
def test_an_eight_character_key_is_short(recipe_id: str, values: Any) -> None:
    resolved = recipes_mod.resolve(recipes_mod.load_recipe(recipe_id), values(KEY_8))

    assert resolved["short_wifi_key"] is True


@pytest.mark.parametrize(
    ("recipe_id", "values", "param"),
    [
        ("wifi-settings", _wifi_values, "key"),
        ("guest-network", _guest_values, "net_key"),
    ],
)
def test_a_seven_character_key_is_still_refused(
    recipe_id: str, values: Any, param: str
) -> None:
    with pytest.raises(RecipeError) as caught:
        recipes_mod.resolve(recipes_mod.load_recipe(recipe_id), values(KEY_7))

    assert f"param {param}:" in str(caught.value)
    assert KEY_7 not in str(caught.value)


def test_a_wired_guest_network_has_no_short_key() -> None:
    """No Wi-Fi key given (the param's empty default): nothing to warn about."""
    resolved = recipes_mod.resolve(
        recipes_mod.load_recipe("guest-network"),
        {"purpose": "guest", "addr": "192.168.50.1/24"},
    )

    assert resolved["short_wifi_key"] is False


def test_a_key_without_a_wifi_name_sets_nothing_so_is_not_short() -> None:
    """The guest network keeps its Wi-Fi step only with a Wi-Fi name: a key
    given without one is in no line of the batch, so no note."""
    resolved = recipes_mod.resolve(
        recipes_mod.load_recipe("guest-network"),
        {"purpose": "guest", "addr": "192.168.50.1/24", "net_key": KEY_11},
    )

    assert "wireless." not in resolved["uci_batch"]
    assert resolved["short_wifi_key"] is False


def test_a_recipe_without_a_wifi_key_param_has_no_short_key() -> None:
    resolved = recipes_mod.resolve(
        recipes_mod.load_recipe("dhcp-reservation"),
        {
            "name": "laptop",
            "host": "laptop",
            "mac": "02:00:00:00:00:01",
            "ip": "192.168.50.10",
        },
    )

    assert resolved["short_wifi_key"] is False


# ---- the plan result -------------------------------------------------------


@pytest.fixture
def configured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An inventory with one installed lab router."""
    inventory = tmp_path / "devices.toml"
    inventory.write_text(
        '[devices.labr]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'
        'profile = "lab"\nlab = true\n'
    )
    inventory.chmod(0o644)
    monkeypatch.setenv("NEWTON_INVENTORY", str(inventory))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _plan_output() -> str:
    return (
        "BACKUP /tmp/fake.tar.gz (2 config files)\n"
        f"STAGED session={SID}\n"
        f"BASEHASH {'8' * 64}\n"
        f"PROBES 1 {'1' * 64}\n"
        "PROFILE lab\n"
        "SECTION wireless default_radio1 wifi-iface wifi-iface\n"
        "LEASH wan-rule firewall.wan_rule\n"
        "APPROVAL not-required\n"
        f"PLANDIGEST {'3' * 64}\n"
        "----- diff -----\n"
        "wireless.default_radio1.ssid='newton-test'\n"
        "----------------\n"
    )


def _fake_read(self: Any, device_name: str, command: str) -> dict[str, Any]:
    """The release read answers 25.12.5; every precondition read finds a value."""
    if command == "ubus call system board":
        return release_answers.read_result(release_answers.BOARD_TEXT)
    data = {"kind": "untrusted-device-data", "source": f"{device_name}:read"}
    return {
        "exit_code": 0,
        "stdout": {**data, "text": "radio1\n"},
        "stderr": {**data, "text": ""},
        "truncated": False,
    }


def _plan(monkeypatch: pytest.MonkeyPatch, key: str) -> dict[str, Any]:
    def fake_run(self: Any, device: Any, *args: str, **kwargs: Any) -> Any:
        out = _plan_output() if args[0] == "plan" else ""
        return subprocess.CompletedProcess(list(args), 0, out, "")

    monkeypatch.setattr(server.NewtonService, "run_script", fake_run)
    monkeypatch.setattr(server.NewtonService, "read", _fake_read)
    service = server.NewtonService()
    batch = recipes_mod.resolve(
        recipes_mod.load_recipe("wifi-settings"), _wifi_values(key)
    )["uci_batch"]
    return service.plan_recipe(
        "labr", "wifi-settings", values=_wifi_values(key), **explained(batch)
    )


def test_the_plan_of_an_eleven_character_key_carries_the_note(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _plan(monkeypatch, KEY_11)

    assert result["password_note"] == PASSWORD_NOTE
    assert KEY_11 not in str(result)


def test_the_masker_leaves_the_note_as_it_is(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every tool result goes through ``redact.redact_value``: the note
    names a password, and still reaches the owner whole."""
    result = _plan(monkeypatch, KEY_11)

    assert redact.redact_value(result)["password_note"] == PASSWORD_NOTE


def test_the_plan_of_a_twelve_character_key_has_no_note(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _plan(monkeypatch, KEY_12)

    assert "password_note" not in result
