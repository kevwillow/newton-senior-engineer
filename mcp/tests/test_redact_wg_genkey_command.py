"""The wireguard owner command reaches the owner whole, and a real key never does.

The wireguard recipe refuses a router with no private key and tells the owner to run
`uci set network.wg0.private_key` with the value `"$(wg genkey)"`. The masker used to turn that value into
a placeholder, so an owner who ran the printed command stored the placeholder text as the
key. `"$(wg genkey)"` makes a key on the router; it is not one, so it passes, as the value
of `private_key` only. Every other value, including a near miss, is still masked.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from exhelp import explained
from test_recipe_files import VALUES as SHIPPED_VALUES
from test_recipe_tools import _fake_read, configured, shipped_recipes  # noqa: F401  (fixtures)

import newton_mcp.server as server
from newton_mcp import recipes as recipes_mod
from newton_mcp.redact import PLACEHOLDER_RE, redact_text

KEY = b"k" * 32
RECIPE = Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "recipes" / "wireguard.toml"
#: secrets the wireguard-key pass does not catch, so only the assignment masking can hide them
PLAIN_SECRETS = ["hunter2-not-a-wg-key", "Sup3r$ecret pass"]


def _owner_command() -> str:
    return tomllib.loads(RECIPE.read_text(encoding="utf-8"))["owner_command"]


def test_the_wireguard_refusal_shows_the_owner_command_whole() -> None:
    cmd = _owner_command()
    assert '"$(wg genkey)"' in cmd
    msg = (f"recipe wireguard: network.wg0.private_key is not set; the owner runs on the router: "
           f"{cmd}; nothing planned")
    assert redact_text(msg, KEY) == msg


def test_the_planned_wireguard_refusal_carries_the_runnable_command(
    shipped_recipes, monkeypatch  # noqa: F811
) -> None:
    """End to end: the error newton_plan_recipe returns holds the command as the recipe ships it."""
    monkeypatch.setattr(server.NewtonService, "read",
                        _fake_read(installed=("wireguard-tools", "kmod-wireguard"), set_paths=()))
    monkeypatch.setattr(server.NewtonService, "run_script",
                        lambda *a, **k: pytest.fail("nothing may be staged"))
    values = SHIPPED_VALUES["wireguard"]
    batch = recipes_mod.resolve(recipes_mod.load_recipe("wireguard"), values)["uci_batch"]

    result = server.newton_plan_recipe("quasar", "wireguard", values=values, **explained(batch))

    assert _owner_command() in result["error"], result
    assert "<redacted:" not in result["error"], result


@pytest.mark.parametrize("value", [
    '"aGVsbG8gd29ybGQgdGhpcyBpcyBhIGtleSE9PT09PT0="',
    '"$(wg genkey)x"',
    '"x$(wg genkey)"',
    '"$(wg genkey) "',
    '"$(WG GENKEY)"',
    '"$(cat /etc/wg.key)"',
    "'$(wg genkey)'",
    "$(wg genkey)",
    '"$(wg  genkey)"',
    *(f'"{s}"' for s in PLAIN_SECRETS),
])
def test_any_other_private_key_value_is_still_masked(value: str) -> None:
    text = f"run: uci set network.wg0.private_key={value} && uci commit network"
    out = redact_text(text, KEY)
    assert value not in out
    assert PLACEHOLDER_RE.search(out)


@pytest.mark.parametrize("option", ["password", "psk", "key", "preshared_key"])
def test_the_keygen_value_of_any_other_secret_option_is_still_masked(option: str) -> None:
    text = f'run: uci set network.wg0.{option}="$(wg genkey)" && uci commit network'
    out = redact_text(text, KEY)
    assert "$(wg genkey)" not in out
    assert PLACEHOLDER_RE.search(out)


@pytest.mark.parametrize("plain", PLAIN_SECRETS)
def test_a_plain_secret_in_the_kv_form_is_still_masked(plain: str) -> None:
    out = redact_text(f'then private_key="{plain}" done', KEY)
    assert plain not in out
