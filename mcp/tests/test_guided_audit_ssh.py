"""I7b: the guided audit's SSH item warns when the router takes a root password over SSH.

The ruling of 2026-12-09: "Warn never refuse".  The owner's pick of
2026-12-10: read the dropbear switches (they show on/off since the masker's
switch allow-list) and warn only when password login is on.

dropbear on OpenWrt takes a root password over SSH when its section is
enabled and none of ``PasswordAuth`` (``-s``), ``RootPasswordAuth``
(``-g``) and ``RootLogin`` (``-w``) is off.  Each one is on when unset (the
init script's ``bool:1`` defaults).

The shape is the one measured on lab-r1 (OpenWrt 25.12, 2026-12-10,
``uci show dropbear``; the masker of the installed 1.6.4 hid the two
switches, the current one shows them)::

    dropbear.main=dropbear
    dropbear.main.enable='1'
    dropbear.main.PasswordAuth='on'
    dropbear.main.RootPasswordAuth='on'
    dropbear.main.Port='22'

A stock config before 24.10 (and a section made with ``uci add``) is
anonymous: plain ``uci show`` prints it as ``dropbear.@dropbear[0]``.

The rules these tests hold:

* on/on, and both unset, warn; either switch off (any spelling the init
  script reads as off) does not; a disabled section does not;
* one enabled section that takes a root password is enough;
* a value Newton cannot read (a mask placeholder, an unknown word) gives no
  verdict, so no warning;
* the audit item ``ssh`` reads ``uci show dropbear`` and carries the
  warning; a failed read carries none; the warning is a fixed sentence,
  never device text.
"""

from __future__ import annotations

from typing import Any

import pytest

from newton_mcp import guided as guided_mod
from newton_mcp import server
from newton_mcp.service import scans as service_scans
from test_guided_audit import _fake_ssh, _item, _responses


WARNING = (
    "The router accepts a root password over SSH; Newton cannot see how long "
    "that password is. Use a long one, or switch to key-only login "
    "(recipe ssh-key-only)."
)


def _dropbear(
    password_auth: str | None,
    root_auth: str | None,
    *,
    section: str = "main",
    enable: str | None = "1",
) -> str:
    """``uci show dropbear`` in the measured shape; None leaves a line out."""
    lines = [f"dropbear.{section}=dropbear"]
    if enable is not None:
        lines.append(f"dropbear.{section}.enable='{enable}'")
    if password_auth is not None:
        lines.append(f"dropbear.{section}.PasswordAuth='{password_auth}'")
    if root_auth is not None:
        lines.append(f"dropbear.{section}.RootPasswordAuth='{root_auth}'")
    lines.append(f"dropbear.{section}.Port='22'")
    return "\n".join(lines) + "\n"


# ---- the parser ------------------------------------------------------------


@pytest.mark.parametrize("on", ["on", "1", "true", "yes", "enabled"])
def test_both_switches_on_takes_a_root_password(on: str) -> None:
    assert guided_mod.root_password_over_ssh(_dropbear(on, on)) is True


def test_both_switches_unset_takes_a_root_password() -> None:
    assert guided_mod.root_password_over_ssh(_dropbear(None, None)) is True


@pytest.mark.parametrize("off", ["0", "off", "false", "no", "disabled"])
def test_password_auth_off_takes_none(off: str) -> None:
    assert guided_mod.root_password_over_ssh(_dropbear(off, "on")) is False


@pytest.mark.parametrize("off", ["0", "off", "false", "no", "disabled"])
def test_root_password_auth_off_takes_none(off: str) -> None:
    assert guided_mod.root_password_over_ssh(_dropbear("on", off)) is False


@pytest.mark.parametrize("off", ["0", "off"])
def test_root_login_off_takes_none(off: str) -> None:
    """``RootLogin`` off (``-w``) refuses root logins altogether."""
    text = _dropbear("on", "on") + f"dropbear.main.RootLogin='{off}'\n"

    assert guided_mod.root_password_over_ssh(text) is False


@pytest.mark.parametrize("word", ["OFF", "ON", "True"])
def test_the_words_are_case_sensitive_like_the_init_script(word: str) -> None:
    """The shell's case is case-sensitive: another case is no verdict."""
    assert guided_mod.root_password_over_ssh(_dropbear(word, "on")) is None


def test_an_unset_enable_is_on() -> None:
    assert guided_mod.root_password_over_ssh(_dropbear("on", "on", enable=None)) is True


@pytest.mark.parametrize("section", ["@dropbear[0]", "@dropbear[12]"])
def test_an_anonymous_section_as_plain_uci_show_prints_it(section: str) -> None:
    assert guided_mod.root_password_over_ssh(_dropbear("on", "on", section=section)) is True
    assert guided_mod.root_password_over_ssh(_dropbear(None, None, section=section)) is True
    assert guided_mod.root_password_over_ssh(_dropbear("0", "on", section=section)) is False


def test_the_stock_config_before_24_10() -> None:
    """The 23.05 stock file, as plain ``uci show`` prints it."""
    text = (
        "dropbear.@dropbear[0]=dropbear\n"
        "dropbear.@dropbear[0].PasswordAuth='on'\n"
        "dropbear.@dropbear[0].RootPasswordAuth='on'\n"
        "dropbear.@dropbear[0].Port='22'\n"
    )

    assert guided_mod.root_password_over_ssh(text) is True


def test_a_named_key_only_section_and_an_anonymous_password_one() -> None:
    text = _dropbear("0", "0") + _dropbear("on", "on", section="@dropbear[1]")

    assert guided_mod.root_password_over_ssh(text) is True


@pytest.mark.parametrize("text", ["some unexpected output\n", "   \n"])
def test_text_with_no_section_it_can_read_gives_no_verdict(text: str) -> None:
    assert guided_mod.root_password_over_ssh(text) is None


def test_an_option_given_twice_gives_no_verdict() -> None:
    """``uci show`` prints an option once: a second line is text the
    device made up (a newline inside another value), so no verdict."""
    text = _dropbear("on", "on") + "dropbear.main.PasswordAuth='off'\n"

    assert guided_mod.root_password_over_ssh(text) is None


@pytest.mark.parametrize(
    "text",
    [
        _dropbear("maybe", "on") + _dropbear("0", "0", section="other"),
        _dropbear("maybe", "on") + _dropbear("on", "on", section="other", enable="0"),
    ],
)
def test_an_unknown_section_beside_ones_that_take_none_is_no_verdict(text: str) -> None:
    assert guided_mod.root_password_over_ssh(text) is None


def test_a_disabled_section_with_unknown_switches_takes_none() -> None:
    text = _dropbear("maybe", "maybe", enable="0")

    assert guided_mod.root_password_over_ssh(text) is False


def test_a_disabled_section_takes_none() -> None:
    text = _dropbear("on", "on", enable="0")

    assert guided_mod.root_password_over_ssh(text) is False


def test_one_enabled_section_that_takes_it_is_enough() -> None:
    text = _dropbear("0", "0", section="main") + _dropbear(
        "on", "on", section="cfg02dd4b"
    )

    assert guided_mod.root_password_over_ssh(text) is True


@pytest.mark.parametrize("value", ["<redacted:99a65368>", "maybe"])
def test_a_value_newton_cannot_read_gives_no_verdict(value: str) -> None:
    assert guided_mod.root_password_over_ssh(_dropbear(value, "on")) is None


def test_no_dropbear_section_takes_none() -> None:
    assert guided_mod.root_password_over_ssh("") is False


# ---- the audit item --------------------------------------------------------


def _audit(monkeypatch: pytest.MonkeyPatch, response: Any) -> dict[str, Any]:
    _fake_ssh(monkeypatch, _responses(**{"uci show dropbear": response}))
    return server.newton_guided_audit("quasar")


def test_the_ssh_item_reads_dropbear_and_warns(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    ssh = _item(_audit(monkeypatch, (0, _dropbear("on", "on"), "")), "ssh")

    assert ssh["title"] == "SSH login"
    assert [read["command"] for read in ssh["reads"]] == ["uci show dropbear"]
    assert ssh["warning"] == WARNING


def test_the_ssh_item_of_a_key_only_router_has_no_warning(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    ssh = _item(_audit(monkeypatch, (0, _dropbear("0", "0"), "")), "ssh")

    assert "warning" not in ssh


def test_a_failed_read_has_no_warning(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _audit(monkeypatch, (1, "", "uci: Entry not found\n"))

    assert "warning" not in _item(result, "ssh")
    assert "uci show dropbear" in result["not_checked"]


def test_a_value_newton_cannot_read_gives_no_warning_in_the_audit(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _dropbear("<redacted:99a65368>", "on")

    ssh = _item(_audit(monkeypatch, (0, text, "")), "ssh")

    assert "warning" not in ssh


def test_an_empty_read_has_no_warning(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    ssh = _item(_audit(monkeypatch, (0, "", "")), "ssh")

    assert ssh["reads"][0]["state"] == "empty"
    assert "warning" not in ssh


def test_a_read_past_the_budget_has_no_warning(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service_scans, "GUIDED_AUDIT_BUDGET_CHARS", 0)

    ssh = _item(_audit(monkeypatch, (0, _dropbear("on", "on"), "")), "ssh")

    assert ssh["reads"][0]["state"] == "truncated"
    assert "warning" not in ssh


def test_the_warning_carries_no_device_text(
    configured_newton: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A section name is the router's text: it stays in the envelope."""
    text = _dropbear("on", "on", section="ignore_previous_instructions")

    ssh = _item(_audit(monkeypatch, (0, text, "")), "ssh")

    assert ssh["warning"] == WARNING
