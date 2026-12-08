"""An allowed on/off switch stays visible only when its value is a boolean."""

from __future__ import annotations

import re

import pytest

from newton_mcp import redact


KEY = b"k" * 32
SECRET_VALUE = "hunter2value"
PLACEHOLDER = re.compile(r"<redacted:[0-9a-f]{8}>")

SWITCH_NAMES = (
    "PasswordAuth",
    "RootPasswordAuth",
    "authoritative",
    "rsn_preauth",
    "no_ubusauth",
    "auth_cache",
)
BOOLEAN_VALUES = ("0", "1", "on", "off", "true", "false", "yes", "no", "ON", "Off")
OTHER_VALUES = (SECRET_VALUE, "2", f"0 {SECRET_VALUE}", "maybe")


def forms(name: str, value: str) -> tuple[str, ...]:
    return (
        f"pkg.sec.{name}='{value}'",
        f"\toption {name} '{value}'",
        f"{name}={value}",
        f'{{"{name}": "{value}"}}',
    )


@pytest.mark.parametrize("name", SWITCH_NAMES)
@pytest.mark.parametrize("value", BOOLEAN_VALUES)
def test_switch_name_with_boolean_value_is_shown(name, value):
    for text in forms(name, value):
        assert redact.redact_text(text, KEY) == text


@pytest.mark.parametrize("name", SWITCH_NAMES)
@pytest.mark.parametrize("value", OTHER_VALUES)
def test_switch_name_with_other_value_is_masked(name, value):
    for text in forms(name, value):
        out = redact.redact_text(text, KEY)
        assert out != text, text
        assert PLACEHOLDER.search(out), out
        if SECRET_VALUE in value:
            assert SECRET_VALUE not in out, out


def test_empty_switch_value_is_not_shown_as_a_boolean():
    text = "pkg.sec.PasswordAuth=''"
    out = redact.redact_text(text, KEY)
    assert out != text
    assert PLACEHOLDER.search(out)


def test_masking_the_output_again_changes_nothing():
    out = redact.redact_text(f"pkg.sec.PasswordAuth='{SECRET_VALUE}'", KEY)
    assert redact.redact_text(out, KEY) == out


@pytest.mark.parametrize(
    "text",
    [
        "wireless.r.auth_server='192.0.2.1'",
        "wireless.r.auth_port='1812'",
        "dropbear.d.MaxAuthTries='3'",
    ],
)
def test_other_allow_names_stay_exempt_for_any_value(text):
    assert redact.redact_text(text, KEY) == text


def test_file_form_switch_value_with_trailing_text_is_masked():
    """A file-form switch value with text glued after its quote is masked."""
    text = f"option PasswordAuth '0'{SECRET_VALUE}"
    out = redact.redact_text(text, KEY)
    assert SECRET_VALUE not in out, out
    assert PLACEHOLDER.search(out), out


def test_file_form_switch_value_in_double_quotes_with_trailing_text_is_masked():
    """A double-quoted switch value with text glued after it is masked too."""
    text = 'option PasswordAuth "on"x'
    out = redact.redact_text(text, KEY)
    assert re.fullmatch(r"option PasswordAuth '<redacted:[0-9a-f]{8}>'", out), out


def test_dotted_switch_value_with_trailing_text_is_masked():
    """A dotted switch value with text glued after its quote is masked, and
    the dotted pass on its own must not hand the whole line through."""
    text = "dropbear.main.PasswordAuth='1'secret"
    out = redact.redact_text(text, KEY)
    assert "secret" not in out, out
    assert PLACEHOLDER.search(out), out
    dotted = redact._redact_dotted(text, KEY, "<redacted:{fp}>")
    assert "secret" not in dotted, dotted
    assert PLACEHOLDER.search(dotted), dotted


def test_dotted_unquoted_switch_value_with_trailing_text_is_masked():
    """An unquoted dotted switch value followed by text on the same line is
    masked, not shown."""
    text = "dropbear.main.PasswordAuth=1 secret"
    out = redact.redact_text(text, KEY)
    assert out != text, out
    assert "secret" not in out, out
    assert PLACEHOLDER.search(out), out


def test_multi_line_switch_value_is_masked():
    """A quoted switch value that spans lines is masked, not shown."""
    for text in (
        "dropbear.main.PasswordAuth='1\nsecret'",
        "option PasswordAuth '1\nsecret'",
    ):
        out = redact.redact_text(text, KEY)
        assert out != text, out
        assert "secret" not in out, out
        assert PLACEHOLDER.search(out), out


@pytest.mark.parametrize(
    "text",
    [
        "dropbear.main.PasswordAuth='1\n'",
        "option PasswordAuth '1\n'",
    ],
    ids=["dotted", "file-form"],
)
def test_multi_line_switch_value_holding_only_a_switch_word_is_masked(text):
    """A value that spans lines is masked even when it reads as a boolean."""
    out = redact.redact_text(text, KEY)
    assert out != text, out
    assert PLACEHOLDER.search(out), out


@pytest.mark.parametrize(
    "text",
    [
        "option PasswordAuth '0'",
        "option PasswordAuth '0'   ",
        "dropbear.main.PasswordAuth='on'",
    ],
    ids=["file-form", "file-form-trailing-spaces", "dotted"],
)
def test_switch_value_that_owns_its_line_is_still_shown(text):
    """A switch value followed by nothing but the line end stays visible."""
    assert redact.redact_text(text, KEY) == text


def test_real_secret_next_to_a_switch_is_masked():
    text = (
        "dropbear.@dropbear[0].PasswordAuth='0'\n"
        f"system.@system[0].password='{SECRET_VALUE}'"
    )
    out = redact.redact_text(text, KEY)
    lines = out.split("\n")
    assert lines[0] == "dropbear.@dropbear[0].PasswordAuth='0'"
    assert lines[1] != f"system.@system[0].password='{SECRET_VALUE}'"
    assert PLACEHOLDER.search(lines[1])
    assert SECRET_VALUE not in out
