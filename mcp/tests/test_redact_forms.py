from __future__ import annotations

import os

import pytest

from newton_mcp import redact


SECRET = "ObviousFakeMultilineSecret987"
KEY = b"r" * 32


def test_multiline_dotted_secret_is_one_value_and_following_line_survives():
    text = f"wireless.x.key='alpha\n{SECRET}'\nwireless.x.ssid='safe'"
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert out.count("<redacted:") == 1
    assert "wireless.x.ssid='safe'" in out


def test_multiline_file_secret_is_one_value_and_following_line_survives():
    text = f"config wifi-iface 'x'\n\toption key 'alpha\n{SECRET}'\n\toption ssid 'safe'"
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert out.count("<redacted:") == 1
    assert "option ssid 'safe'" in out


def test_closed_file_quote_with_comment_does_not_swallow_next_line():
    text = "\toption key 'alpha' # note\n\toption ssid 'safe'"
    out = redact.redact_text(text, KEY)
    assert "# note" not in out
    assert "option ssid 'safe'" in out


@pytest.mark.parametrize("hash_id", ["2", "2x", "3", "7", "gy", "apr1", "md5", "sha1", "sha256", "sha512"])
def test_additional_shadow_hash_ids_are_redacted(hash_id):
    value = f"${hash_id}$salt$ObviousFakeHash987"
    out = redact.redact_text(f"root:{value}:0:0:99999:7:::", KEY)
    assert value not in out
    assert "root:<redacted:" in out


def test_legacy_des_shadow_field_and_negative_lines():
    secret = "Ab12Cd34Ef56g"
    line = f"root:{secret}:0:0:99999:7:::"
    assert secret not in redact.redact_text(line, KEY)
    for safe in (
        "daemon:*:0:0:99999:7:::", "root:!:0:0:99999:7:::",
        "root:x:0:0:root:/root:/bin/ash",
    ):
        assert redact.redact_text(safe, KEY) == safe


@pytest.mark.parametrize(
    "label",
    ["PGP PRIVATE KEY BLOCK", "OpenVPN Static key V1"],
)
@pytest.mark.parametrize("terminated", [True, False])
def test_additional_private_key_blocks_redact_to_end(label, terminated):
    text = f"-----BEGIN {label}-----\n{SECRET}"
    if terminated:
        text += f"\n-----END {label}-----"
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert out.startswith("<redacted:")


@pytest.mark.parametrize("length", [0, 1, 31, 33, 64])
def test_existing_key_must_be_exactly_32_bytes(tmp_path, length):
    path = tmp_path / "redact.key"
    path.write_bytes(b"x" * length)
    os.chmod(path, 0o600)
    with pytest.raises(RuntimeError, match=r"exactly 32 bytes.*redact\.key"):
        redact._load_or_create_key(tmp_path)


def test_atomic_key_creation_returns_winners_key_on_link_race(tmp_path, monkeypatch):
    winner = b"w" * 32

    def losing_link(_source, destination):
        destination = os.fspath(destination)
        with open(destination, "xb") as stream:
            stream.write(winner)
        os.chmod(destination, 0o600)
        raise FileExistsError(destination)

    monkeypatch.setattr(redact.os, "link", losing_link)
    assert redact._load_or_create_key(tmp_path) == winner
    assert (tmp_path / "redact.key").read_bytes() == winner
    assert not list(tmp_path.glob(".redact.key.*"))


def test_created_key_is_32_bytes_mode_0600(tmp_path):
    key = redact._load_or_create_key(tmp_path)
    assert len(key) == 32
    assert (tmp_path / "redact.key").stat().st_mode & 0o777 == 0o600


def test_new_multiline_and_block_forms_are_idempotent():
    text = f"wireless.x.key='a\n{SECRET}'\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n{SECRET}"
    once = redact.redact_text(text, KEY)
    assert redact.redact_text(once, KEY) == once


@pytest.mark.parametrize(
    "text",
    [
        f"psk:a\r{SECRET}\t\n",
        f"psk=a\r{SECRET}\t\n",
        f"wireless.x.key=a\r{SECRET}\t\n",
        f"psk:a\r&{SECRET}\n",
        f"psk:a\x0b#{SECRET}\n",
        f"psk=a\r#\r\r{SECRET}\n",
        f"psk:a\u2028&{SECRET}\n",
        f"psk:a\x1e&{SECRET}\r\n",
        "psk:<redacted:1e9ba3b8>\t\n",
        "psk: <redacted:1e9ba3b8> \n",
        "psk=<redacted:1e9ba3b8>\t\n",
        "wireless.x.key=<redacted:1e9ba3b8>\t\n",
        "wireless.x.key='<redacted:1e9ba3b8>'\t\n",
    ],
)
def test_a_placeholder_with_trailing_blanks_is_not_redacted_again(text):
    """A second pass keeps the placeholder a first pass wrote, even when
    blanks or a lone line break other than a newline follow it (found by
    fuzzing: a CR, a vertical tab or U+2028 in the value)."""
    once = redact.redact_text(text, KEY)
    assert SECRET not in once
    assert redact.redact_text(once, KEY) == once


@pytest.mark.parametrize(
    "text",
    [
        f'msg "key":"\n"psk": "{SECRET}"',
        f'"key":"x\n"psk": "{SECRET}"\n',
        f'"key": "x\n  "psk": "{SECRET}",\n',
        f'"Wkey":"x\r\n"wpa_psk": "{SECRET}"\r\n',
        f'"key":"x\\\n"psk": "{SECRET}"\n',
        f'x"key":\n"admin_password": "{SECRET}"',
        f'"key": "psk": "{SECRET}"',
        f'"key": "{SECRET}": x',
        f'a"key":""key":{SECRET}',
        f'<ekey="key":""key": "{SECRET}"',
    ],
)
def test_an_unclosed_json_string_does_not_hide_the_next_lines_secret(text):
    """A JSON string ends, unclosed, at a quote that opens the next member's
    name: read as a close, that quote hid the member and its secret was
    shown.  A
    string with a colon after it, or a closing quote that also opens the
    next name, hid the next member the same way (found by fuzzing; a log
    line can end in '"key":"')."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out


_NAME = "psk"


@pytest.mark.parametrize(
    "text",
    [
        f'"{_NAME}"::"{_NAME}": "{_NAME}":"\n{SECRET}',
        f'"{_NAME}": "{_NAME}":"\n{SECRET}',
        f'"{_NAME}":x "{_NAME}":"\n{SECRET}',
        f'"{_NAME}"::"{_NAME}": "{_NAME}"\n:"\n{SECRET}',
        f'"{_NAME}": "{_NAME}": "\n{SECRET}',
    ],
)
def test_a_malformed_value_before_an_unclosed_secret_string_keeps_it_redacted(text):
    """A malformed value is cut at the end of its line, but when it is itself
    a secret member's name whose value is a string that opens on that line (or
    after a colon on the next) and never closes, the cut runs to the end of
    the text: the lone member is redacted whole, and so is the same member
    after a malformed prefix."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out


@pytest.mark.parametrize(
    "text",
    [
        '"key":[""]key":"',
        '"key":[""""""]:',
        f'"key":[""]key": "{SECRET}"',
        f'"key": abc :{SECRET}',
    ],
)
def test_redaction_is_its_own_fixed_point(text):
    """A placeholder can make the text beside it read as a new secret form;
    the passes run until the text stops changing, so a second call changes
    nothing (found by fuzzing)."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out


@pytest.mark.parametrize(
    "text",
    [
        f'{{"password": "abc\n{SECRET}"}}',
        f'{{"psk": "abc\n{SECRET}\n"}}',
    ],
)
def test_a_json_secret_broken_over_lines_is_redacted_whole(text):
    """A secret JSON string that runs over a newline is redacted to its
    closing quote, as before the member-name fix; only a quote that opens
    the next member name ends it early."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out


@pytest.mark.parametrize(
    "text",
    [
        f'{{"psk": "line1\nline2{SECRET}": 5}}',
        f'{{\n  "key": "part1\n  {SECRET}": "x"\n}}',
        f'{{"psk": "x": 1, "key":\n  "{SECRET}"}}',
        f'{{"psk": 1 : "key":\n  "{SECRET}"}}',
        f'{{"psk": x"psk": ": {SECRET}\\"',
        f'{{"psk": "abc"glued {SECRET}"}}',
        f'{{"psk": "abc""glued {SECRET}"}}',
        f'{{"psk": "x": 1, "name": "a", "key":\n  "{SECRET}"}}',
        f'{{"psk": "abc""key": "{SECRET}"}}',
        f'{{"psk": "wifi_psk": \n  {SECRET}"}}',
    ],
)
def test_a_json_value_with_a_colon_after_it_does_not_show_what_follows(text):
    """A value with a colon after it is redacted to the end of the line its
    own end is on, and that cut stops at a secret member name inside it, so
    the member's value on the next line is still judged (found by review)."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out


@pytest.mark.parametrize(
    "text",
    [
        f'ssid="home"\rpsk="pa"ss {SECRET}"\r',
        f'x\rpassword: "abc" {SECRET}',
        f'x\x0cpsk="pa"ss {SECRET}"',
        f'x password: "abc" {SECRET}',
    ],
)
def test_a_line_after_a_lone_break_is_judged_as_a_line(text):
    """After a lone CR, form feed or U+2028 the next part is a line of its
    own: a quoted value with text after its closing quote is redacted to the
    end of that line, not just to the quote (found by review)."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out


@pytest.mark.parametrize(
    "text",
    [
        '"psk": "x" "ssid": "home"',
        '"psk": 1 "ssid": "home"',
        '"psk": "x"  "ssid": "home"\n',
        '"psk": "x""ssid": "home"',
    ],
)
def test_redaction_settles_in_one_round_after_a_value_with_a_member_after_it(text):
    """A value with a member name after it is malformed and takes the rest
    of its line; the result, a placeholder with the next member after it,
    is final, so a second round changes nothing (found by a timing test:
    every placeholder was redacted again)."""
    once = redact._redact_once(text, KEY, "<redacted:{fp}>")
    assert "home" not in once
    assert redact._redact_once(once, KEY, "<redacted:{fp}>") == once


@pytest.mark.parametrize(
    "text",
    [
        f'"psk": "abc" "x": {SECRET}',
        f'"psk": "abc""x": {SECRET}',
        f'"psk": abc "x": {SECRET}',
    ],
)
def test_a_secret_with_a_quote_in_it_is_redacted_to_its_line_end(text):
    """A secret printed with an unescaped quote ('abc" "x": y') reads as a
    value and a member after it: the rest of the line goes with the value
    (found by review)."""
    out = redact.redact_text(text, KEY)
    assert SECRET not in out
    assert redact.redact_text(out, KEY) == out
