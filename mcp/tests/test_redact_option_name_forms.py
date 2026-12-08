"""File-form option names that are quoted or hold a hyphen.

A UCI file-form ``option``/``list`` line may spell its option name bare,
single-quoted or double-quoted, and a name may hold ``-``.  Every one of those
shapes must reach the file-form masker, the masked line must keep the name as
it was written, and the fingerprint must still be computed from the bare name.
"""

from __future__ import annotations

import re

from newton_mcp import redact


KEY = b"k" * 32
PLACEHOLDER_RE = re.compile(r"<redacted:([0-9a-f]{8})>")


def test_single_quoted_secret_option_name_is_masked():
    """`option 'password' 'hunter2value'` is masked and keeps its quoted name."""
    out = redact.redact_text("option 'password' 'hunter2value'", KEY)
    assert "hunter2value" not in out
    assert "<redacted:" in out
    assert out.startswith("option 'password' '")


def test_double_quoted_secret_option_name_is_masked():
    """`option "key" "hunter2value"` is masked and keeps its double quotes."""
    out = redact.redact_text('option "key" "hunter2value"', KEY)
    assert "hunter2value" not in out
    assert "<redacted:" in out
    assert out.startswith('option "key" ')


def test_hyphenated_secret_option_name_is_masked():
    """`option wpa-pass 'hunter2value'` is masked: `-` reads as `_` in the name."""
    out = redact.redact_text("option wpa-pass 'hunter2value'", KEY)
    assert "hunter2value" not in out
    assert "<redacted:" in out
    assert out.startswith("option wpa-pass '")


def test_hyphenated_quoted_list_name_is_masked():
    """`list 'wpa-pass' 'hunter2value'` is masked like the option form."""
    out = redact.redact_text("list 'wpa-pass' 'hunter2value'", KEY)
    assert "hunter2value" not in out
    assert "<redacted:" in out
    assert out.startswith("list 'wpa-pass' '")


def test_quoted_name_inside_a_config_block_is_masked():
    """A quoted name in a config block is masked; the plain line below survives."""
    text = (
        "config wifi-iface 'default_radio0'\n"
        "\toption 'key' 'hunter2value'\n"
        "\toption ssid 'Lab'\n"
    )
    out = redact.redact_text(text, KEY)
    assert "hunter2value" not in out
    assert "<redacted:" in out
    assert "option ssid 'Lab'" in out
    assert out.startswith("config wifi-iface 'default_radio0'\n\toption 'key' '<redacted:")


def test_quoted_non_secret_option_name_is_unchanged():
    """`option 'ssid' 'Lab'` is not a secret name, so the line stays as written."""
    text = "option 'ssid' 'Lab'"
    assert redact.redact_text(text, KEY) == text


def test_hyphenated_non_secret_option_name_is_unchanged():
    """`option ip-addr '192.168.50.1'` is not a secret name, so it stays as written."""
    text = "option ip-addr '192.168.50.1'"
    assert redact.redact_text(text, KEY) == text


def test_mismatched_name_quote_is_not_read_as_a_quoted_name():
    """`option 'password" 'hunter2value'` is not valid UCI and is returned unchanged.

    The name quote must be the same character on both sides, so this line never
    reads as a quoted option name and no masker touches it.
    """
    text = "option 'password\" 'hunter2value'"
    assert redact.redact_text(text, KEY) == text


def test_quoted_and_bare_names_share_one_fingerprint():
    """Both spellings of the same name in one section mask to the same fingerprint."""
    quoted = redact.redact_text(
        "config wifi-iface 'default_radio0'\n\toption 'password' 'x1'\n", KEY
    )
    bare = redact.redact_text(
        "config wifi-iface 'default_radio0'\n\toption password 'x1'\n", KEY
    )
    assert "x1" not in quoted and "x1" not in bare
    m_quoted = PLACEHOLDER_RE.search(quoted)
    m_bare = PLACEHOLDER_RE.search(bare)
    assert m_quoted is not None and m_bare is not None
    assert m_quoted.group(1) == m_bare.group(1)
