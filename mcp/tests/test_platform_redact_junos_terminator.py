"""A Junos secret value keeps its ';' whatever its shape, and the pass is idempotent."""

from __future__ import annotations

import time

import pytest

from newton_mcp.adapters import platform_redact


@pytest.mark.parametrize(
    "line",
    [
        'encrypted-password "X1";',
        'set system root-authentication encrypted-password "$6$abc$hash";',
        "encrypted-password abc;",
        "encrypted-password $6$abc$hash;",
    ],
)
def test_junos_terminator_is_kept_and_the_pass_is_idempotent(line: str) -> None:
    once = platform_redact.redact("junos", line)
    assert once.endswith("<redacted>;"), once
    assert platform_redact.redact("junos", once) == once


@pytest.mark.parametrize(
    "line",
    [
        "authentication-key 1234;",
        "authentication-key 1;",
        "authentication-key 0123;",
    ],
)
def test_a_digits_key_that_ends_the_statement_is_redacted(line: str) -> None:
    """Digits that end the statement are the key itself, not an index."""
    once = platform_redact.redact("junos", line)
    assert once == "authentication-key <redacted>;", once
    assert platform_redact.redact("junos", once) == once


def test_an_index_followed_by_more_tokens_is_kept() -> None:
    line = "authentication-key 1 key abc;"
    assert platform_redact.redact("junos", line).startswith("authentication-key 1 ")


@pytest.mark.parametrize(
    "line",
    [
        "pre-shared-key ascii-text 12345678;",
        "pre-shared-key ascii-text abcdef;",
        "pre-shared-key hexadecimal 1234abcd;",
        'pre-shared-key ascii-text "abc def";',
    ],
)
def test_a_key_type_word_does_not_hide_the_key_after_it(line: str) -> None:
    """The type word of an ike key is only its form; the value after it is hidden."""
    once = platform_redact.redact("junos", line)
    for leaked in ("12345678", "abcdef", "1234abcd", "abc def"):
        assert leaked not in once, once
    assert platform_redact.redact("junos", once) == once


# The exemption of a value that is only digits is for an index, and an
# index is a bare number that is not the last token of its statement.
# A key that is only digits was kept as an index when a space stood
# before the ';' or when the digits were in quotes.  The key of ntp
# ("authentication-key 1 type md5 value KEY") and the key of an ospf
# authentication ("authentication md5 1 key KEY") followed a word the
# pass did not know, so the key stayed in clear.


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        pytest.param(
            "authentication-key 1234 ;",
            "authentication-key <redacted> ;",
            id="space-before-the-terminator",
        ),
        pytest.param(
            "authentication-key 1234\t;",
            "authentication-key <redacted>\t;",
            id="tab-before-the-terminator",
        ),
        pytest.param(
            'authentication-key "1234";',
            "authentication-key <redacted>;",
            id="digits-in-double-quotes",
        ),
        pytest.param(
            "authentication-key '1234' ;",
            "authentication-key <redacted> ;",
            id="digits-in-single-quotes",
        ),
        pytest.param(
            'set system ntp authentication-key "1234"',
            "set system ntp authentication-key <redacted>",
            id="quoted-digits-in-the-set-form",
        ),
    ],
)
def test_digits_that_are_a_key_are_hidden_whatever_ends_the_statement(
    line: str, expected: str
) -> None:
    """Digits under an index label are the key unless a bare index follows tokens."""
    once = platform_redact.redact("junos", line)
    assert once == expected, once
    assert "1234" not in once, once
    assert platform_redact.redact("junos", once) == once


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        pytest.param(
            "set system ntp authentication-key 1 type md5 value 1234",
            "set system ntp authentication-key 1 type md5 value <redacted>",
            id="ntp-key-set-form",
        ),
        pytest.param(
            "authentication-key 1 type md5 value 1234 ;",
            "authentication-key 1 type md5 value <redacted> ;",
            id="ntp-key-terminator-kept",
        ),
        pytest.param(
            "set system ntp authentication-key 1 value 1234",
            "set system ntp authentication-key 1 value <redacted>",
            id="ntp-key-value-on-its-own-line",
        ),
        pytest.param(
            'authentication-key 1 type md5 value "1234";',
            "authentication-key 1 type md5 value <redacted>;",
            id="ntp-key-in-quotes",
        ),
        pytest.param(
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 "
            "authentication md5 1 key 1234",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 "
            "authentication md5 1 key <redacted>",
            id="ospf-key-set-form",
        ),
        pytest.param(
            "authentication md5 1 key 1234;",
            "authentication md5 1 key <redacted>;",
            id="ospf-key-terminator-kept",
        ),
        pytest.param(
            "authentication md5 1 key 1234 ;",
            "authentication md5 1 key <redacted> ;",
            id="ospf-key-space-before-the-terminator",
        ),
        pytest.param(
            'authentication md5 1 key "1234" ;',
            "authentication md5 1 key <redacted> ;",
            id="ospf-key-in-quotes",
        ),
    ],
)
def test_the_key_after_the_word_value_or_key_is_hidden(
    line: str, expected: str
) -> None:
    """The index is kept and the key after "value" or "key" is hidden."""
    once = platform_redact.redact("junos", line)
    assert once == expected, once
    assert "1234" not in once, once
    assert platform_redact.redact("junos", once) == once


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            "set system ntp authentication-key 1",
            id="the-index-of-a-key",
        ),
        pytest.param(
            "set system ntp authentication-key 1 type md5",
            id="the-index-and-the-type-without-a-value",
        ),
        pytest.param(
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1",
            id="the-id-of-an-ospf-key",
        ),
        pytest.param(
            "set security authentication-key-chains key-chain lab key 0",
            id="the-index-of-a-key-chain",
        ),
    ],
)
def test_an_index_is_still_kept(line: str) -> None:
    """A bare index with no statement terminator behind it is not a secret."""
    assert platform_redact.redact("junos", line) == line


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        pytest.param("encrypted-password ;", "encrypted-password <redacted>;", id="label"),
        pytest.param(
            "authentication-key 1 type md5 value ;",
            "authentication-key 1 type md5 value <redacted>;",
            id="value",
        ),
        pytest.param("authentication md5 1 key ;", "authentication md5 1 key <redacted>;", id="key"),
    ],
)
def test_a_value_that_is_only_the_terminator_is_hidden(
    line: str, expected: str
) -> None:
    """A label, a "value" or a "key" whose value is empty hides it all the same."""
    once = platform_redact.redact("junos", line)
    assert once == expected, once
    assert platform_redact.redact("junos", once) == once


@pytest.mark.parametrize(
    "line",
    [
        "set system ntp authentication-key 1 type md5 value <redacted>;",
        "set system ntp authentication-key 1 type md5 value <redacted:0a1b2c3d> ;",
        'set system ntp authentication-key 1 type md5 value "<redacted>";',
        "authentication md5 1 key <redacted>;",
        "authentication md5 1 key <redacted:0a1b2c3d> ;",
        'authentication md5 1 key "<redacted:0a1b2c3d>";',
        "authentication-key <redacted> ;",
    ],
)
def test_a_placeholder_after_value_or_key_is_terminal(line: str) -> None:
    """A placeholder is kept as it is, quoted or not, with its terminator."""
    assert platform_redact.redact("junos", line) == line


def test_the_rules_of_value_and_key_are_linear_time() -> None:
    """The rules may not backtrack on a long line of heads without a key."""
    for body in (
        "authentication-key 1 type md5 " * 20_000,
        "authentication md5 1 " * 25_000,
        "authentication-key 1 " * 30_000 + "value 1234",
        "authentication md5 1 " * 25_000 + "key 1234",
    ):
        started = time.process_time()
        out = platform_redact.redact("junos", body)
        assert time.process_time() - started < 5.0, len(body)
        assert "1234" not in out
