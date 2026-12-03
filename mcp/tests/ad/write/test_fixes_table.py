"""The fixes table of the Active Directory audit (1.6.2).

The table says where the fix of a finding goes: Newton writes it, the
owner runs a script, or Newton explains it.  The table is checked when
it is loaded, so a table that is half right never plans half of a
domain: an id the catalogue does not know, a catalogue id the table does
not hold, a key Newton does not know and a Newton row whose verb or
value does not fit are all refusals.

The bit of every Newton row is read from the check that tests it, so the
table cannot drift away from the catalogue.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from newton_mcp.ad import catalogue, fixes
from newton_mcp.ad.checks import accounts
from newton_mcp.ad.write import request


#: The table the installer ships.
TABLE = Path(__file__).resolve().parents[4] / "profiles" / "ad" / "fixes.toml"


def _rows() -> dict[str, fixes.FixRow]:
    """The rows of the shipped table."""
    return fixes.load_fixes(TABLE)


def test_every_catalogue_id_has_one_row() -> None:
    """The table holds one row for every check of the catalogue."""
    rows = _rows()

    assert set(rows) == {check.id for check in catalogue.CHECKS}
    assert len(rows) == len(catalogue.CHECKS) == 52


def test_no_id_in_two_tiers(tmp_path: Path) -> None:
    """A table that holds one id twice is refused whole."""
    doubled = tmp_path / "fixes.toml"
    doubled.write_text(
        '[fixes."AD-A-02"]\n'
        'tier = "newton"\n'
        'verb = "disable"\n'
        'value = "none"\n'
        '[fixes."AD-A-02"]\n'
        'tier = "script"\n',
        encoding="utf-8",
    )

    with pytest.raises(fixes.FixesError):
        fixes.load_fixes(doubled)


def test_counts_9_18_25() -> None:
    """The split of the tiers is the one of the design note."""
    counts = Counter(row.tier for row in _rows().values())

    assert counts["newton"] == 9
    assert counts["script"] == 18
    assert counts["explain"] == 25
    assert sum(counts.values()) == 52


def test_newton_rows_bits_match_the_checks() -> None:
    """Every Newton row clears the bit its own check tests.

    The bits are read from the constants of the checks themselves, so a
    row that names another bit than its check fails here.
    """
    rows = _rows()

    assert accounts.UAC_DONT_REQUIRE_PREAUTH == 0x00400000 == 4194304
    assert accounts.UAC_PASSWD_NOTREQD == 0x00000020 == 32
    assert accounts.UAC_ENCRYPTED_TEXT_PWD_ALLOWED == 0x00000080 == 128
    assert accounts.UAC_DONT_EXPIRE_PASSWORD == 0x00010000 == 65536

    assert rows["AD-A-08"].verb == "uac-clear"
    assert rows["AD-A-08"].value == f"bit:{accounts.UAC_DONT_REQUIRE_PREAUTH}"
    assert rows["AD-A-16"].verb == "uac-clear"
    assert rows["AD-A-16"].value == f"bit:{accounts.UAC_PASSWD_NOTREQD}"
    assert rows["AD-A-17"].verb == "uac-clear"
    assert rows["AD-A-17"].value == f"bit:{accounts.UAC_DONT_EXPIRE_PASSWORD}"
    assert rows["AD-A-18"].verb == "uac-clear"
    assert rows["AD-A-18"].value == f"bit:{accounts.UAC_ENCRYPTED_TEXT_PWD_ALLOWED}"

    assert rows["AD-A-02"].verb == "disable"
    assert rows["AD-A-21"].verb == "disable"
    assert rows["AD-A-24"].verb == "disable"
    assert rows["AD-A-14"].verb == "enc-types"
    assert rows["AD-A-14"].value == "etypes"
    assert rows["AD-A-44"].verb == "maq"
    assert rows["AD-A-44"].value == "maq:0"

    # the encryption types the enc-types sets are the strong ones of the
    # check that found the weak ones.
    assert accounts.ENC_AES_ONLY == 0x18 == 24
    assert accounts.ENC_WEAK == 0x07

    for row in rows.values():
        if row.tier != "newton":
            continue
        assert row.verb in request.VERBS
        if row.value is not None and row.value.startswith("bit:"):
            assert int(row.value[len("bit:") :]) in request.UAC_CLEAR_BITS


def test_unknown_key_refused(tmp_path: Path) -> None:
    """A key Newton does not know refuses the whole table."""
    table = tmp_path / "fixes.toml"
    table.write_text(
        '[fixes."AD-A-02"]\n'
        'tier = "newton"\n'
        'verb = "disable"\n'
        'value = "none"\n'
        'note = "the note"\n'
        'command = "Disable-ADAccount"\n',
        encoding="utf-8",
    )

    with pytest.raises(fixes.FixesError):
        fixes.load_fixes(table)


def test_unknown_id_refused(tmp_path: Path) -> None:
    """A check the catalogue does not know refuses the whole table."""
    table = tmp_path / "fixes.toml"
    table.write_text(
        '[fixes."AD-A-99"]\n'
        'tier = "script"\n',
        encoding="utf-8",
    )

    with pytest.raises(fixes.FixesError):
        fixes.load_fixes(table)


def test_newton_row_without_verb_refused(tmp_path: Path) -> None:
    """A Newton row without a verb refuses the whole table."""
    table = tmp_path / "fixes.toml"
    table.write_text(
        '[fixes."AD-A-02"]\n'
        'tier = "newton"\n'
        'value = "none"\n',
        encoding="utf-8",
    )

    with pytest.raises(fixes.FixesError):
        fixes.load_fixes(table)


def test_a_missing_catalogue_id_refuses_the_table(tmp_path: Path) -> None:
    """A table that leaves a check of the catalogue out is refused."""
    table = tmp_path / "fixes.toml"
    table.write_text(
        '[fixes."AD-A-02"]\n'
        'tier = "newton"\n'
        'verb = "disable"\n'
        'value = "none"\n',
        encoding="utf-8",
    )

    with pytest.raises(fixes.FixesError):
        fixes.load_fixes(table)


def test_a_newton_row_with_a_value_that_does_not_fit_refused(tmp_path: Path) -> None:
    """A Newton row whose value does not fit its verb is refused."""
    table = tmp_path / "fixes.toml"
    table.write_text(
        '[fixes."AD-A-02"]\n'
        'tier = "newton"\n'
        'verb = "disable"\n'
        'value = "bit:32"\n',
        encoding="utf-8",
    )

    with pytest.raises(fixes.FixesError):
        fixes.load_fixes(table)
