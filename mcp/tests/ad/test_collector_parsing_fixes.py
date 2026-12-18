"""Collector parsing: the ADSI limit codes and the filter-name scan.

Microsoft, "Win32 Error Codes" (ADSI returns 0x80070000 plus the Win32 code):
ERROR_DS_TIMELIMIT_EXCEEDED 8226 = 0x80072022, ERROR_DS_SIZELIMIT_EXCEEDED
8227 = 0x80072023, ERROR_DS_ADMIN_LIMIT_EXCEEDED 8228 = 0x80072024,
ERROR_DS_REFERRAL 8235 = 0x8007202B.  The values 0x80072003 and 0x80072004 are
not limit codes.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import re
from pathlib import Path

import pytest

from newton_mcp.ad import forbidden, queryset

COLLECTOR_DIR = Path(__file__).resolve().parents[2] / "newton_mcp" / "ad" / "collector"
PS1 = (COLLECTOR_DIR / "collector.ps1").read_text(encoding="utf-8")


def _status_function() -> str:
    start = PS1.index("function Get-StatusForError")
    end = PS1.index("function Get-SearchRootStatusForError")
    return PS1[start:end]


def test_adsi_time_and_size_limit_codes_are_the_win32_ones() -> None:
    body = _status_function()
    assert re.search(
        r"0x80072023'\s*\)\s*\{\s*return ,@\{ status = 'truncated'; error_code = 'size_limit'", body
    )
    assert re.search(
        r"0x80072022'\s*\)\s*\{\s*return ,@\{ status = 'truncated'; error_code = 'time_limit'", body
    )
    assert "0x80072004" not in body
    assert "0x80072003" not in body


def test_adsi_referral_is_not_an_access_denial() -> None:
    body = _status_function()
    denied_line = next(line for line in body.splitlines() if "0x80070005" in line)
    assert "0x8007202B" not in denied_line


def _samba():
    loader = importlib.machinery.SourceFileLoader("nas_parsing", str(COLLECTOR_DIR / "newton-ad-samba"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("nas_parsing", loader))
    loader.exec_module(module)
    return module


HOSTILE = [
    "(unicodePwd=*)",
    "(unicodePwd;binary=*)",
    "(unicodePwd\t=*)",
    "(&(cn=a)(unicodePwd;x=a))",
    "(unicodePwd\n>=a)",
]


@pytest.mark.parametrize("flt", HOSTILE)
def test_samba_scanner_agrees_with_the_python_side(flt: str) -> None:
    forbidden_names = {n.lower() for n in forbidden.FORBIDDEN_ATTRIBUTES}
    assert "unicodepwd" in {n.lower() for n in queryset.filter_attributes(flt)}
    query = {"attrs": ["cn"], "binary": [], "presence_only": False, "filter": flt}
    assert _samba()._forbidden_problem(query, forbidden_names) == "filter"


def test_samba_scanner_keeps_values_that_look_like_names_out() -> None:
    assert _samba()._filter_attributes("(cn=unicodePwd)") == {"cn"}


def test_windows_scanner_reads_options_whitespace_and_underscore() -> None:
    start = PS1.index("function Get-FilterAttributeNames")
    body = PS1[start : PS1.index("function Get-ForbiddenProblem")]
    assert "[A-Za-z0-9;_-]" in body
    assert "IsWhiteSpace" in body
    assert "-split ';'" in body or "IndexOf(';')" in body
