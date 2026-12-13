"""The LDAP filter escape and the full path of powershell.exe.

Every place Newton makes Windows run PowerShell (an sshd ForceCommand, a
SYSTEM scheduled task, a child process of the build helper) names the full
path of Windows PowerShell 5.1, so a powershell.exe earlier on the search path
of that context is never the one that runs.

ConvertTo-NewtonFilterText escapes, as RFC 4515 allows for any octet, every
byte outside printable ASCII as well as the four special characters, so a name
with a non-ASCII letter is sent as its UTF-8 octets and a control byte never
reaches the filter raw.  ``win_filter_text_probe.ps1`` holds the cases: the
tests run it under PowerShell 7, and the lab DC run proves Windows PowerShell
5.1.

Also the ASCII-source trap of Windows PowerShell 5.1: a .ps1 with no BOM is read
in the ANSI code page, so every shipped .ps1 stays pure ASCII.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from newton_mcp.ad import setupgen, setupgen_write
from pwsh_path import PWSH

ROOT = Path(__file__).resolve().parents[3]
PACKAGE = ROOT / "mcp" / "newton_mcp"
WRITE_PS1 = PACKAGE / "ad" / "collector" / "write.ps1"
PROBE = Path(__file__).resolve().parent / "win_filter_text_probe.ps1"

#: The one PowerShell Newton runs on a Windows host.
FULL_PATH = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def _shipped(*suffixes: str) -> list[Path]:
    return sorted(
        path for path in PACKAGE.rglob("*")
        if path.is_file() and path.suffix in suffixes and "__pycache__" not in path.parts
    )


def _bare_uses(text: str) -> list[str]:
    """Every start of powershell (with or without .exe) not preceded by the
    full directory.  The module name WindowsPowerShell and words such as
    "Windows PowerShell" or "PowerShell 7" are not starts.

    Python sources double their backslashes, so the text before a match is
    read with ``\\\\`` folded to ``\\`` first.
    """
    found = []
    for match in re.finditer(r"(?<![\w\\/-])powershell(?:\.exe)?(?=[\s'\"]|$)(?! \d)", text, re.IGNORECASE):
        if not match.group(0).lower().endswith(".exe") and not re.search(
            r"(ForceCommand|-Execute|&|^|\n|`)\s*['\"]?$", text[max(0, match.start() - 40) : match.start()]
        ):
            continue
        before = text[max(0, match.start() - 80) : match.start()].replace("\\\\", "\\")
        if not before.endswith("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\"):
            line = text.count("\n", 0, match.start()) + 1
            found.append(f"line {line}")
    return found


def test_every_shipped_powershell_exe_is_the_full_path() -> None:
    files = _shipped(".py", ".ps1", ".md")
    assert len(files) > 50, files
    assert any(path.suffix == ".md" for path in files), files  # a wrong path list cannot pass silently
    bare = {}
    for path in files:
        uses = _bare_uses(path.read_text(encoding="utf-8"))
        if uses:
            bare[str(path.relative_to(ROOT))] = uses
    assert not bare, bare


def test_the_bare_use_check_catches_both_spellings() -> None:
    assert _bare_uses("$action.Path = 'powershell.exe'") == ["line 1"]
    assert _bare_uses("'    ForceCommand powershell.exe -NoProfile'") == ["line 1"]
    assert _bare_uses("    powershell -NoProfile -File collector.ps1 > out.json") == ["line 1"]
    assert _bare_uses("$action = New-ScheduledTaskAction -Execute 'powershell'") == ["line 1"]
    assert _bare_uses("Windows PowerShell 5.1 reads it; PowerShell 7 too") == []
    assert _bare_uses("$action.Path = '" + FULL_PATH + "'") == []
    assert _bare_uses("'ForceCommand " + FULL_PATH.replace("\\", "\\\\") + " -NoProfile'") == []


def test_every_shipped_ps1_is_pure_ascii() -> None:
    files = [*_shipped(".ps1"), PROBE]
    assert len(files) >= 5, files
    for path in files:
        data = path.read_bytes()
        bad = [i for i, byte in enumerate(data) if byte > 0x7F]
        assert not bad, f"{path.name}: a byte above 0x7F at offset {bad[0]}"


def _filter_function() -> str:
    text = WRITE_PS1.read_text(encoding="utf-8")
    start = text.index("function ConvertTo-NewtonFilterText {")
    return text[start : text.index("\n}\n", start) + 3]


def test_the_filter_escape_hex_escapes_every_byte_outside_printable_ascii() -> None:
    body = _filter_function()
    assert "($byte -lt 0x20)" in body
    assert "($byte -ge 0x7F)" in body
    for special in ("0x5C", "0x2A", "0x28", "0x29"):  # \ * ( )
        assert f"($byte -eq {special})" in body
    # the byte is cast to a character only after the escape test: a
    # non-ASCII octet never becomes a Latin-1 character in the filter
    assert body.index("-ge 0x7F") < body.index("[char]$byte")


def test_the_probe_checks_the_cases_the_fix_is_for() -> None:
    probe = PROBE.read_text(encoding="utf-8")
    for expected in ("'\\C3\\A9'", "'\\E2\\82\\AC'", "'a\\09b'", "'\\00'", "'\\7F'", "'a\\2Ab\\28c\\29\\5C'",
                     "'\\2A\\28\\29\\5C'", "'\\F0\\9F\\98\\80'"):
        assert expected in probe, expected


def _starts_in(script: str) -> list[str]:
    """Each powershell start in a rendered script, with what precedes it."""
    return [script[max(0, m.start() - len(FULL_PATH)) : m.end()]
            for m in re.finditer(r"powershell\.exe", script, re.IGNORECASE)]


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"


@pytest.mark.parametrize("render", [
    lambda: setupgen.windows_script(domain="win.newton.test", pubkey=KEY, device="windc1", host="windc1.win.newton.test"),
    lambda: setupgen_write.windows_write_script(
        approval_salt=None, domain="win.newton.test", pubkey=KEY, device="windc1",
        host="windc1.win.newton.test", ous=["OU=Users,DC=win,DC=newton,DC=test"]),
], ids=["audit-setup", "write-setup"])
def test_the_rendered_setup_scripts_start_only_the_full_path(render) -> None:
    """Rendered, not read from source: each start is the full path with
    single backslashes (the bootstrap render has the same test in
    build/test_build_bootstrap.py)."""
    starts = _starts_in(render())
    assert len(starts) >= 2, starts
    for start in starts:
        assert start.endswith(FULL_PATH), start
        assert "\\\\" not in start, start


def test_the_filter_escape_runs_the_probe_cases(tmp_path) -> None:
    """The probe cases run against the function itself under PowerShell 7
    on every test run; the lab DC run proves Windows PowerShell 5.1."""
    from pwsh_path import require_pwsh

    pwsh = require_pwsh(PWSH, "ConvertTo-NewtonFilterText")
    script = tmp_path / "probe.ps1"
    script.write_text(_filter_function() + "\n" + PROBE.read_text(encoding="utf-8"), encoding="ascii")
    done = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(script)],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert re.search(r"passed=(\d+) failed=0", done.stdout), done.stdout
    assert int(re.search(r"passed=(\d+)", done.stdout).group(1)) >= 10, done.stdout
