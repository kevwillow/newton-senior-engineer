"""The department OU recipe: an owner script (1.6.3).

Samba does not enforce an inheritable OWNER RIGHTS entry (measured
2026-12-03), so the creator of an OU holds WRITE_DAC on it, and Newton
never creates one.  ``ad-department-ou`` is a script recipe: planning it
returns the reviewed Windows and Samba commands the owner runs as their
own admin, and nothing is sent to a domain controller and nothing is
written to disk.

The only text the caller controls is the name of the new OU.  It is
checked against an allow-list (letters, digits, ``.``, ``_``, ``-`` and
single spaces, starting and ending with a letter or digit, 1 to 64
characters, ASCII only), and the commands are two fixed templates with
the name and the guid of the delegated parent put in.  The tests prove
that no allowed name can change what either command does.
"""

from __future__ import annotations

import dataclasses
import json
import os
import random
import shlex
import subprocess
from pathlib import Path
from typing import Any

import harness
import pytest

from newton_mcp.ad import fixes, recipes
from newton_mcp.ad.write import recipe, recipe_apply, recipe_script, store
from newton_mcp.ad.write.errors import WriteError


#: The GUID of the delegated OU the new OU is created under.
OU_GUID = "0a9619ff-8b86-d011-b42d-00c04fc964ff"

#: The GUID of the Domain Controllers OU of the lab: never delegated.
DC_OU_GUID = "dc9619ff-8b86-d011-b42d-00c04fc964ff"

#: The command templates, written out here on purpose: the test pins the
#: text, it does not read it back from the module.  ``{N}`` is the name
#: and ``{G}`` the guid.
WINDOWS_CREATE = (
    "& { $ErrorActionPreference = 'Stop'; "
    "$parent = (Get-ADOrganizationalUnit -Identity '{G}' -ErrorAction Stop)"
    ".DistinguishedName; if (-not $parent) { throw 'newton: the delegated "
    "OU {G} was not found; nothing was created' }; "
    "New-ADOrganizationalUnit -Name '{N}' -Path $parent "
    "-ProtectedFromAccidentalDeletion $true }"
)
WINDOWS_REVERT = (
    "& { $ErrorActionPreference = 'Stop'; "
    "$parent = (Get-ADOrganizationalUnit -Identity '{G}' -ErrorAction Stop)"
    ".DistinguishedName; if (-not $parent) { throw 'newton: the delegated "
    "OU {G} was not found; nothing was deleted' }; "
    "$ou = Get-ADOrganizationalUnit -Filter \"Name -eq '{N}'\" -SearchBase "
    "$parent -SearchScope OneLevel -ErrorAction Stop; if (-not $ou) { throw "
    "'newton: the OU to delete was not found under the delegated OU {G}; "
    "nothing was deleted' }; if (Get-ADObject -SearchBase "
    "$ou.DistinguishedName -SearchScope OneLevel -Filter * -ResultSetSize 1) "
    "{ throw 'newton: the OU to delete is not empty; nothing was changed' }; "
    "Set-ADOrganizationalUnit -Identity $ou -ProtectedFromAccidentalDeletion "
    "$false; try { Remove-ADOrganizationalUnit -Identity $ou -Confirm:$false } "
    "catch { $failed = $_; try { Set-ADOrganizationalUnit -Identity $ou "
    "-ProtectedFromAccidentalDeletion $true } catch { }; throw $failed } }"
)
SAMBA_LOOKUP = (
    "p=$(ldbsearch -H /var/lib/samba/private/sam.ldb -b '<GUID={G}>' "
    "--scope=base dn | sed -n '/^dn: /{s/^dn: //;:a;$!{N;s/\\n //;ta};P;q}'); "
)
SAMBA_CREATE = (
    SAMBA_LOOKUP + 'case "$p" in OU=*,DC=*) samba-tool ou create "OU={N},$p" ;; '
    "*) echo 'newton: the delegated OU {G} was not found; nothing was "
    "created' >&2; false ;; esac"
)
SAMBA_REVERT = (
    SAMBA_LOOKUP + 'case "$p" in OU=*,DC=*) samba-tool ou delete "OU={N},$p" ;; '
    "*) echo 'newton: the delegated OU {G} was not found; nothing was "
    "deleted' >&2; false ;; esac"
)

GOOD_NAMES = ["Sales", "Sales East", "A", "R.and.D", "it-ops_2", "a" + "b" * 62 + "c"]

BAD_NAMES = [
    "",
    "a" * 65,
    *[f"a{char}b" for char in ',+"\\<>;=#'],
    "a'b",
    "a`b",
    "a$b",
    "a(b",
    "a&b",
    "a|b",
    "a/b",
    " Sales",
    "Sales ",
    "Sales  East",
    "-Sales",
    "Sales.",
    "Sa\x00les",
    "Sa\tles",
    "Sales\n",
    "Sa\nles",
    "Sales\u00a0East",
    "S\u0430les",
    "\ufeffSales",
    "x'; rm -rf /; '",
    "$(id)",
    'x" ; id ; "',
]

#: The message of a bad name: it names the param and the rule, never
#: the value.
NAME_RULE = (
    "param ou_name: 1 to 64 characters of letters, digits, '.', '_', '-' "
    "and single spaces, starting and ending with a letter or digit"
)

#: The PowerShell of the tests (see ``tests/ad/pwsh_path.py``).
PWSH = Path(
    os.environ.get("NEWTON_PWSH") or Path.home() / ".local/opt/pwsh-7.4.6/pwsh"
)


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _never(*_args: Any, **_kwargs: Any) -> Any:
    """A send that fails the test: a script recipe sends nothing."""
    raise AssertionError("a script recipe sent something to a domain controller")


def _devices(delegated: tuple[str, ...] = (OU_GUID,)) -> dict[str, Any]:
    """The inventory of the lab, with the delegated OUs of the entry."""
    lab = harness.Lab()
    return {
        name: dataclasses.replace(
            device, platform="ad-samba-write", delegated_ous=delegated
        )
        for name, device in lab.devices.items()
    }


def _tree(root: Path) -> list[str]:
    """Every path under the state directory."""
    if not root.exists():
        return []
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


def _plan(values: Any, devices: dict[str, Any] | None = None) -> dict[str, Any]:
    """Plan the department OU recipe, with a send that fails the test."""
    return recipe.plan_recipe(
        harness.DOMAIN,
        "ad-department-ou",
        values,
        send=_never,
        devices=devices if devices is not None else _devices(),
    )


def _expected(template: str, name: str, guid: str) -> str:
    """The template with the name and the guid put in."""
    return template.replace("{N}", name).replace("{G}", guid)


def _strings(value: Any) -> list[str]:
    """Every string of a nested answer."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [one for item in value.values() for one in _strings(item)]
    if isinstance(value, (list, tuple)):
        return [one for item in value for one in _strings(item)]
    return []


# ---- the name --------------------------------------------------------------


@pytest.mark.parametrize("name", GOOD_NAMES)
def test_a_good_name_is_accepted(name: str) -> None:
    """A name of the allow-list is accepted exactly as written."""
    loaded = recipes.load_recipe("ad-department-ou")

    resolved = recipes.resolved_values(
        loaded, {"parent": OU_GUID.upper(), "ou_name": name}, (OU_GUID,)
    )

    assert resolved == {"parent": OU_GUID, "ou_name": name}
    assert len(name) <= 64


@pytest.mark.parametrize("name", [*BAD_NAMES, 7], ids=repr)
def test_a_bad_name_is_refused_and_the_message_does_not_echo_it(name: Any) -> None:
    """A name outside the allow-list is refused, and the refusal names
    the param and the rule, never the value."""
    loaded = recipes.load_recipe("ad-department-ou")

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolved_values(
            loaded, {"parent": OU_GUID, "ou_name": name}, (OU_GUID,)
        )

    message = str(caught.value)
    if isinstance(name, str):
        assert message == NAME_RULE
        if name.strip():
            assert name not in message
    else:
        assert message == "param ou_name: the value must be text"


# ---- the commands ----------------------------------------------------------


@pytest.mark.parametrize("name", GOOD_NAMES)
def test_the_commands_hold_only_the_name_and_the_guid(name: str) -> None:
    """Every command is its fixed template with the name and the guid put
    in, and nothing else."""
    built = recipe_script.commands(name, OU_GUID)

    assert built == {
        "windows": {
            "create": _expected(WINDOWS_CREATE, name, OU_GUID),
            "revert": _expected(WINDOWS_REVERT, name, OU_GUID),
        },
        "samba": {
            "create": _expected(SAMBA_CREATE, name, OU_GUID),
            "revert": _expected(SAMBA_REVERT, name, OU_GUID),
        },
    }
    for platform in built.values():
        for command in platform.values():
            assert "\n" not in command and "\r" not in command


def _alphabet() -> tuple[str, str]:
    """The characters the allow-list takes at the ends and in the middle
    of a name, measured through the check itself (every code point up to
    U+FFFF), so a widened allow-list widens what this test draws from."""
    ends = "".join(
        chr(code) for code in range(0x10000) if recipes.is_ou_name(chr(code))
    )
    middle = "".join(
        chr(code)
        for code in range(0x10000)
        if recipes.is_ou_name("a" + chr(code) + "b")
    )
    return ends, middle


def _names_of_the_alphabet(count: int) -> list[str]:
    """Names drawn from the allow-list, the edges included."""
    rng = random.Random(1630)
    ends, middle = _alphabet()
    names = list(GOOD_NAMES) + ["a b c", "a.-_b", "Z" * 64, "0 0"]
    while len(names) < count:
        length = rng.randint(1, 64)
        if length == 1:
            names.append(rng.choice(ends))
            continue
        inner = "".join(rng.choice(middle) for _ in range(length - 2))
        while "  " in inner:
            inner = inner.replace("  ", " a")[: length - 2]
        names.append(rng.choice(ends) + inner + rng.choice(ends))
    for name in names:
        assert recipes.OU_NAME_RE.fullmatch(name) and "  " not in name, name
    return names


#: What the fake ldbsearch prints by default: one record, as Samba does.
PARENT_DN = "OU=Parent,DC=lab,DC=example"
LDB_FOUND = f"# record 1\ndn: {PARENT_DN}\n\n# returned 1 records\n"


def _fake_bin(tmp_path: Path, ldb_out: str = LDB_FOUND, ldb_exit: int = 0) -> Path:
    """A PATH whose samba-tool and ldbsearch log their argv as JSON.

    The fake ldbsearch prints ``ldb_out`` and exits ``ldb_exit``."""
    directory = tmp_path / "bin"
    directory.mkdir()
    log = tmp_path / "argv.jsonl"
    for tool in ("samba-tool", "ldbsearch"):
        script = directory / tool
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"with open({str(log)!r}, 'a') as out:\n"
            f"    out.write(json.dumps([{tool!r}] + sys.argv[1:]) + '\\n')\n"
            + (
                f"sys.stdout.write({ldb_out!r})\n"
                f"sys.exit({ldb_exit})\n"
                if tool == "ldbsearch"
                else ""
            ),
            encoding="utf-8",
        )
        script.chmod(0o755)
    return directory


def _run_samba(
    tmp_path: Path, command: str, ldb_out: str = LDB_FOUND, ldb_exit: int = 0
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    """Run one Samba command under a real bash with the fakes; return the
    run and the argv of every tool it called."""
    bin_dir = tmp_path / "bin"
    if bin_dir.exists():
        for item in bin_dir.iterdir():
            item.unlink()
        bin_dir.rmdir()
    _fake_bin(tmp_path, ldb_out, ldb_exit)
    log = tmp_path / "argv.jsonl"
    log.unlink(missing_ok=True)
    run = subprocess.run(
        ["bash", "-c", command],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    calls = (
        [json.loads(line) for line in log.read_text().splitlines()]
        if log.exists()
        else []
    )
    return run, calls


LDB_CALL = [
    "ldbsearch",
    "-H",
    "/var/lib/samba/private/sam.ldb",
    "-b",
    f"<GUID={OU_GUID}>",
    "--scope=base",
    "dn",
]


def test_the_commands_cannot_be_broken_out_of_by_a_name(tmp_path: Path) -> None:
    """No allowed name carries a quote, a ``$``, a backtick or a
    backslash, and a real shell hands samba-tool exactly one DN, the
    name under the parent, for every name."""
    ends, middle = _alphabet()
    assert set(ends) == set(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    )
    assert set(middle) == set(ends) | set("._- ")
    for char in "'\"`$\\":
        assert char not in middle
    names = _names_of_the_alphabet(300)

    for name in names[:60]:
        built = recipe_script.commands(name, OU_GUID)["samba"]
        for verb, command in (("create", built["create"]), ("delete", built["revert"])):
            run, calls = _run_samba(tmp_path, command)
            assert run.returncode == 0, run.stderr
            assert calls == [
                LDB_CALL,
                ["samba-tool", "ou", verb, f"OU={name},{PARENT_DN}"],
            ]

    if not PWSH.is_file():
        pytest.skip(f"PowerShell is not installed at {PWSH}: the tokenizer check is skipped")
    batch = []
    for name in names:
        built = recipe_script.commands(name, OU_GUID)["windows"]
        batch.append({"name": name, "create": built["create"], "revert": built["revert"]})
    source = tmp_path / "batch.json"
    source.write_text(json.dumps(batch), encoding="utf-8")
    checker = tmp_path / "check.ps1"
    checker.write_text(
        r"""
param([string]$Path)
$out = @()
foreach ($one in (Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json)) {
  foreach ($which in 'create', 'revert') {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput(
      $one.$which, [ref]$tokens, [ref]$errors)
    $commands = @($ast.FindAll({ $args[0] -is
      [System.Management.Automation.Language.CommandAst] }, $true) |
      ForEach-Object { $_.GetCommandName() })
    $strings = @($ast.FindAll({ $args[0] -is
      [System.Management.Automation.Language.StringConstantExpressionAst] -and
      $args[0].StringConstantType -ne 'BareWord' }, $true) |
      ForEach-Object { $_.StringConstantType.ToString() + ':' + $_.Value })
    $expandable = @($ast.FindAll({ $args[0] -is
      [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)).Count
    $variables = @($ast.FindAll({ $args[0] -is
      [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
      ForEach-Object { $_.VariablePath.UserPath })
    $out += [pscustomobject]@{
      name = $one.name; which = $which; errors = @($errors).Count
      commands = $commands; strings = $strings
      expandable = $expandable; variables = $variables
    }
  }
}
$out | ConvertTo-Json -Depth 5 -Compress
""",
        encoding="utf-8",
    )
    run = subprocess.run(
        [str(PWSH), "-NoProfile", "-NonInteractive", "-File", str(checker), str(source)],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert run.returncode == 0, run.stderr
    results = json.loads(run.stdout)
    assert len(results) == 2 * len(names)
    for result in results:
        name = result["name"]
        assert result["errors"] == 0, result
        assert result["expandable"] == 0, result
        missing = f"newton: the delegated OU {OU_GUID} was not found; nothing was "
        if result["which"] == "create":
            # The first command is ``& { }``, which has no name.
            assert result["commands"] == [
                None,
                "Get-ADOrganizationalUnit",
                "New-ADOrganizationalUnit",
            ], result
            assert result["strings"] == [
                "SingleQuoted:Stop",
                f"SingleQuoted:{OU_GUID}",
                f"SingleQuoted:{missing}created",
                f"SingleQuoted:{name}",
            ], result
            assert result["variables"] == [
                "ErrorActionPreference", "parent", "parent", "parent", "true"
            ], result
        else:
            assert result["commands"] == [
                None,
                "Get-ADOrganizationalUnit",
                "Get-ADOrganizationalUnit",
                "Get-ADObject",
                "Set-ADOrganizationalUnit",
                "Remove-ADOrganizationalUnit",
                "Set-ADOrganizationalUnit",
            ], result
            assert result["strings"] == [
                "SingleQuoted:Stop",
                f"SingleQuoted:{OU_GUID}",
                f"SingleQuoted:{missing}deleted",
                f"DoubleQuoted:Name -eq '{name}'",
                "SingleQuoted:newton: the OU to delete was not found under the "
                f"delegated OU {OU_GUID}; nothing was deleted",
                "SingleQuoted:newton: the OU to delete is not empty; nothing was changed",
            ], result
            assert result["variables"] == [
                "ErrorActionPreference", "parent", "parent", "ou", "parent",
                "ou", "ou", "ou", "false", "ou", "false", "failed", "_",
                "ou", "true", "failed",
            ], result


# ---- fix 1: the commands fail closed ----------------------------------------


def test_the_four_commands_are_pinned_word_for_word() -> None:
    """The four commands for one fixed name and guid, written out in full
    here and not built from any template."""
    built = recipe_script.commands("Sales East", "0a9619ff-8b86-d011-b42d-00c04fc964ff")

    assert built["windows"]["create"] == (
        "& { $ErrorActionPreference = 'Stop'; $parent = (Get-ADOrganizationalUnit "
        "-Identity '0a9619ff-8b86-d011-b42d-00c04fc964ff' -ErrorAction Stop)"
        ".DistinguishedName; if (-not $parent) { throw 'newton: the delegated OU "
        "0a9619ff-8b86-d011-b42d-00c04fc964ff was not found; nothing was created' }; "
        "New-ADOrganizationalUnit -Name 'Sales East' -Path $parent "
        "-ProtectedFromAccidentalDeletion $true }"
    )
    assert built["windows"]["revert"] == (
        "& { $ErrorActionPreference = 'Stop'; $parent = (Get-ADOrganizationalUnit "
        "-Identity '0a9619ff-8b86-d011-b42d-00c04fc964ff' -ErrorAction Stop)"
        ".DistinguishedName; if (-not $parent) { throw 'newton: the delegated OU "
        "0a9619ff-8b86-d011-b42d-00c04fc964ff was not found; nothing was deleted' }; "
        "$ou = Get-ADOrganizationalUnit -Filter \"Name -eq 'Sales East'\" "
        "-SearchBase $parent -SearchScope OneLevel -ErrorAction Stop; "
        "if (-not $ou) { throw 'newton: the OU to delete was not found under the "
        "delegated OU 0a9619ff-8b86-d011-b42d-00c04fc964ff; nothing was deleted' }; "
        "if (Get-ADObject -SearchBase $ou.DistinguishedName -SearchScope OneLevel "
        "-Filter * -ResultSetSize 1) { throw 'newton: the OU to delete is not "
        "empty; nothing was changed' }; Set-ADOrganizationalUnit -Identity $ou "
        "-ProtectedFromAccidentalDeletion $false; try { Remove-ADOrganizationalUnit "
        "-Identity $ou -Confirm:$false } catch { $failed = $_; try { "
        "Set-ADOrganizationalUnit -Identity $ou -ProtectedFromAccidentalDeletion "
        "$true } catch { }; throw $failed } }"
    )
    assert built["samba"]["create"] == (
        "p=$(ldbsearch -H /var/lib/samba/private/sam.ldb -b "
        "'<GUID=0a9619ff-8b86-d011-b42d-00c04fc964ff>' --scope=base dn | "
        "sed -n '/^dn: /{s/^dn: //;:a;$!{N;s/\\n //;ta};P;q}'); "
        'case "$p" in OU=*,DC=*) samba-tool ou create "OU=Sales East,$p" ;; '
        "*) echo 'newton: the delegated OU 0a9619ff-8b86-d011-b42d-00c04fc964ff "
        "was not found; nothing was created' >&2; false ;; esac"
    )
    assert built["samba"]["revert"] == (
        "p=$(ldbsearch -H /var/lib/samba/private/sam.ldb -b "
        "'<GUID=0a9619ff-8b86-d011-b42d-00c04fc964ff>' --scope=base dn | "
        "sed -n '/^dn: /{s/^dn: //;:a;$!{N;s/\\n //;ta};P;q}'); "
        'case "$p" in OU=*,DC=*) samba-tool ou delete "OU=Sales East,$p" ;; '
        "*) echo 'newton: the delegated OU 0a9619ff-8b86-d011-b42d-00c04fc964ff "
        "was not found; nothing was deleted' >&2; false ;; esac"
    )


#: What a failed parent lookup can look like: no output, an ldbsearch
#: error, and a DN Samba prints in base64 (``dn::``).
EMPTY_LOOKUPS = [
    pytest.param("", 0, id="no-output"),
    pytest.param("", 1, id="ldbsearch-error"),
    pytest.param(
        "# record 1\ndn:: T1U9UGFyZW50LERDPWxhYixEQz1leGFtcGxl\n\n# returned 1 records\n",
        0,
        id="base64-dn",
    ),
]


def _assert_stopped(run: subprocess.CompletedProcess[str], calls: list[list[str]], done: str) -> None:
    """The command stopped: samba-tool was never called, the exit is not
    zero and stderr names the guid."""
    assert [call[0] for call in calls] == ["ldbsearch"]
    assert run.returncode != 0
    assert OU_GUID in run.stderr
    assert f"nothing was {done}" in run.stderr


@pytest.mark.parametrize(("ldb_out", "ldb_exit"), EMPTY_LOOKUPS)
def test_the_samba_create_stops_when_the_lookup_is_empty(
    tmp_path: Path, ldb_out: str, ldb_exit: int
) -> None:
    """A parent lookup that gives no DN stops the create: samba-tool is
    never called, so no OU is created at the domain root."""
    command = recipe_script.commands("Sales", OU_GUID)["samba"]["create"]

    run, calls = _run_samba(tmp_path, command, ldb_out, ldb_exit)

    _assert_stopped(run, calls, "created")


@pytest.mark.parametrize(("ldb_out", "ldb_exit"), EMPTY_LOOKUPS)
def test_the_samba_revert_stops_when_the_lookup_is_empty(
    tmp_path: Path, ldb_out: str, ldb_exit: int
) -> None:
    """A parent lookup that gives no DN stops the revert: samba-tool is
    never called, so no OU is deleted at the domain root."""
    command = recipe_script.commands("Sales", OU_GUID)["samba"]["revert"]

    run, calls = _run_samba(tmp_path, command, ldb_out, ldb_exit)

    _assert_stopped(run, calls, "deleted")


@pytest.mark.parametrize("verb", ["create", "revert"])
@pytest.mark.parametrize(
    "dn", ["CN=Users,DC=lab,DC=example", "DC=lab,DC=example"], ids=["container", "root"]
)
def test_the_samba_commands_stop_on_a_dn_that_is_not_under_the_domain(
    tmp_path: Path, verb: str, dn: str
) -> None:
    """The parent is always an OU under the domain: a container or the
    domain root itself stops the command before samba-tool."""
    command = recipe_script.commands("Sales", OU_GUID)["samba"][verb]

    run, calls = _run_samba(tmp_path, command, f"# record 1\ndn: {dn}\n\n# returned 1 records\n")

    _assert_stopped(run, calls, "created" if verb == "create" else "deleted")


def _folded(dn: str, cut: int) -> str:
    """ldbsearch output whose ``dn:`` line is folded after ``cut``
    characters, then every 77, each continuation led by one space
    (RFC 2849)."""
    line = f"dn: {dn}"
    parts = [line[:cut]]
    rest = line[cut:]
    while rest:
        parts.append(" " + rest[:77])
        rest = rest[77:]
    return "# record 1\n" + "\n".join(parts) + "\n\n# returned 1 records\n"


#: A parent DN of 120 characters, and one of 200.
LONG_DN = "OU=" + "P" * 66 + ",OU=" + "Q" * 29 + ",DC=lab,DC=example"
LONGER_DN = "OU=" + "P" * 146 + ",OU=" + "Q" * 29 + ",DC=lab,DC=example"


@pytest.mark.parametrize("verb", ["create", "revert"])
@pytest.mark.parametrize(
    ("dn", "cut"),
    [
        pytest.param(LONG_DN, 78, id="120-at-78"),
        # The cut lands on an RDN boundary: the first line alone is the
        # valid DN OU=P...,OU=Q..., the wrong parent.
        pytest.param(LONG_DN, len("dn: ") + len(LONG_DN) - len(",DC=lab,DC=example"), id="120-at-rdn"),
        pytest.param(LONGER_DN, 78, id="200-folded-twice"),
    ],
)
def test_a_folded_parent_dn_reaches_samba_tool_whole_or_not_at_all(
    tmp_path: Path, verb: str, dn: str, cut: int
) -> None:
    """A long DN that ldbsearch folds reaches samba-tool as one whole
    word (the sed joins the continuation lines); never a cut DN."""
    assert len(dn) in (120, 200)
    command = recipe_script.commands("Sales", OU_GUID)["samba"][verb]

    run, calls = _run_samba(tmp_path, command, _folded(dn, cut))

    tools = [call for call in calls if call[0] == "samba-tool"]
    assert all(call[-1] == f"OU=Sales,{dn}" for call in tools), tools
    # The joined form is the one built: samba-tool is called, with the
    # whole DN.
    assert run.returncode == 0, run.stderr
    assert tools == [["samba-tool", "ou", "create" if verb == "create" else "delete", f"OU=Sales,{dn}"]]


def _pwsh_run(tmp_path: Path, source: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run a PowerShell script file; skip without PowerShell."""
    if not PWSH.is_file():
        pytest.skip(f"PowerShell is not installed at {PWSH}")
    script = tmp_path / f"run{len(list(tmp_path.glob('run*.ps1')))}.ps1"
    script.write_text(source, encoding="utf-8")
    return subprocess.run(
        [str(PWSH), "-NoProfile", "-NonInteractive", "-File", str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


#: The statements of each Windows command, from the PowerShell parser:
#: the type of each statement inside ``& { }`` and its text, an if as
#: its condition and whether its body throws.
_STATEMENTS_PS1 = r"""
param([string]$Path)
$command = Get-Content -Raw -LiteralPath $Path
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($command, [ref]$tokens, [ref]$errors)
$outer = $ast.EndBlock.Statements
$block = $outer[0].PipelineElements[0].CommandElements[0].ScriptBlock
$out = @()
foreach ($s in $block.EndBlock.Statements) {
  if ($s -is [System.Management.Automation.Language.IfStatementAst]) {
    $throws = $null -ne $s.Clauses[0].Item2.Find({ $args[0] -is
      [System.Management.Automation.Language.ThrowStatementAst] }, $true)
    $out += [pscustomobject]@{ kind = 'if'; text = $s.Clauses[0].Item1.Extent.Text; throws = $throws; else = $null -ne $s.ElseClause }
  } else {
    $out += [pscustomobject]@{ kind = $s.GetType().Name; text = $s.Extent.Text; throws = $false; else = $false }
  }
}
[pscustomobject]@{ errors = @($errors).Count; outer = @($outer).Count; statements = $out } | ConvertTo-Json -Depth 5 -Compress
"""


def test_the_windows_commands_stop_before_they_change_anything(tmp_path: Path) -> None:
    """Parsed by PowerShell: the parent lookup has ``-ErrorAction Stop``
    and a null check that throws before ``New-ADOrganizationalUnit`` or
    the search, the whole command runs with ``$ErrorActionPreference =
    'Stop'``, and in the revert the child check throws before
    ``Set-ADOrganizationalUnit``."""
    built = recipe_script.commands("Sales East", OU_GUID)["windows"]
    found = {}
    for which in ("create", "revert"):
        source = tmp_path / f"{which}.txt"
        source.write_text(built[which], encoding="utf-8")
        run = _pwsh_run(tmp_path, _STATEMENTS_PS1, str(source))
        assert run.returncode == 0, run.stderr
        found[which] = json.loads(run.stdout)
        assert found[which]["errors"] == 0
        assert found[which]["outer"] == 1

    lookup = (
        f"$parent = (Get-ADOrganizationalUnit -Identity '{OU_GUID}' "
        "-ErrorAction Stop).DistinguishedName"
    )
    head = [
        ("AssignmentStatementAst", "$ErrorActionPreference = 'Stop'", False),
        ("AssignmentStatementAst", lookup, False),
        ("if", "-not $parent", True),
    ]
    create = [(s["kind"], s["text"], s["throws"]) for s in found["create"]["statements"]]
    assert create == [
        *head,
        (
            "PipelineAst",
            "New-ADOrganizationalUnit -Name 'Sales East' -Path $parent "
            "-ProtectedFromAccidentalDeletion $true",
            False,
        ),
    ]
    revert = [(s["kind"], s["text"], s["throws"]) for s in found["revert"]["statements"]]
    assert revert == [
        *head,
        (
            "AssignmentStatementAst",
            "$ou = Get-ADOrganizationalUnit -Filter \"Name -eq 'Sales East'\" "
            "-SearchBase $parent -SearchScope OneLevel -ErrorAction Stop",
            False,
        ),
        ("if", "-not $ou", True),
        (
            "if",
            "Get-ADObject -SearchBase $ou.DistinguishedName -SearchScope OneLevel "
            "-Filter * -ResultSetSize 1",
            True,
        ),
        ("PipelineAst", "Set-ADOrganizationalUnit -Identity $ou -ProtectedFromAccidentalDeletion $false", False),
        (
            "TryStatementAst",
            "try { Remove-ADOrganizationalUnit -Identity $ou -Confirm:$false } "
            "catch { $failed = $_; try { Set-ADOrganizationalUnit -Identity $ou "
            "-ProtectedFromAccidentalDeletion $true } catch { }; throw $failed }",
            False,
        ),
    ]
    for which in found.values():
        assert not any(s["else"] for s in which["statements"])


#: Fake AD cmdlets that log each call to a file.  ``$env:FAKE_PARENT``:
#: ``found``, ``missing`` (a statement-terminating error, as the AD
#: module raises for an identity it cannot find) or ``null`` (no error,
#: nothing back); ``$env:FAKE_OU``: ``found`` or ``missing``;
#: ``$env:FAKE_CHILD``: ``none``, ``one`` or ``error``;
#: ``$env:FAKE_REMOVE``: ``ok`` or ``error`` (a child made after the empty
#: check); ``$env:FAKE_REPROTECT``: ``ok`` or ``error`` (setting the
#: protection back on fails).
_FAKE_AD_PS1 = r"""
function Log([string]$Line) { Add-Content -LiteralPath $env:FAKE_LOG -Value $Line }
function Miss($Cmdlet) {
  $Cmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
    [Exception]::new('Cannot find an object with identity'), 'NotFound', 'ObjectNotFound', $null))
}
function Get-ADOrganizationalUnit {
  [CmdletBinding()] param($Identity, $Filter, $SearchBase, $SearchScope)
  if ($Identity) {
    Log "Get-ADOrganizationalUnit -Identity $Identity"
    if ($env:FAKE_PARENT -eq 'missing') { Miss $PSCmdlet }
    if ($env:FAKE_PARENT -eq 'null') { return $null }
    return [pscustomobject]@{ DistinguishedName = 'OU=Parent,DC=lab,DC=example' }
  }
  Log "Get-ADOrganizationalUnit -Filter $Filter -SearchBase [$SearchBase] -SearchScope $SearchScope"
  if ($env:FAKE_OU -eq 'missing') { return $null }
  return [pscustomobject]@{ DistinguishedName = 'OU=Sales East,OU=Parent,DC=lab,DC=example' }
}
function Get-ADObject {
  [CmdletBinding()] param($SearchBase, $SearchScope, $Filter, $ResultSetSize)
  Log "Get-ADObject -SearchBase [$SearchBase] -SearchScope $SearchScope -ResultSetSize $ResultSetSize"
  if ($env:FAKE_CHILD -eq 'error') { Miss $PSCmdlet }
  if ($env:FAKE_CHILD -eq 'one') { return [pscustomobject]@{ DistinguishedName = 'CN=x' } }
}
function New-ADOrganizationalUnit {
  [CmdletBinding()] param($Name, $Path, $ProtectedFromAccidentalDeletion)
  Log "New-ADOrganizationalUnit -Name $Name -Path [$Path]"
}
function Set-ADOrganizationalUnit {
  [CmdletBinding()] param($Identity, $ProtectedFromAccidentalDeletion)
  Log "Set-ADOrganizationalUnit [$($Identity.DistinguishedName)] $ProtectedFromAccidentalDeletion"
  if ($ProtectedFromAccidentalDeletion -and $env:FAKE_REPROTECT -eq 'error') {
    $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
      [Exception]::new('fake: the re-protect failed'), 'Reprotect', 'WriteError', $null))
  }
}
function Remove-ADOrganizationalUnit {
  [CmdletBinding()] param($Identity, [switch]$Confirm)
  Log "Remove-ADOrganizationalUnit [$($Identity.DistinguishedName)]"
  if ($env:FAKE_REMOVE -eq 'error') {
    $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
      [Exception]::new('fake: the OU is not a leaf'), 'NotLeaf', 'InvalidOperation', $null))
  }
}
"""

_GET_PARENT = f"Get-ADOrganizationalUnit -Identity {OU_GUID}"
_SEARCH = (
    "Get-ADOrganizationalUnit -Filter Name -eq 'Sales East' "
    "-SearchBase [OU=Parent,DC=lab,DC=example] -SearchScope OneLevel"
)
_CHILDREN = (
    "Get-ADObject -SearchBase [OU=Sales East,OU=Parent,DC=lab,DC=example] "
    "-SearchScope OneLevel -ResultSetSize 1"
)


@pytest.mark.parametrize(
    ("which", "parent", "ou", "child", "ok", "calls"),
    [
        ("create", "found", "found", "none", True, [
            _GET_PARENT,
            "New-ADOrganizationalUnit -Name Sales East -Path [OU=Parent,DC=lab,DC=example]",
        ]),
        ("create", "missing", "found", "none", False, [_GET_PARENT]),
        ("create", "null", "found", "none", False, [_GET_PARENT]),
        ("revert", "found", "found", "none", True, [
            _GET_PARENT,
            _SEARCH,
            _CHILDREN,
            "Set-ADOrganizationalUnit [OU=Sales East,OU=Parent,DC=lab,DC=example] False",
            "Remove-ADOrganizationalUnit [OU=Sales East,OU=Parent,DC=lab,DC=example]",
        ]),
        ("revert", "found", "found", "one", False, [_GET_PARENT, _SEARCH, _CHILDREN]),
        ("revert", "found", "found", "error", False, [_GET_PARENT, _SEARCH, _CHILDREN]),
        ("revert", "found", "missing", "none", False, [_GET_PARENT, _SEARCH]),
        ("revert", "missing", "found", "none", False, [_GET_PARENT]),
        ("revert", "null", "found", "none", False, [_GET_PARENT]),
    ],
    ids=[
        "create-ok", "create-parent-missing", "create-parent-null",
        "revert-empty", "revert-not-empty", "revert-child-check-fails",
        "revert-ou-missing", "revert-parent-missing", "revert-parent-null",
    ],
)
def test_the_windows_commands_run_against_fake_cmdlets(
    tmp_path: Path, which: str, parent: str, ou: str, child: str, ok: bool, calls: list[str]
) -> None:
    """Run by PowerShell against fake AD cmdlets: a parent that is not
    found (an error or nothing) stops before anything is created or
    searched, and a revert of an OU that holds anything, or whose child
    check fails, never clears its protection."""
    command = recipe_script.commands("Sales East", OU_GUID)["windows"][which]
    log = tmp_path / "ad.log"
    if not PWSH.is_file():
        pytest.skip(f"PowerShell is not installed at {PWSH}")
    script = tmp_path / "run.ps1"
    script.write_text(_FAKE_AD_PS1 + "\n" + command + "\n", encoding="utf-8")
    run = subprocess.run(
        [str(PWSH), "-NoProfile", "-NonInteractive", "-File", str(script)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env={
            **os.environ,
            "FAKE_LOG": str(log),
            "FAKE_PARENT": parent,
            "FAKE_OU": ou,
            "FAKE_CHILD": child,
        },
    )

    logged = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert logged == calls, run.stderr
    assert (run.returncode == 0) is ok, run.stderr


_OU_DN = "OU=Sales East,OU=Parent,DC=lab,DC=example"


@pytest.mark.parametrize(
    ("reprotect", "calls"),
    [
        ("ok", [
            _GET_PARENT,
            _SEARCH,
            _CHILDREN,
            f"Set-ADOrganizationalUnit [{_OU_DN}] False",
            f"Remove-ADOrganizationalUnit [{_OU_DN}]",
            f"Set-ADOrganizationalUnit [{_OU_DN}] True",
        ]),
        ("error", [
            _GET_PARENT,
            _SEARCH,
            _CHILDREN,
            f"Set-ADOrganizationalUnit [{_OU_DN}] False",
            f"Remove-ADOrganizationalUnit [{_OU_DN}]",
            f"Set-ADOrganizationalUnit [{_OU_DN}] True",
        ]),
    ],
    ids=["revert-remove-fails", "revert-remove-and-reprotect-fail"],
)
def test_a_windows_revert_that_cannot_remove_the_ou_puts_its_protection_back(
    tmp_path: Path, reprotect: str, calls: list[str]
) -> None:
    """A child made between the empty check and the remove makes the
    remove fail: the revert turns the protection back on and exits
    non-zero, and when that re-protect fails too, the error that
    surfaces is still the remove's."""
    command = recipe_script.commands("Sales East", OU_GUID)["windows"]["revert"]
    log = tmp_path / "ad.log"
    if not PWSH.is_file():
        pytest.skip(f"PowerShell is not installed at {PWSH}")
    script = tmp_path / "run.ps1"
    script.write_text(_FAKE_AD_PS1 + "\n" + command + "\n", encoding="utf-8")
    run = subprocess.run(
        [str(PWSH), "-NoProfile", "-NonInteractive", "-File", str(script)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env={
            **os.environ,
            "FAKE_LOG": str(log),
            "FAKE_PARENT": "found",
            "FAKE_OU": "found",
            "FAKE_CHILD": "none",
            "FAKE_REMOVE": "error",
            "FAKE_REPROTECT": reprotect,
        },
    )

    logged = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert logged == calls, run.stderr
    assert run.returncode != 0, run.stderr
    assert "fake: the OU is not a leaf" in run.stderr
    assert "fake: the re-protect failed" not in run.stderr


@pytest.mark.parametrize(
    ("name", "guid"),
    [
        *[(bad, OU_GUID) for bad in BAD_NAMES],
        (7, OU_GUID),
        ("Sales", "not-a-guid"),
        ("Sales", OU_GUID.upper()),
        ("Sales", OU_GUID + "\n"),
        ("Sales", "0a9619ff-8b86-d011-b42d-00c04fc964ff' ; id ; '"),
        ("Sales", None),
    ],
    ids=repr,
)
def test_the_commands_function_refuses_a_bad_name_or_guid_called_directly(
    name: Any, guid: Any
) -> None:
    """The commands function checks the name and the guid itself: it is
    safe called directly, not only behind the recipe loader."""
    with pytest.raises(ValueError):
        recipe_script.commands(name, guid)


def test_the_revert_commands_have_no_recursive_and_no_force_subtree_delete() -> None:
    """The revert deletes the new OU only while it is empty: nothing in
    the answer deletes a subtree."""
    result = _plan({"parent": OU_GUID, "ou_name": "Sales East"})

    for text in _strings(result):
        assert "-Recursive" not in text
        assert "--force-subtree-delete" not in text
        assert "subtree-delete" not in text
    for platform in ("windows", "samba"):
        revert = result["fix"][platform]["revert"]
        assert revert.startswith(recipe_script.REVERT_SAYS + " ")
        assert "empty" in revert
        assert "only after this create succeeded" in revert
        assert "whoever made it" in revert
        assert "changes nothing on an OU that holds anything" in revert
        assert "on Windows, if the remove fails, it turns the accidental-deletion protection back on" in revert


def test_the_windows_create_is_protected_from_accidental_deletion() -> None:
    """The Windows OU is created protected; Samba has no such flag, and its
    summary says so and claims none."""
    result = _plan({"parent": OU_GUID, "ou_name": "Sales"})

    windows = result["fix"]["windows"]
    assert windows["commands"][0].endswith("-ProtectedFromAccidentalDeletion $true }")
    samba = result["fix"]["samba"]
    assert "ProtectedFromAccidentalDeletion" not in samba["commands"][0]
    assert "no protection from accidental deletion" in samba["summary"]


# ---- the plan --------------------------------------------------------------


def test_planning_the_department_ou_returns_the_script_answer_and_writes_nothing(
    state_dir: Path,
) -> None:
    """The plan returns the script answer: no record, no recipe id, no
    approve line, and nothing is sent."""
    before = _tree(state_dir)

    result = _plan({"parent": OU_GUID, "ou_name": "Sales East"})

    assert _tree(state_dir) == before
    assert not store.recipes_state_dir().exists() or not any(
        store.recipes_state_dir().iterdir()
    )
    assert result["result"] == "ok"
    assert result["tier"] == "script"
    assert result["recipe"] == "ad-department-ou"
    assert result["device"] == harness.DOMAIN
    assert result["run"] is fixes.RUN_SENTENCE
    assert "recipe_id" not in result
    assert "approve" not in result
    assert set(result) == {"result", "tier", "recipe", "device", "reason", "fix", "run"}
    assert "Newton does not create an OU" in result["reason"]
    for platform, template, revert in (
        ("windows", WINDOWS_CREATE, WINDOWS_REVERT),
        ("samba", SAMBA_CREATE, SAMBA_REVERT),
    ):
        fix = result["fix"][platform]
        assert set(fix) == {"summary", "commands", "changes", "revert"}
        assert list(fix["commands"]) == [_expected(template, "Sales East", OU_GUID)]
        assert fix["revert"].endswith(" " + _expected(revert, "Sales East", OU_GUID))
        assert "\n" not in fix["revert"]


def test_planning_the_department_ou_takes_the_guid_in_any_case() -> None:
    """The guid of the parent is folded before it is put in a command."""
    result = _plan({"parent": OU_GUID.upper(), "ou_name": "Sales"})

    assert OU_GUID in result["fix"]["samba"]["commands"][0]
    assert OU_GUID.upper() not in result["fix"]["samba"]["commands"][0]


@pytest.mark.parametrize(
    ("parent", "delegated", "message"),
    [
        (
            "1b9619ff-8b86-d011-b42d-00c04fc964ff",
            (OU_GUID,),
            "param parent: the value is not one of the delegated OUs of the write entry",
        ),
        (
            OU_GUID,
            (),
            "param parent: the write entry lists no delegated_ous; run the write "
            "setup again and copy its delegated_ous line into the entry",
        ),
        ("not-a-guid", (OU_GUID,), "param parent: the value is not a guid of an OU"),
        (
            DC_OU_GUID,
            (OU_GUID,),
            "param parent: the value is not one of the delegated OUs of the write entry",
        ),
    ],
    ids=["not-delegated", "no-delegated-list", "malformed", "domain-controllers-ou"],
)
def test_planning_refuses_a_parent_that_is_not_delegated_without_any_io(
    state_dir: Path, parent: str, delegated: tuple[str, ...], message: str
) -> None:
    """A parent that is not a delegated OU is refused before anything is
    sent or written."""
    before = _tree(state_dir)

    with pytest.raises(WriteError) as caught:
        _plan({"parent": parent, "ou_name": "Sales"}, _devices(delegated))

    assert str(caught.value) == message
    assert _tree(state_dir) == before


@pytest.mark.parametrize("name", ["", "a'b", "$(id)", "Sales\n", "S\u0430les"], ids=repr)
def test_planning_refuses_a_bad_name_without_any_io(state_dir: Path, name: str) -> None:
    """A bad name is refused before anything is sent or written."""
    before = _tree(state_dir)

    with pytest.raises(WriteError) as caught:
        _plan({"parent": OU_GUID, "ou_name": name})

    assert str(caught.value) == NAME_RULE
    assert _tree(state_dir) == before


def test_the_answer_says_the_creator_holds_write_dac_and_the_new_ou_is_not_delegated() -> None:
    """The answer says why Newton does not do it, and that the new OU is
    outside Newton's delegation until the write setup runs again."""
    result = _plan({"parent": OU_GUID, "ou_name": "Sales"})

    for platform in ("windows", "samba"):
        changes = result["fix"][platform]["changes"]
        assert "named exactly Sales" in changes
        assert OU_GUID in changes
        assert "WRITE_DAC" in changes
        assert "OWNER RIGHTS" in changes
        assert "not delegated to Newton" in changes
        assert "write setup again" in changes
        assert "already exists" in changes


def test_a_script_recipe_never_reaches_apply_status_or_abort(
    state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A script recipe is answered before anything is resolved, planned,
    stored or sent: with each of those made to fail the test, the plan
    still returns the script answer, and an id is refused by the apply as
    an unknown one is today."""
    def boom(what: str) -> Any:
        def fail(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError(f"a script recipe reached {what}")
        return fail

    monkeypatch.setattr(recipe.recipes, "resolve", boom("recipes.resolve"))
    monkeypatch.setattr(recipe.plan, "build_plan", boom("plan.build_plan"))
    monkeypatch.setattr(recipe.store, "write_json", boom("store.write_json"))

    result = _plan({"parent": OU_GUID, "ou_name": "Sales"})

    assert result["tier"] == "script"
    assert "recipe_id" not in result
    assert _tree(state_dir) == []
    monkeypatch.undo()
    with pytest.raises(WriteError) as caught:
        recipe_apply.apply_recipe(
            harness.DOMAIN, "f" * 32, send=_never, devices=_devices()
        )
    assert str(caught.value) == "the recipe record is not found or is invalid"
