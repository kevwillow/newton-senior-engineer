"""The owner script of the department OU recipe (1.6.3).

Samba does not enforce an inheritable OWNER RIGHTS entry (measured
2026-12-03), so the creator of an OU holds WRITE_DAC on it and could
widen its own rights there.  Newton therefore never creates an OU: the
recipe ``ad-department-ou`` is a script recipe, and planning it answers
the owner with the reviewed one-line Windows and Samba commands they run
as their own admin on a domain controller.

Everything here is a pure function: no I/O, no send, no record.  The
commands are built ONLY by ``commands`` from four fixed templates, and
the only text put in them is the name of the new OU and the guid of the
delegated parent, both checked again here against their allow-lists, so
the function is safe called directly.  No text read of the directory is
ever put in a command: the parent's DN is looked up by the command
itself, by objectGUID, on the domain controller.

Quoting: the name sits in single quotes in PowerShell and in double
quotes inside a DN in sh.  The allow-list holds no quote, ``$``,
backtick, backslash or newline, so neither can be escaped out of; a
space is the only special character left and both shells keep it inside
the quotes.  A name that breaks out is fixed by a narrower allow-list,
never by an escaper.
"""

from __future__ import annotations

from typing import Any, Mapping

from .. import fixes, recipes
from . import request


#: Every Windows command runs inside ``& { $ErrorActionPreference =
#: 'Stop'; ... }``: an AD cmdlet that cannot find its object raises a
#: statement-terminating error, which ``-ErrorAction Stop`` alone does
#: not stop (the next statement runs with ``$null``, and a failing ``if``
#: condition runs past its ``throw``).  The preference set inside the
#: block stops the whole block on any error and leaves the owner's
#: session as it was.
#:
#: The parent is looked up by its objectGUID, only as an
#: organizationalUnit, into ``$parent``, and the command throws when
#: nothing came back, so ``-Path`` and ``-SearchBase`` are never
#: ``$null`` (which would mean the domain root).
_WINDOWS_PARENT = (
    "$parent = (Get-ADOrganizationalUnit -Identity '{guid}' "
    "-ErrorAction Stop).DistinguishedName; "
    "if (-not $parent) {{ throw 'newton: the delegated OU {guid} was not "
    "found; nothing was {done}' }}; "
)

#: The PowerShell that creates the OU under the delegated parent.
WINDOWS_CREATE = (
    "& {{ $ErrorActionPreference = 'Stop'; "
    + _WINDOWS_PARENT.replace("{done}", "created")
    + "New-ADOrganizationalUnit -Name '{name}' -Path $parent "
    "-ProtectedFromAccidentalDeletion $true }}"
)

#: The PowerShell that deletes the new OU: one level under the parent,
#: by its exact name, and only while it holds no child object.  A
#: non-empty OU is refused before anything changes, so its protection
#: from accidental deletion is never cleared; the remove has no
#: ``-Recursive`` either.  A child made between that check and the
#: remove makes the remove fail: the catch then turns the protection
#: back on, best effort, and throws the remove's own error even when the
#: re-protect fails too.
WINDOWS_REVERT = (
    "& {{ $ErrorActionPreference = 'Stop'; "
    + _WINDOWS_PARENT.replace("{done}", "deleted")
    + "$ou = Get-ADOrganizationalUnit -Filter \"Name -eq '{name}'\" "
    "-SearchBase $parent -SearchScope OneLevel -ErrorAction Stop; "
    "if (-not $ou) {{ throw 'newton: the OU to delete was not found under "
    "the delegated OU {guid}; nothing was deleted' }}; "
    "if (Get-ADObject -SearchBase $ou.DistinguishedName -SearchScope "
    "OneLevel -Filter * -ResultSetSize 1) {{ throw 'newton: the OU to "
    "delete is not empty; nothing was changed' }}; "
    "Set-ADOrganizationalUnit -Identity $ou "
    "-ProtectedFromAccidentalDeletion $false; "
    "try {{ Remove-ADOrganizationalUnit -Identity $ou -Confirm:$false }} "
    "catch {{ $failed = $_; try {{ Set-ADOrganizationalUnit -Identity $ou "
    "-ProtectedFromAccidentalDeletion $true }} catch {{ }}; throw $failed }} }}"
)

#: The lookup of the parent's DN by objectGUID, inside the Samba command:
#: the DN is never one Newton read and pasted.  It goes into ``$p``
#: first.  The sed takes the ``dn:`` line and joins its LDIF
#: continuation lines (a long DN is folded with a leading space), so a
#: folded DN reaches samba-tool whole.  A base64 ``dn::`` line, an empty
#: output and an ldbsearch error all leave ``$p`` empty.
_SAMBA_PARENT = (
    "p=$(ldbsearch -H /var/lib/samba/private/sam.ldb -b '<GUID={guid}>' "
    "--scope=base dn | sed -n '/^dn: /{{s/^dn: //;:a;$!{{N;s/\\n //;ta}};P;q}}'); "
)


def _samba(verb: str, done: str) -> str:
    """The Samba command of one verb: samba-tool runs only when ``$p``
    has the shape of an OU under the domain (``OU=*,DC=*``); anything
    else, the domain root included, stops with a message that names the
    guid, and nothing is changed."""
    return (
        _SAMBA_PARENT
        + 'case "$p" in OU=*,DC=*) samba-tool ou '
        + verb
        + ' "OU={name},$p" ;; *) echo \'newton: the delegated OU {guid} was '
        + "not found; nothing was "
        + done
        + "' >&2; false ;; esac"
    )


#: The Samba command that creates the OU.  ``samba-tool ou create`` is
#: the name in the Samba help (``add`` is its alias).
SAMBA_CREATE = _samba("create", "created")

#: The Samba command that deletes the new OU.  ``samba-tool ou delete``
#: refuses an OU that holds anything unless ``--force-subtree-delete`` is
#: given, and this command never gives it.
SAMBA_REVERT = _samba("delete", "deleted")

#: Why Newton answers with commands and does nothing itself.
REASON = (
    "Newton does not create an OU: the owner runs these commands as their "
    "own admin, and Newton runs nothing and writes nothing."
)

#: What the revert line says before its command.
REVERT_SAYS = (
    "Run it only after this create succeeded: it deletes an empty OU of "
    "that exact name directly under the delegated OU, whoever made it "
    "(Newton keeps no record of the create), and it changes nothing on an "
    "OU that holds anything; on Windows, if the remove fails, it turns the "
    "accidental-deletion protection back on; run as your own admin:"
)

_WINDOWS_SUMMARY = (
    "Create the department OU with the ActiveDirectory module, as your own "
    "admin on a domain controller; it is created protected from accidental "
    "deletion."
)

_SAMBA_SUMMARY = (
    "Create the department OU with samba-tool, as root on a domain "
    "controller. Samba has no protection from accidental deletion, so the "
    "new OU has none."
)


def _check(name: Any, guid: Any) -> None:
    """Refuse a name or a guid outside its allow-list.

    The message names the rule and never the value.
    """
    if not recipes.is_ou_name(name):
        raise ValueError(f"the name of the OU must be {recipes.OU_NAME_RULE}")
    if not isinstance(guid, str) or request.GUID_RE.fullmatch(guid) is None:
        raise ValueError("the parent must be a lower-case guid")


def commands(name: str, guid: str) -> dict[str, dict[str, str]]:
    """The four one-line commands: create and revert, Windows and Samba.

    ``name`` is the name of the new OU and ``guid`` the lower-case
    objectGUID of the delegated parent.  Both are checked here again, so
    this function is safe called directly.
    """
    _check(name, guid)
    return {
        "windows": {
            "create": WINDOWS_CREATE.format(name=name, guid=guid),
            "revert": WINDOWS_REVERT.format(name=name, guid=guid),
        },
        "samba": {
            "create": SAMBA_CREATE.format(name=name, guid=guid),
            "revert": SAMBA_REVERT.format(name=name, guid=guid),
        },
    }


def _changes(name: str, guid: str) -> str:
    """What the commands change, and why Newton does not run them."""
    return (
        f"Creates one OU named exactly {name} directly under the delegated "
        f"OU {guid}. The creator of an OU holds WRITE_DAC on it (Samba does "
        "not enforce an OWNER RIGHTS entry, measured 2026-12-03), which is "
        "why Newton does not create it. The new OU is not delegated to "
        "Newton until you run the write setup again. If an OU of that name "
        "already exists there, the command fails and creates nothing."
    )


def answer(recipe: Mapping[str, Any], resolved: Mapping[str, str], domain: str) -> dict[str, Any]:
    """The script answer of the department OU recipe.

    ``resolved`` holds the values ``recipes.resolved_values`` checked: the
    parent is a delegated OU and the name is allowed.  The answer has the
    shape of the script tier of the fixes: the tier, the reason, the fix
    of each platform and the sentence that says who runs it.  It carries
    no recipe id, no approve line and no token: nothing is recorded.
    """
    name = resolved["ou_name"]
    guid = resolved["parent"]
    built = commands(name, guid)
    changes = _changes(name, guid)
    return {
        "result": "ok",
        "tier": "script",
        "recipe": recipe["id"],
        "device": domain,
        "reason": REASON,
        "fix": {
            "windows": {
                "summary": _WINDOWS_SUMMARY,
                "commands": (built["windows"]["create"],),
                "changes": changes,
                "revert": f"{REVERT_SAYS} {built['windows']['revert']}",
            },
            "samba": {
                "summary": _SAMBA_SUMMARY,
                "commands": (built["samba"]["create"],),
                "changes": changes,
                "revert": f"{REVERT_SAYS} {built['samba']['revert']}",
            },
        },
        "run": fixes.RUN_SENTENCE,
    }
