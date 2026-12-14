"""Resolve ``ssh`` to an absolute path without consulting ``PATH``.

Newton's Python code only ever spawns ssh from a small fixed allowlist
(``/usr/bin/ssh`` first, then ``/bin/ssh``).  A fake ``ssh`` placed on
``PATH`` by an operator mistake, an installer, or a hostile
``~/.bashrc`` export must never be reached, so the resolver checks the
two candidates in order and refuses when neither exists.  No
``shutil.which`` and no fall-through to anything else.

The first successful resolution is cached for the rest of the process,
so every spawn site pays one disk lookup at most.  The cache is exposed
so tests can reset it between cases (``reset_cache()`` or the standard
``functools.cache.cache_clear()`` on the function attribute).
"""

from __future__ import annotations

import functools
import os


SSH_CANDIDATES: tuple[str, ...] = ("/usr/bin/ssh", "/bin/ssh")

#: The options every OpenWrt and scan-vantage ssh carries, whatever its
#: auth: no ~/.ssh/config, no tty, no agent or X11 forwarding, no port
#: forwards and no host-key rewrite.  adapters/ssh_cli.py passes the same
#: set; scripts/owrt-change.sh spells it out in bash.
SSH_HARDENING: tuple[str, ...] = (
    "-F", "/dev/null",
    "-T",
    "-o", "UpdateHostKeys=no",
    "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no",
    "-o", "ClearAllForwardings=yes",
)


class SshNotFound(RuntimeError):
    """No installed ssh exists in the small, fixed allowlist."""


@functools.cache
def resolve_ssh() -> str:
    """Return the first ``SSH_CANDIDATES`` entry that is an executable regular file.

    The result is cached on first success; subsequent calls return the
    same value.  A missing candidate is not an error on its own -- only
    a fully empty list (or every candidate failing the X_OK + isfile
    check) raises ``SshNotFound``.
    """
    for candidate in SSH_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise SshNotFound(
        "ssh not found in /usr/bin/ssh or /bin/ssh; refusing to look it up through PATH"
    )


#: ssh-keyscan follows the same rule as ssh.
KEYSCAN_CANDIDATES: tuple[str, ...] = ("/usr/bin/ssh-keyscan", "/bin/ssh-keyscan")


@functools.cache
def resolve_keyscan() -> str:
    """Return the first ``KEYSCAN_CANDIDATES`` entry that is an executable regular file."""
    for candidate in KEYSCAN_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise SshNotFound(
        "ssh-keyscan not found in /usr/bin/ssh-keyscan or /bin/ssh-keyscan; "
        "refusing to look it up through PATH"
    )


def reset_cache() -> None:
    """Drop the cached resolutions so the next call re-scans the candidates."""
    resolve_ssh.cache_clear()
    resolve_keyscan.cache_clear()
