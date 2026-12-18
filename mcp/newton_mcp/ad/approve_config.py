"""The owner's login of the domain controller, for the approvals (1.6.3).

The approval of a stage 2 of an onboarding asks the domain controller
about the account of stage 1: which transaction it holds confirmed, and
which account the name of the record is.  The approval runs as the owner,
out of band, and the inventory is a file the agent may write, so the
login comes from the owner's own config: ``ad-approve.toml`` in Newton's
config directory (``NEWTON_AD_APPROVE_CONFIG`` names another path).

The file holds no secret of its own: the ssh key and the pinned host key
are files it names.  Its schema is exact: an unknown key, a value of the wrong
type, a relative path or a file another user may write is refused, so a
secret cannot be written into it by mistake.

The rules of the file are the rules of the build config
(``ad/build/config.py``) and they are its helpers: they are not copied
here.  The proxy command of a login is an argv list and never a shell
string: every word of it is in a grammar of its own, so the words of the
list reach the ssh client as they are.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..adapters.ssh_cli import HOST_RE, user_grammar
from .build import config as _build_config


#: The version of the schema.
CONFIG_VERSION = 1

#: The default path: beside the inventory.
DEFAULT_PATH = "~/.config/newton/ad-approve.toml"

#: The platform of the target of a login: the AD write helper reads its
#: request on stdin and runs no remote command.
PLATFORM = "ad-samba-write"

#: The keys of one login.
_DOMAIN_KEYS = frozenset(
    {"host", "port", "user", "key_file", "known_hosts", "proxy_command"}
)

#: The keys of one login that it must have.
_DOMAIN_REQUIRED = ("host", "user", "key_file", "known_hosts")

#: One word of the proxy command of a login: no space, no quote and no
#: shell metacharacter, so the words of the list reach the ssh client
#: as they are.
_PROXY_WORD_RE = re.compile(r"[A-Za-z0-9_./:@%~=,+-]{1,128}")


class ApproveConfigError(Exception):
    """The approve config is missing or does not fit its schema.  The
    message names the key, never a value."""


@dataclass(frozen=True)
class ApproveTarget:
    """The login of one domain controller, as the owner's approve config
    names it.  It has the fields ``SshSessionRunner`` reads.

    The key and the pinned host key are files; nothing here is a secret.
    """

    name: str
    host: str
    port: int
    user: str
    key_file: Path
    known_hosts: Path
    platform: str = PLATFORM
    auth: str = "key"
    password_file: Path | None = None
    proxy_command: str | None = None


@dataclass(frozen=True)
class ApproveConfig:
    """The checked config: one login per domain device."""

    domains: dict[str, ApproveTarget]

    def target_for(self, device: str) -> ApproveTarget:
        """The login of one domain device.

        The answer is the target the write transport accepts, or an
        error with a fixed text: the config names one login per domain
        device, and it names none for another one.
        """
        target = self.domains.get(device)
        if target is None:
            raise ApproveConfigError("the approve config names no login for this device")
        return target


def config_path() -> Path:
    """The path of the approve config."""
    return Path(os.environ.get("NEWTON_AD_APPROVE_CONFIG", DEFAULT_PATH)).expanduser()


def _proxy_command(value: Any, where: str) -> str | None:
    """The proxy command of a login: an argv list, never a shell string.

    Every word of the list is in a grammar of its own, so the words
    reach the ssh client as they are and the list is never a string a
    shell reads.
    """
    if value is None:
        return None
    if not isinstance(value, list) or not value:
        raise ApproveConfigError(f"{where} proxy_command is not a list of words")
    for word in value:
        if not isinstance(word, str) or _PROXY_WORD_RE.fullmatch(word) is None:
            raise ApproveConfigError(
                f"{where} proxy_command holds a word outside its grammar"
            )
    return " ".join(value)


def parse_config(raw: Mapping[str, Any]) -> ApproveConfig:
    """The checked config of a parsed TOML document."""
    try:
        return _parse_config(raw)
    except _build_config.BuildConfigError as exc:
        # The rules of the schema are the rules of the build config and
        # its helpers: only the error of this file is its own.
        raise ApproveConfigError(str(exc)) from None


def _parse_config(raw: Mapping[str, Any]) -> ApproveConfig:
    """The checked config of a parsed TOML document."""
    _build_config._exact(
        raw,
        frozenset({"version", "domains"}),
        ("version", "domains"),
        "the approve config",
    )
    if raw["version"] != CONFIG_VERSION or isinstance(raw["version"], bool):
        raise ApproveConfigError("the approve config is not of version 1")
    domains = raw["domains"]
    if not isinstance(domains, dict) or not domains:
        raise ApproveConfigError("the approve config names no domain")
    targets: dict[str, ApproveTarget] = {}
    for device, table in domains.items():
        _build_config._text(device, _build_config._DEVICE_RE, "a device name")
        where = f"the login of {device}"
        table = _build_config._exact(table, _DOMAIN_KEYS, _DOMAIN_REQUIRED, where)
        targets[device] = ApproveTarget(
            name=device,
            host=_build_config._text(table["host"], HOST_RE, f"{where} host"),
            port=(
                _build_config._port(table["port"], f"{where} port")
                if "port" in table
                else 22
            ),
            user=_build_config._text(
                table["user"], user_grammar(PLATFORM), f"{where} user"
            ),
            key_file=_build_config._path(table["key_file"], f"{where} key_file"),
            known_hosts=_build_config._path(table["known_hosts"], f"{where} known_hosts"),
            proxy_command=_proxy_command(table.get("proxy_command"), where),
        )
    return ApproveConfig(domains=targets)


def load_config(path: Path | None = None) -> ApproveConfig:
    """Read and check the owner's approve config."""
    path = config_path() if path is None else path
    try:
        _build_config._check_file_mode(path)
    except _build_config.BuildConfigError as exc:
        # The rules are the rules of the build config and its helpers:
        # only the name of the file is its own.
        raise ApproveConfigError(
            str(exc).replace("build config", "approve config")
        ) from None
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError, RecursionError):
        raise ApproveConfigError("the approve config is not TOML") from None
    return parse_config(raw)
