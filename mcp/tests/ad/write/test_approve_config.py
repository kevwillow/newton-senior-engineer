"""The owner's login of the domain controller, for the approvals (1.6.3).

The approval of a stage 2 of an onboarding asks the domain controller
about the account of stage 1.  The approval runs as the owner, out of
band, and the inventory is a file the agent may write, so the login
comes from the owner's own config: ``ad-approve.toml`` in Newton's
config directory.

The file holds no secret of its own: the ssh key and the pinned host key
are files it names.  Its schema is exact and its rules are the rules of the
build config: a file another user may write, a relative path or an
unknown key is refused.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

import pytest

from newton_mcp.ad import approve_config


#: The device of the domain in the tests.
DEVICE = "win-dc1"

#: A config of the tests: one login of the domain controller.
CONFIG = """
version = 1

[domains.win-dc1]
host = "192.0.2.11"
port = 2222
user = "newton-ops"
key_file = "/home/owner/.ssh/newton"
known_hosts = "/home/owner/.config/newton/ad-approve.known_hosts"
"""


@pytest.fixture(autouse=True)
def _no_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No approve config of the owner unless a test writes one."""
    monkeypatch.setenv(
        "NEWTON_AD_APPROVE_CONFIG", str(tmp_path / "there-is-no-config.toml")
    )


def _write_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, mode: int = 0o600
) -> Path:
    """Write the approve config of the owner and name its path."""
    path = tmp_path / "ad-approve.toml"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    monkeypatch.setenv("NEWTON_AD_APPROVE_CONFIG", str(path))
    return path


def test_the_config_names_the_login_of_a_domain_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The config holds one login per domain device of the owner."""
    _write_config(tmp_path, monkeypatch, CONFIG)

    config = approve_config.load_config()
    target = config.target_for(DEVICE)

    assert target.name == DEVICE
    assert target.host == "192.0.2.11"
    assert target.port == 2222
    assert target.user == "newton-ops"
    assert target.key_file == Path("/home/owner/.ssh/newton")
    assert target.known_hosts == Path("/home/owner/.config/newton/ad-approve.known_hosts")


def test_the_port_of_a_login_defaults_to_twenty_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A login without a port is a login on the port of ssh."""
    _write_config(
        tmp_path,
        monkeypatch,
        CONFIG.replace("port = 2222\n", ""),
    )

    config = approve_config.load_config()

    assert config.target_for(DEVICE).port == 22


def test_the_target_carries_the_fields_the_transport_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The target is the shape the write transport accepts."""
    _write_config(tmp_path, monkeypatch, CONFIG)

    target = approve_config.load_config().target_for(DEVICE)

    assert target.platform in ("ad-samba-write", "ad-windows-write")
    assert target.auth == "key"
    assert target.password_file is None


def test_the_proxy_command_is_a_list_of_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The proxy command of a login is an argv list, never a shell string."""
    _write_config(
        tmp_path,
        monkeypatch,
        CONFIG
        + '\nproxy_command = ["ssh", "-i", "/home/owner/.ssh/jump", "-W", "%h:%p", "root@jump"]\n',
    )

    target = approve_config.load_config().target_for(DEVICE)

    assert target.proxy_command == (
        "ssh -i /home/owner/.ssh/jump -W %h:%p root@jump"
    )


def test_the_config_is_never_read_from_the_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The inventory is a file the agent may write: it is not read here."""
    import newton_mcp.server as server

    _write_config(tmp_path, monkeypatch, CONFIG)

    def refuse() -> Any:
        raise AssertionError("the inventory was read")

    monkeypatch.setattr(server, "load_inventory", refuse)

    config = approve_config.load_config()

    assert config.target_for(DEVICE).host == "192.0.2.11"


def test_a_config_that_is_not_there_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config that is not there names no login."""
    monkeypatch.setenv(
        "NEWTON_AD_APPROVE_CONFIG", str(tmp_path / "there-is-no-config.toml")
    )

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_that_is_not_a_regular_file_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The config of the owner is a regular file."""
    path = tmp_path / "ad-approve.toml"
    path.mkdir()
    monkeypatch.setenv("NEWTON_AD_APPROVE_CONFIG", str(path))

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_another_user_may_write_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The config of the owner is his own: nobody else writes it."""
    _write_config(tmp_path, monkeypatch, CONFIG, mode=0o666)

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_that_is_not_toml_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config that is not TOML names no login."""
    _write_config(tmp_path, monkeypatch, "this is not toml\n")

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_of_another_version_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The schema of the config is version 1."""
    _write_config(tmp_path, monkeypatch, CONFIG.replace("version = 1", "version = 2"))

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_with_an_unknown_key_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A key the schema does not have is refused: no secret in the file."""
    _write_config(
        tmp_path,
        monkeypatch,
        CONFIG + '\ncredential = "a-value"\n',
    )

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_with_a_relative_path_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The paths of the config are absolute."""
    _write_config(
        tmp_path,
        monkeypatch,
        CONFIG.replace(
            'key_file = "/home/owner/.ssh/newton"', 'key_file = "newton"'
        ),
    )

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_with_a_port_that_is_not_a_port_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A port is a port."""
    _write_config(
        tmp_path, monkeypatch, CONFIG.replace("port = 2222", 'port = "2222"')
    )

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_with_a_proxy_command_that_is_not_a_list_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The proxy command is an argv list, never a shell string."""
    _write_config(
        tmp_path,
        monkeypatch,
        CONFIG + '\nproxy_command = "ssh -W %h:%p root@jump"\n',
    )

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_that_names_no_domain_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config with no domain names no login."""
    _write_config(tmp_path, monkeypatch, "version = 1\n")

    with pytest.raises(approve_config.ApproveConfigError):
        approve_config.load_config()


def test_a_config_that_names_no_login_of_the_device_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A login of another device is no login of this one."""
    _write_config(tmp_path, monkeypatch, CONFIG)

    config = approve_config.load_config()

    with pytest.raises(approve_config.ApproveConfigError):
        config.target_for("other-dc")


def test_the_path_of_the_config_is_the_one_of_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The owner may put the config somewhere else."""
    path = _write_config(tmp_path, monkeypatch, CONFIG)

    assert approve_config.config_path() == path
    assert os.environ["NEWTON_AD_APPROVE_CONFIG"] == str(path)


def test_the_config_of_the_owner_holds_no_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file of the owner names files: it holds no secret of its own."""
    path = _write_config(tmp_path, monkeypatch, CONFIG)

    text = path.read_text(encoding="utf-8")

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for line in text.splitlines():
        assert "password" not in line
        assert "secret" not in line
        assert "token" not in line
