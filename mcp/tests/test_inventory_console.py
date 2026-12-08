"""The owner's console note in the inventory: the loader reads it, refuses a
bad one, and no tool takes it.

The note is the owner's own free text saying how to reach a router's console
(serial, failsafe, whatever the owner knows).  This packet only stores and
loads it: the loader reads the optional ``console`` key of a device table into
``Device.console`` and refuses every value outside the allowed text with one
named message.  No MCP tool writes the note and no tool output carries it.
"""

import base64
import hashlib
import inspect
import json
from pathlib import Path

import pytest

import newton_mcp.server as server

# The one refusal, word for word; the loader puts "device NAME: " in front.
REFUSAL = (
    "console must be 1 to 200 printable ASCII characters, with no quote or "
    "backslash, and no leading or trailing space"
)

DEVICE = "lab-r1"

# A synthetic pin (the sha256 of a fixed string): the shape matters, not the
# value, and no real certificate's fingerprint belongs in git.
PIN = base64.b64encode(hashlib.sha256(b"newton-console-test-pin").digest()).decode()


def _inventory(tmp_path: Path, monkeypatch, body: str) -> Path:
    """The devices.toml a case runs against: a regular file, mode 0600,
    owned by the user running the tests, with the server pointed at it."""
    path = tmp_path / "devices.toml"
    path.write_text(body, encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    return path


def _device(console_line: str | None = None, extra: str = "") -> str:
    """One OpenWrt device table, the console line (if any) last."""
    body = (
        '[devices.%s]\nplatform = "openwrt"\nhost = "192.0.2.1"\n'
        'user = "root"\n' % DEVICE
    ) + extra
    if console_line is not None:
        body += console_line + "\n"
    return body


def _load(tmp_path, monkeypatch, body: str):
    return server.load_inventory(_inventory(tmp_path, monkeypatch, body))


def _refused(tmp_path, monkeypatch, body: str) -> str:
    """The message the loader raises for a body it must refuse."""
    with pytest.raises(server.NewtonError) as caught:
        _load(tmp_path, monkeypatch, body)
    return str(caught.value)


# ---- what loads ------------------------------------------------------------


def test_absent_console_loads_as_none(tmp_path, monkeypatch) -> None:
    """A device without the key loads, and its console note is None."""
    devices = _load(tmp_path, monkeypatch, _device())
    assert devices[DEVICE].console is None


def test_a_valid_console_note_loads_unchanged(tmp_path, monkeypatch) -> None:
    """A note the owner wrote is stored exactly as written, and the longest
    allowed note (200 characters) loads too."""
    note = "serial 115200 8N1 on the 3.3V header, see the label"
    assert _load(tmp_path, monkeypatch, _device('console = "%s"' % note))[
        DEVICE
    ].console == note
    longest = "x" * 200
    assert _load(tmp_path, monkeypatch, _device('console = "%s"' % longest))[
        DEVICE
    ].console == longest


def test_console_note_works_for_a_no_install_device(tmp_path, monkeypatch) -> None:
    """The note is allowed on any access mode: it loads beside the no-install
    fields."""
    password_file = tmp_path / "rpcd-password"
    password_file.write_text("synthetic-password\n", encoding="utf-8")
    password_file.chmod(0o600)
    note = "failsafe: hold the reset button while powering on"
    device = _load(
        tmp_path,
        monkeypatch,
        _device(
            'console = "%s"' % note,
            extra='access = "no-install"\nrpcd_password_file = "%s"\n'
            'https_spki = "%s"\n' % (password_file, PIN),
        ),
    )[DEVICE]
    assert device.access == "no-install"
    assert device.console == note


# ---- what is refused -------------------------------------------------------


def test_console_note_of_201_characters_is_refused(tmp_path, monkeypatch) -> None:
    """201 characters is one too many."""
    message = _refused(tmp_path, monkeypatch, _device('console = "%s"' % ("x" * 201)))
    assert "console must be 1 to 200" in message
    assert REFUSAL in message


def test_empty_console_note_is_refused(tmp_path, monkeypatch) -> None:
    """An empty string is a bad value, not an absent key."""
    message = _refused(tmp_path, monkeypatch, _device('console = ""'))
    assert REFUSAL in message


@pytest.mark.parametrize("note", ["   ", " x", "x "])
def test_blank_or_edge_space_note_is_refused(tmp_path, monkeypatch, note) -> None:
    """An all-blank note, and a note with a leading or trailing space, are
    refused."""
    message = _refused(tmp_path, monkeypatch, _device('console = "%s"' % note))
    assert REFUSAL in message


@pytest.mark.parametrize(
    "escape",
    ["\\n", "\\r", "\\t", "\\u0000", "\\u001b", "\\u007f"],
    ids=["newline", "carriage return", "tab", "NUL", "ESC", "DEL"],
)
def test_control_characters_in_console_note_are_refused(
    tmp_path, monkeypatch, escape
) -> None:
    """A control character is refused, whoever wrote it (the TOML escape
    keeps the file a valid inventory)."""
    message = _refused(tmp_path, monkeypatch, _device('console = "a%sb"' % escape))
    assert REFUSAL in message


def test_non_ascii_console_note_is_refused(tmp_path, monkeypatch) -> None:
    """The allowed text is printable ASCII only."""
    message = _refused(tmp_path, monkeypatch, _device('console = "caf\\u00e9"'))
    assert REFUSAL in message


@pytest.mark.parametrize("value", ["'a\"b'", "'a\\b'"])
def test_quote_and_backslash_in_console_note_are_refused(
    tmp_path, monkeypatch, value
) -> None:
    """A double quote or a backslash is refused (the setup writes the value
    inside double quotes)."""
    message = _refused(tmp_path, monkeypatch, _device("console = %s" % value))
    assert REFUSAL in message


@pytest.mark.parametrize(
    "value", ["5", "true", '["a"]', '{ a = "b" }'],
    ids=["int", "bool", "list", "table"],
)
def test_non_string_console_is_refused(tmp_path, monkeypatch, value) -> None:
    """The note is a string: an int, a bool, a list or a table is refused."""
    message = _refused(tmp_path, monkeypatch, _device("console = %s" % value))
    assert REFUSAL in message


def test_bad_console_note_names_the_device(tmp_path, monkeypatch) -> None:
    """The refusal names the device that holds the bad note."""
    message = _refused(tmp_path, monkeypatch, _device('console = " x"'))
    assert message.startswith("device %s: " % DEVICE)
    assert REFUSAL in message


def test_a_bad_note_on_one_device_refuses_the_inventory_load(
    tmp_path, monkeypatch
) -> None:
    """A bad note on one device refuses the load, as any other bad field
    does: no device of that inventory loads until it is fixed."""
    body = (
        '[devices.%s]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n'
        'console = "a good note"\n'
        '[devices.other]\nplatform = "openwrt"\nhost = "192.0.2.2"\nuser = "root"\n'
        'console = "a\\tbad note"\n' % DEVICE
    )
    message = _refused(tmp_path, monkeypatch, body)
    assert message.startswith("device other: ")
    assert REFUSAL in message


# ---- the note stays out of the tools ---------------------------------------


def test_no_tool_can_write_the_console_note() -> None:
    """The note is owner-only: no tool of today's tool list takes a console
    parameter, so no tool can write, edit or clear it."""
    assert server.TOOL_NAMES
    for name in sorted(server.TOOL_NAMES):
        tool = getattr(server, name)
        assert "console" not in inspect.signature(tool).parameters, name


def test_console_note_is_not_in_the_device_listing(tmp_path, monkeypatch) -> None:
    """This packet stores the note and prints it nowhere: the device listing
    of a device that has one does not carry its text."""
    note = "serial 115200 8N1 on the 3.3V header"
    _inventory(tmp_path, monkeypatch, _device('console = "%s"' % note))
    listed = server.newton_list_devices()
    assert [row["name"] for row in listed["devices"]] == [DEVICE]
    text = json.dumps(listed)
    assert note not in text
    assert "console" not in text
