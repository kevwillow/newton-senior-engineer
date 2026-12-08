"""The owner's console note: `newton-router-setup DEVICE console TEXT` and
`DEVICE console --clear`.

The note is the owner's own free text saying how to reach a router's console
(serial, failsafe, whatever the owner knows).  This packet only stores and
loads it: the action writes the inventory field through the safe inventory
editor or takes it away, the same rule the MCP loader applies refuses a bad
value before anything is written, and the whole action is host-only work -- no
admin lane, no host key, no password prompt, the router is never touched.
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from router_setup_env import setup_env  # noqa: E402,F401
from test_router_setup_noinstall import inventory_entry  # noqa: E402

REPO = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(REPO / "mcp"))
from newton_mcp import server as newton_server  # noqa: E402

NOTE = "serial 115200 on the 3.3V header"


def both_loaders_inventory(env) -> None:
    """An inventory entry both loaders read: the setup tool's and the MCP
    server's (platform, host, user, profile and auth)."""
    env.inventory.write_text(
        '[devices.r1]\nplatform = "openwrt"\nhost = "192.0.2.1"\n'
        'user = "root"\nprofile = "lab"\nauth = "key"\n'
    )
    env.inventory.chmod(0o644)


def inventory_bytes(env) -> bytes:
    return env.inventory.read_bytes()


# -- 1. setting and clearing -------------------------------------------------


def test_console_sets_the_note_and_the_loader_reads_it_back(setup_env):
    """The action writes the note, and both loaders read it back."""
    env = setup_env
    both_loaders_inventory(env)
    r = env.run("r1", "console", NOTE)
    assert r.rc == 0, r.out + r.err
    assert "PASS console note set for r1" in r.out, r.out
    assert inventory_entry(env)["console"] == NOTE
    assert newton_server.load_inventory(env.inventory)["r1"].console == NOTE


def test_console_keeps_every_other_field(setup_env):
    """Only the note is added: host, profile and auth stay as they were."""
    env = setup_env
    both_loaders_inventory(env)
    before = dict(inventory_entry(env))
    r = env.run("r1", "console", NOTE)
    assert r.rc == 0, r.out + r.err
    after = inventory_entry(env)
    assert after["console"] == NOTE
    for field in ("host", "profile", "auth"):
        assert after.get(field) == before.get(field), field


def test_console_clear_removes_the_key(setup_env):
    """`--clear` takes the key away; the loader then reads None."""
    env = setup_env
    both_loaders_inventory(env)
    assert env.run("r1", "console", NOTE).rc == 0
    r = env.run("r1", "console", "--clear")
    assert r.rc == 0, r.out + r.err
    assert "PASS console note cleared for r1" in r.out, r.out
    assert "console" not in inventory_entry(env)
    assert newton_server.load_inventory(env.inventory)["r1"].console is None


def test_console_set_twice_says_already(setup_env):
    """Setting the value it already has changes nothing: exit 0, one
    `already` line, and the inventory bytes are untouched."""
    env = setup_env
    both_loaders_inventory(env)
    assert env.run("r1", "console", NOTE).rc == 0
    before = inventory_bytes(env)
    r = env.run("r1", "console", NOTE)
    assert r.rc == 0, r.out + r.err
    assert "already" in r.out, r.out
    assert inventory_bytes(env) == before


def test_console_clear_when_absent_says_already_absent(setup_env):
    """Clearing a note that is not there changes nothing: exit 0 and the
    inventory bytes are untouched."""
    env = setup_env
    both_loaders_inventory(env)
    before = inventory_bytes(env)
    r = env.run("r1", "console", "--clear")
    assert r.rc == 0, r.out + r.err
    assert "console note already absent" in r.out, r.out
    assert inventory_bytes(env) == before


def test_console_replaces_an_earlier_note(setup_env):
    """A second note replaces the first: one `console =` line in the file."""
    env = setup_env
    both_loaders_inventory(env)
    assert env.run("r1", "console", "first note").rc == 0
    r = env.run("r1", "console", "second note")
    assert r.rc == 0, r.out + r.err
    assert inventory_entry(env)["console"] == "second note"
    assert env.inventory.read_text().count("console =") == 1


def test_console_never_touches_the_router(setup_env):
    """Host-only work: no router call and no password prompt."""
    env = setup_env
    both_loaders_inventory(env)
    r = env.run("r1", "console", NOTE)
    assert r.rc == 0, r.out + r.err
    assert r.calls == [], r.calls
    assert "root password" not in r.err, r.err


def test_console_works_on_a_no_install_device(setup_env):
    """The note is allowed on a no-install device too: the action is not
    refused there."""
    env = setup_env
    env.inventory.write_text(
        '[devices.r1]\nplatform = "openwrt"\nhost = "192.0.2.1"\n'
        'user = "root"\nprofile = "lab"\nauth = "key"\n'
        'access = "no-install"\n'
        'rpcd_password_file = "%s"\n'
        'https_spki = "%s"\n' % (env.tmp / "rpcd-password", "A" * 43 + "=")
    )
    env.inventory.chmod(0o644)
    r = env.run("r1", "console", NOTE)
    assert r.rc == 0, r.out + r.err
    assert "no-install access" not in r.out, r.out
    assert inventory_entry(env)["console"] == NOTE


# -- 2. the refusals ---------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "x" * 201,
        "line one\nline two",
        "tab\there",
        'a "quoted" note',
        "a \\ backslash",
        "caf\u00e9",
        " leading space",
        "",
    ],
    ids=[
        "201 characters", "newline", "tab", "quote", "backslash", "non-ascii",
        "leading space", "empty",
    ],
)
def test_console_refuses_bad_text_before_writing(setup_env, text):
    """A value outside the allowed text is a usage error (exit 2) and the
    inventory is not written."""
    env = setup_env
    both_loaders_inventory(env)
    before = inventory_bytes(env)
    r = env.run("r1", "console", text)
    assert r.rc == 2, r.out + r.err
    assert "error:" in r.err, r.err
    assert inventory_bytes(env) == before


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("first", "second"),
        ("--clear", NOTE),
        ("--bogus",),
    ],
    ids=["no argument", "two arguments", "clear with text", "unknown option"],
)
def test_console_argument_shapes(setup_env, args):
    """No argument, two arguments, `--clear` with a text and an unknown
    option are usage errors (exit 2); the inventory is untouched."""
    env = setup_env
    both_loaders_inventory(env)
    before = inventory_bytes(env)
    r = env.run("r1", "console", *args)
    assert r.rc == 2, r.out + r.err
    assert "error:" in r.err, r.err
    assert "ACTION:" in r.err, r.err
    assert inventory_bytes(env) == before


def test_console_text_with_shell_characters_is_stored_literally(setup_env):
    """The value is argv, never a shell string: `$`, `(` and `;` are allowed
    printable characters and are stored byte for byte, and nothing runs."""
    env = setup_env
    both_loaders_inventory(env)
    text = "a $(touch MARK) ; b"
    r = env.run("r1", "console", text)
    assert r.rc == 0, r.out + r.err
    assert inventory_entry(env)["console"] == text
    found = [
        os.path.join(root, name)
        for base in (env.tmp, env.typed_file.parent)
        for root, _dirs, names in os.walk(base)
        for name in names
        if name == "MARK"
    ]
    assert found == [], found


def test_setup_refuses_a_bad_console_in_the_inventory(setup_env):
    """A bad value in the inventory refuses every action on that device, as
    the other bad fields do."""
    env = setup_env
    env.inventory.write_text(
        '[devices.r1]\nhost = "192.0.2.1"\nuser = "root"\nprofile = "lab"\n'
        'console = "a\\tbad note"\n'
    )
    env.inventory.chmod(0o644)
    r = env.run("r1", "check", typed=())
    assert r.rc == 2, r.out + r.err
    assert "bad console" in r.err, r.err


# -- 3. the loader's own rule on the inventory field -------------------------


def inventory_with_console_line(env, line) -> None:
    """An inventory both loaders read, plus `line`: the console line exactly
    as it stands in the file, hand-written and never escaped here."""
    both_loaders_inventory(env)
    env.inventory.write_text(env.inventory.read_text() + line + "\n")
    env.inventory.chmod(0o644)


@pytest.mark.parametrize(
    "line,value",
    [
        ('console = " lead"', " lead"),
        ('console = "trail "', "trail "),
        ('console = "a \\"quoted\\" note"', 'a "quoted" note'),
        ('console = "a \\\\ backslash"', "a \\ backslash"),
    ],
    ids=["leading space", "trailing space", "quote", "backslash"],
)
def test_setup_refuses_the_note_the_mcp_loader_refuses(setup_env, line, value):
    """A note the MCP loader refuses is refused by the setup tool's own
    loader, before anything is read or written: a leading or trailing space,
    a double quote or a backslash."""
    env = setup_env
    inventory_with_console_line(env, line)
    assert inventory_entry(env)["console"] == value
    with pytest.raises(newton_server.NewtonError) as excinfo:
        newton_server.load_inventory(env.inventory)
    assert "console" in str(excinfo.value), excinfo.value
    before = inventory_bytes(env)
    r = env.run("r1", "console", "--clear")
    assert r.rc == 2, r.out + r.err
    assert "bad console" in r.err, r.err
    assert inventory_bytes(env) == before
    assert r.calls == [], r.calls


def test_setup_loads_a_note_of_exactly_200_characters(setup_env):
    """The edge of the rule: 200 printable characters load, and the loader
    hands the note to the action as it stands in the file."""
    env = setup_env
    note = "x" * 200
    inventory_with_console_line(env, 'console = "%s"' % note)
    assert inventory_entry(env)["console"] == note
    assert newton_server.load_inventory(env.inventory)["r1"].console == note
    before = inventory_bytes(env)
    r = env.run("r1", "console", note)
    assert r.rc == 0, r.out + r.err
    assert "bad console" not in r.err, r.err
    assert "already" in r.out, r.out
    assert inventory_bytes(env) == before


def test_setup_refuses_a_note_of_201_characters(setup_env):
    """One character over the edge is refused, as the MCP loader refuses
    it."""
    env = setup_env
    note = "x" * 201
    inventory_with_console_line(env, 'console = "%s"' % note)
    assert inventory_entry(env)["console"] == note
    with pytest.raises(newton_server.NewtonError) as excinfo:
        newton_server.load_inventory(env.inventory)
    assert "console" in str(excinfo.value), excinfo.value
    before = inventory_bytes(env)
    r = env.run("r1", "console", "--clear")
    assert r.rc == 2, r.out + r.err
    assert "bad console" in r.err, r.err
    assert inventory_bytes(env) == before
