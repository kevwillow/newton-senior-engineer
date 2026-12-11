"""newton-ad-setup add-entry: the inventory entries a DC script prints, merged.

The input is untrusted text: a domain controller's printout, or the tables
``newton-ad-discover --add`` builds.  ``add-entry`` reads the tables of that
text, checks every value with the rules of the inventory loader, shows the
exact lines it would add, asks on the controlling terminal and writes only
after ``y``.  It never changes a value the inventory already holds: it adds a
missing field or a missing table, or it refuses the whole run and writes
nothing.

No test here touches a terminal, a network or a file outside ``tmp_path``:
the question is asked through the module's ``_ask_terminal`` seam.
"""

from __future__ import annotations

import io
import re
import sys
import tomllib
from pathlib import Path

import pytest

from newton_mcp import server
from newton_mcp.ad import setupgen_write as write


#: The real printout of a Samba write setup on a lab DC (2026-12-10), with
#: its two placeholder lines and the notes printed after the blank line.
PRINTOUT = """\
[devices.lab-dc1]
platform = "ad-samba-write"
ad_domain = "lab-dc1"
ad_domain_guid = "24785458-102f-471f-b208-db4e802f29e6"
delegated_ous = ["a157da68-dd35-4ca4-9aa2-844fee5e3a5d", "aad0d81b-b060-4aaa-a1d8-05670cc09055"]
host = "10.110.0.21"
user = "newton-ops-ssh"
key_file = "<the private key of the write key, on the Newton host>"
known_hosts = "<the pinned known_hosts of the controller>"
domain = "lab.newton.test"

The installed public key (sha256): b746bb4445cdbbbf7acded174a4acf70c68a8e2e45ed380efd75700d895c8237
The key of this controller is /var/lib/newton-ops-ssh/.ssh/authorized_keys
The ad_domain of the entry is the inventory name of the device that stands for the domain: the PDC emulator's own entry. On every other DC, run the setup with --domain-device <that name>.
The key_file and known_hosts lines of the entry are placeholders the owner fills in.
rc=0
"""

#: The two lines the printout adds to the entry the inventory already holds.
ADDED = [
    'ad_domain_guid = "24785458-102f-471f-b208-db4e802f29e6"',
    'delegated_ous = ["a157da68-dd35-4ca4-9aa2-844fee5e3a5d", '
    '"aad0d81b-b060-4aaa-a1d8-05670cc09055"]',
]

#: The inventory of the tests: a router, and the entry ``newton-ad-discover
#: --add`` writes for the write device of the PDC, without the two guid
#: lines the DC script prints.
INVENTORY = """\
# the inventory of this host
[devices.router1]
platform = "openwrt"
host = "192.0.2.1"
user = "root"

[devices.lab-dc1]
platform = "ad-samba-write"
ad_domain = "lab-dc1"
host = "10.110.0.21"
user = "newton-ops-ssh"
key_file = "{key}"
known_hosts = "{known}"
domain = "lab.newton.test"
# the two guid lines come from the DC script
"""

#: The tables ``newton-ad-discover --add`` hands over: an audit entry and
#: the write entry of the PDC, with real paths.
DISCOVER_TABLES = """\
[devices.dc1]
platform = "ad-samba"
host = "dc1.corp.example.test"
user = "newton-ssh"
experimental_readonly = true
key_file = "{audit_key}"
known_hosts = "{known}"
domain = "corp.example.test"

[devices.dc1-ops]
platform = "ad-samba-write"
ad_domain = "dc1-ops"
host = "dc1.corp.example.test"
user = "newton-ops-ssh"
key_file = "{ops_key}"
known_hosts = "{known}"
domain = "corp.example.test"
"""


class FakeTerminal:
    """The seam the question is asked through: it records every prompt."""

    def __init__(self, answer: str | BaseException = "y") -> None:
        self.answer = answer
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    """The key and known_hosts files the entries of the tests name."""
    made: dict[str, Path] = {}
    for name in ("lab-dc1-ops", "dc1-audit", "dc1-ops"):
        path = tmp_path / name
        path.write_text("synthetic key\n", encoding="utf-8")
        path.chmod(0o600)
        made[name] = path
    known = tmp_path / "dc1.known_hosts"
    known.write_text("10.110.0.21 ssh-ed25519 AAAA\n", encoding="utf-8")
    made["known"] = known
    return made


def _write_inventory(path: Path, files: dict[str, Path], *, complete: bool) -> Path:
    text = INVENTORY.format(key=files["lab-dc1-ops"], known=files["known"])
    if complete:
        text = text.replace(
            'domain = "lab.newton.test"\n',
            'domain = "lab.newton.test"\n' + "".join(line + "\n" for line in ADDED),
        )
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture
def inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, Path]) -> Path:
    """The inventory ``add-entry`` merges into, with a router in it."""
    path = _write_inventory(tmp_path / "devices.toml", files, complete=False)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)
    return path


@pytest.fixture
def complete_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, Path]
) -> Path:
    """The same inventory, with the two guid lines of the printout in it."""
    path = _write_inventory(tmp_path / "devices.toml", files, complete=True)
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)
    return path


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch) -> FakeTerminal:
    """The terminal that answers ``y``; a test sets another answer."""
    fake = FakeTerminal()
    monkeypatch.setattr(write, "_ask_terminal", fake)
    return fake


def _run(text: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = write.add_entry(text)
    printed = capsys.readouterr()
    return code, printed.out, printed.err


def _backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.bak-*"))


def _without(text: str, lines: list[str]) -> str:
    """The text without the lines a run added: the rest must be as it was."""
    for line in lines:
        assert text.count(line + "\n") == 1, line
        text = text.replace(line + "\n", "", 1)
    return text


def _printout_with(line: str, *, name: str = "lab-dc1") -> str:
    """The printout with one more line in its table."""
    return PRINTOUT.replace(f"[devices.{name}]\n", f"[devices.{name}]\n{line}\n", 1)


# ---- the printout of a DC script ---------------------------------------------


def test_the_samba_printout_adds_the_two_guid_lines_and_nothing_else(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """The DC script prints the entry with its placeholders and its notes:
    the two guid lines the inventory does not hold are added, right after
    the last line of that table, and every other line stays as it was."""
    before = inventory.read_text(encoding="utf-8")

    code, out, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    after = inventory.read_text(encoding="utf-8")
    assert _without(after, ADDED) == before
    lines = after.splitlines()
    at = lines.index('domain = "lab.newton.test"')
    assert lines[at + 1 : at + 3] == ADDED
    assert lines[at + 3] == "# the two guid lines come from the DC script"
    # what was shown is what was written
    assert out.splitlines()[:3] == ["lab-dc1: adds", *ADDED]
    assert terminal.prompts == [f"write these to {inventory}? [y/N] "]
    # the backup is the file as it was, and only its owner may read it
    backups = _backups(inventory)
    assert len(backups) == 1
    assert backups[0].read_bytes() == before.encode("utf-8")
    assert (backups[0].stat().st_mode & 0o777) == 0o600
    assert re.fullmatch(r"devices\.toml\.bak-\d{8}T\d{6}Z", backups[0].name)
    assert out.splitlines()[-1] == (
        f"added 0 entries and 2 fields to {inventory}; backup {backups[0]}"
    )
    # the entry reads back as the printout meant it
    entry = tomllib.loads(after)["devices"]["lab-dc1"]
    assert entry["ad_domain_guid"] == "24785458-102f-471f-b208-db4e802f29e6"
    assert entry["delegated_ous"] == [
        "a157da68-dd35-4ca4-9aa2-844fee5e3a5d",
        "aad0d81b-b060-4aaa-a1d8-05670cc09055",
    ]


def test_the_same_printout_with_crlf_line_ends_works_the_same(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """A printout copied through a Windows DC or a Windows editor carries
    \\r\\n: the trailing \\r of every line is stripped first."""
    before = inventory.read_text(encoding="utf-8")

    code, _, err = _run(PRINTOUT.replace("\n", "\r\n"), capsys)

    assert code == 0, err
    after = inventory.read_text(encoding="utf-8")
    assert "\r" not in after
    assert _without(after, ADDED) == before
    assert len(_backups(inventory)) == 1


def test_a_name_the_inventory_does_not_hold_is_refused_with_its_placeholders(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """A new table needs the real key_file and known_hosts: the printout
    carries placeholders, so nothing is written and no backup is made."""
    before = inventory.read_bytes()
    text = PRINTOUT.replace("[devices.lab-dc1]", "[devices.lab-dc2]").replace(
        'ad_domain = "lab-dc1"', 'ad_domain = "lab-dc2"'
    )

    code, out, err = _run(text, capsys)

    assert code == 2
    assert err.startswith("error: ")
    assert "newton-ad-discover" in err and "--add" in err
    assert out == ""
    assert terminal.prompts == []
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


def test_a_new_table_without_a_known_hosts_line_is_refused(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """A new table that lacks either path carries no value for it."""
    before = inventory.read_bytes()
    text = "\n".join(
        line
        for line in PRINTOUT.replace("[devices.lab-dc1]", "[devices.lab-dc2]")
        .replace('ad_domain = "lab-dc1"', 'ad_domain = "lab-dc2"')
        .splitlines()
        if not line.startswith("known_hosts")
    )

    code, _, err = _run(text, capsys)

    assert code == 2
    assert "newton-ad-discover" in err
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []
    assert terminal.prompts == []


def test_the_router_platform_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The name is a router's in the inventory: a DC printout for it is
    never merged into what is there."""
    path = tmp_path / "devices.toml"
    path.write_text(
        "[devices.lab-dc1]\n"
        'platform = "openwrt"\n'
        'host = "10.110.0.21"\n'
        'user = "root"\n'
        f'key_file = "{files["lab-dc1-ops"]}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    before = path.read_bytes()

    code, out, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert err.startswith("error: ")
    assert "lab-dc1" in err and "openwrt" in err
    assert out == ""
    assert terminal.prompts == []
    assert path.read_bytes() == before
    assert _backups(path) == []


@pytest.mark.parametrize("platform", ["ad-samba", "ad-windows", "ad-windows-write"])
def test_a_name_the_inventory_holds_with_another_platform_is_refused(
    inventory: Path,
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
    platform: str,
) -> None:
    """The audit entry of the DC is not the write entry the printout names."""
    before = inventory.read_bytes()
    text = PRINTOUT.replace('platform = "ad-samba-write"', f'platform = "{platform}"')

    code, out, err = _run(text, capsys)

    assert code == 2
    assert err.startswith("error: ")
    assert "lab-dc1" in err
    assert out == ""
    assert terminal.prompts == []
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


def test_a_field_the_inventory_holds_with_another_value_is_refused(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """add-entry never changes a value: the device, the field, the recorded
    and the printed value are all named."""
    before = inventory.read_bytes()
    text = PRINTOUT.replace('host = "10.110.0.21"', 'host = "10.110.0.99"')

    code, out, err = _run(text, capsys)

    assert code == 2
    assert "lab-dc1" in err
    assert "host" in err
    assert "10.110.0.21" in err and "10.110.0.99" in err
    assert out == ""
    assert terminal.prompts == []
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


@pytest.mark.parametrize("filled", [False, True])
def test_a_complete_and_equal_entry_changes_nothing_and_asks_nothing(
    complete_inventory: Path,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
    filled: bool,
) -> None:
    """Every field of the printout is already recorded (the placeholders
    carry no value, so they are not a difference): nothing is asked."""
    before = complete_inventory.read_bytes()
    text = PRINTOUT
    if filled:
        text = text.replace(
            'key_file = "<the private key of the write key, on the Newton host>"',
            f'key_file = "{files["lab-dc1-ops"]}"',
        ).replace(
            'known_hosts = "<the pinned known_hosts of the controller>"',
            f'known_hosts = "{files["known"]}"',
        )

    code, out, err = _run(text, capsys)

    assert code == 0, err
    assert out == f"{complete_inventory}: nothing to change\n"
    assert terminal.prompts == []
    assert complete_inventory.read_bytes() == before
    assert _backups(complete_inventory) == []


def test_an_answer_that_is_not_y_changes_nothing(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    before = inventory.read_bytes()
    terminal.answer = "n"

    code, out, _ = _run(PRINTOUT, capsys)

    assert code == 1
    assert out.splitlines()[-1] == "nothing was changed"
    assert terminal.prompts == [f"write these to {inventory}? [y/N] "]
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


@pytest.mark.parametrize("answer", ["", "y es", "no", "maybe", "ye", "1"])
def test_only_y_and_yes_write(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str], answer: str
) -> None:
    before = inventory.read_bytes()
    terminal.answer = answer

    code, _, _ = _run(PRINTOUT, capsys)

    assert code == 1
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


@pytest.mark.parametrize("answer", ["y", "Y", "yes", "YES", " Yes "])
def test_y_and_yes_in_any_case_write(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str], answer: str
) -> None:
    terminal.answer = answer

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    assert ADDED[0] in inventory.read_text(encoding="utf-8")


def test_no_terminal_refuses_and_writes_nothing(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    before = inventory.read_bytes()
    terminal.answer = OSError("no controlling terminal")

    code, out, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert err.startswith("error: ")
    assert "lab-dc1: adds" in out
    assert "nothing was changed" not in out
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


# ---- what the input may hold -------------------------------------------------


@pytest.mark.parametrize(
    "text,reason",
    [
        pytest.param(_printout_with("port = 22"), "an unknown key", id="unknown-key"),
        pytest.param(_printout_with('profile = "prod"'), "an unknown key", id="unknown-key-2"),
        pytest.param(
            PRINTOUT.replace(
                'ad_domain_guid = "24785458-102f-471f-b208-db4e802f29e6"',
                'ad_domain_guid = "24785458-102f-471f-b208-db4e802f29e"',
            ),
            "a bad guid",
            id="bad-guid",
        ),
        pytest.param(
            PRINTOUT.replace(
                'delegated_ous = ["a157da68-dd35-4ca4-9aa2-844fee5e3a5d", '
                '"aad0d81b-b060-4aaa-a1d8-05670cc09055"]',
                'delegated_ous = ["not-a-guid"]',
            ),
            "a bad guid in delegated_ous",
            id="bad-ou-guid",
        ),
        pytest.param(
            _printout_with('host = "dc1\\u0001.example"'),
            "a control character",
            id="control-character",
        ),
        pytest.param(
            _printout_with('host = "dc1\t.example"'),
            "a control character",
            id="raw-tab",
        ),
        pytest.param(
            PRINTOUT.replace('platform = "ad-samba-write"', 'platform = "openwrt"'),
            "a platform that is not an AD one",
            id="bad-platform",
        ),
        pytest.param(PRINTOUT + "\n" + PRINTOUT, "the same name twice", id="duplicate-name"),
        pytest.param(
            _printout_with('delegated_ous = "a157da68-dd35-4ca4-9aa2-844fee5e3a5d"'),
            "a delegated_ous that is not a list",
            id="ous-not-a-list",
        ),
        pytest.param(_printout_with("delegated_ous = []"), "an empty delegated_ous", id="ous-empty"),
        pytest.param(
            _printout_with("experimental_readonly = true"),
            "experimental_readonly on a write entry",
            id="readonly-on-write",
        ),
        pytest.param(
            _printout_with("experimental_readonly = false"),
            "experimental_readonly that is not true",
            id="readonly-false",
        ),
        pytest.param(
            _printout_with('ad_domain = "Lab-DC1"'),
            "an ad_domain that is not a device name",
            id="bad-ad-domain",
        ),
        pytest.param(
            _printout_with('domain = "not a dns name"'),
            "a domain that is not a DNS name",
            id="bad-domain",
        ),
        pytest.param(
            _printout_with('user = "newton-ops-ssh; id"'),
            "a user outside the grammar",
            id="bad-user",
        ),
        pytest.param(
            _printout_with('key_file = "/etc/passwd; rm -rf /"'),
            "a key_file outside the path rule",
            id="bad-key-file",
        ),
        pytest.param(_printout_with("host = 21"), "a value that is not a string", id="not-a-string"),
        pytest.param(
            '[devices.lab-dc1]\nplatform = \n',
            "a table that does not parse",
            id="does-not-parse",
        ),
        pytest.param(
            '[devices.Lab-DC1]\nplatform = "ad-samba-write"\n',
            "a table line that is not [devices.<name>]",
            id="bad-table-line",
        ),
        pytest.param("[devices.lab-dc1]\n", "a table with no field", id="empty-table"),
    ],
)
def test_every_refused_input_writes_nothing(
    inventory: Path,
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
    text: str,
    reason: str,
) -> None:
    before = inventory.read_bytes()

    code, out, err = _run(text, capsys)

    assert code == 2, reason
    assert err.startswith("error: "), reason
    assert out == "", reason
    assert terminal.prompts == [], reason
    assert inventory.read_bytes() == before, reason
    assert _backups(inventory) == [], reason


def test_text_without_a_table_is_refused(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    before = inventory.read_bytes()

    code, _, err = _run("rc=0\nThe setup finished.\n", capsys)

    assert code == 2
    assert "no [devices.<name>] table in the input" in err
    assert terminal.prompts == []
    assert inventory.read_bytes() == before


def test_an_inventory_that_does_not_parse_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "devices.toml"
    path.write_text("[devices.lab-dc1]\nplatform = \n", encoding="utf-8")
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    before = path.read_bytes()

    code, out, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert err.startswith("error: ")
    assert out == ""
    assert terminal.prompts == []
    assert path.read_bytes() == before
    assert _backups(path) == []


def test_the_whole_run_is_refused_when_one_table_of_two_is(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """One refusal writes nothing: not even the table that was fine."""
    before = inventory.read_bytes()
    text = PRINTOUT + '\n[devices.lab-dc2]\nplatform = "ad-samba"\nhost = "10.110.0.22"\n'

    code, out, err = _run(text, capsys)

    assert code == 2
    assert "lab-dc2" in err
    assert out == ""
    assert terminal.prompts == []
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


# ---- a new inventory, and a new table in an old one --------------------------


def test_no_inventory_file_gets_the_tables_with_mode_0600(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "new" / "devices.toml"
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    text = DISCOVER_TABLES.format(
        audit_key=files["dc1-audit"], ops_key=files["dc1-ops"], known=files["known"]
    )

    code, out, err = _run(text, capsys)

    assert code == 0, err
    assert (path.stat().st_mode & 0o777) == 0o600
    assert _backups(path) == []
    assert out.splitlines()[0] == "new entry dc1:"
    assert out.splitlines()[-1] == f"added 2 entries and 0 fields to {path}"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert set(data["devices"]) == {"dc1", "dc1-ops"}
    assert data["devices"]["dc1"]["key_file"] == str(files["dc1-audit"])
    assert data["devices"]["dc1-ops"]["ad_domain"] == "dc1-ops"


def test_a_new_table_is_appended_after_a_blank_line(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """A new table goes at the end, one blank line after the last line, and
    a file that ended without a newline gets one first."""
    before = inventory.read_text(encoding="utf-8").rstrip("\n")
    inventory.write_text(before, encoding="utf-8")
    text = (
        "[devices.lab-dc2]\n"
        'platform = "ad-samba"\n'
        'host = "10.110.0.22"\n'
        'user = "newton-ssh"\n'
        f'key_file = "{inventory.parent / "lab-dc1-ops"}"\n'
        f'known_hosts = "{inventory.parent / "dc1.known_hosts"}"\n'
        'domain = "lab.newton.test"\n'
    )

    code, _, err = _run(text, capsys)

    assert code == 0, err
    after = inventory.read_text(encoding="utf-8")
    assert after == before + "\n\n" + text
    assert tomllib.loads(after)["devices"]["lab-dc2"]["user"] == "newton-ssh"


def test_the_written_inventory_loads_with_the_servers_loader(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The file add-entry writes is one Newton reads: the entries it added
    pass ``load_inventory`` once the key files they name exist."""
    path = tmp_path / "devices.toml"
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    text = DISCOVER_TABLES.format(
        audit_key=files["dc1-audit"], ops_key=files["dc1-ops"], known=files["known"]
    )

    code, _, err = _run(text, capsys)

    assert code == 0, err
    devices = server.load_inventory()
    assert set(devices) == {"dc1", "dc1-ops"}
    assert devices["dc1"].platform == "ad-samba"
    assert devices["dc1"].key_file == files["dc1-audit"]
    assert devices["dc1"].known_hosts == files["known"]
    assert devices["dc1"].experimental_readonly is True
    assert devices["dc1-ops"].platform == "ad-samba-write"
    assert devices["dc1-ops"].ad_domain == "dc1-ops"
    assert devices["dc1-ops"].ad_dns_domain == "corp.example.test"


def test_the_merged_inventory_loads_with_the_servers_loader(
    inventory: Path,
    monkeypatch: pytest.MonkeyPatch,
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("NEWTON_STATE_DIR", str(inventory.parent / "state"))

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    devices = server.load_inventory()
    assert set(devices) == {"router1", "lab-dc1"}
    assert devices["lab-dc1"].ad_domain_guid == "24785458-102f-471f-b208-db4e802f29e6"
    assert devices["lab-dc1"].delegated_ous == (
        "a157da68-dd35-4ca4-9aa2-844fee5e3a5d",
        "aad0d81b-b060-4aaa-a1d8-05670cc09055",
    )


def test_a_second_printout_of_the_same_dc_changes_nothing(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second run of a DC script adds nothing the first one did not."""
    assert _run(PRINTOUT, capsys)[0] == 0
    after_first = inventory.read_bytes()

    code, out, _ = _run(PRINTOUT, capsys)

    assert code == 0
    assert out == f"{inventory}: nothing to change\n"
    assert terminal.prompts == [f"write these to {inventory}? [y/N] "]
    assert inventory.read_bytes() == after_first
    assert len(_backups(inventory)) == 1


def test_a_recorded_value_is_never_written_a_second_time(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """The merge only ever adds a line: the recorded host keeps one line."""
    code, _, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    assert inventory.read_text(encoding="utf-8").count('host = "10.110.0.21"') == 1


def test_an_entry_with_a_value_of_another_kind_is_refused(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """The inventory holds delegated_ous as a string: it is not the list the
    printout carries, and a present value is never changed."""
    text = inventory.read_text(encoding="utf-8").replace(
        'domain = "lab.newton.test"',
        'domain = "lab.newton.test"\ndelegated_ous = "a157da68-dd35-4ca4-9aa2-844fee5e3a5d"',
    )
    inventory.write_text(text, encoding="utf-8")
    before = inventory.read_bytes()

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert "delegated_ous" in err
    assert inventory.read_bytes() == before
    assert _backups(inventory) == []


def test_the_added_lines_of_two_entries_go_into_their_own_tables(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Two tables of one input, both already in the inventory: each gets
    its own lines, right after its own last line."""
    path = tmp_path / "devices.toml"
    path.write_text(
        "[devices.dc1]\n"
        'platform = "ad-samba"\n'
        'host = "dc1.corp.example.test"\n'
        'user = "newton-ssh"\n'
        f'key_file = "{files["dc1-audit"]}"\n'
        f'known_hosts = "{files["known"]}"\n'
        "\n"
        "[devices.dc2]\n"
        'platform = "ad-samba"\n'
        'host = "dc2.corp.example.test"\n'
        'user = "newton-ssh"\n'
        f'key_file = "{files["dc1-audit"]}"\n'
        f'known_hosts = "{files["known"]}"\n'
        "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    text = (
        "[devices.dc1]\n"
        'platform = "ad-samba"\n'
        'host = "dc1.corp.example.test"\n'
        'user = "newton-ssh"\n'
        'key_file = "<the private key of the audit key, on the Newton host>"\n'
        'known_hosts = "<the pinned known_hosts of the collector host>"\n'
        'domain = "corp.example.test"\n'
        "\n"
        "[devices.dc2]\n"
        'platform = "ad-samba"\n'
        'host = "dc2.corp.example.test"\n'
        'user = "newton-ssh"\n'
        'key_file = "<the private key of the audit key, on the Newton host>"\n'
        'known_hosts = "<the pinned known_hosts of the collector host>"\n'
        'domain = "corp.example.test"\n'
    )

    code, out, err = _run(text, capsys)

    assert code == 0, err
    data = tomllib.loads(path.read_text(encoding="utf-8"))["devices"]
    assert data["dc1"]["domain"] == "corp.example.test"
    assert data["dc2"]["domain"] == "corp.example.test"
    assert data["dc1"]["host"] == "dc1.corp.example.test"
    assert data["dc2"]["host"] == "dc2.corp.example.test"
    assert out.splitlines()[-1].startswith("added 0 entries and 2 fields to ")


def test_two_new_tables_are_appended_in_the_order_of_the_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "devices.toml"
    path.write_text(
        '[devices.router1]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    text = DISCOVER_TABLES.format(
        audit_key=files["dc1-audit"], ops_key=files["dc1-ops"], known=files["known"]
    )

    code, _, err = _run(text, capsys)

    assert code == 0, err
    after = path.read_text(encoding="utf-8")
    assert after.startswith(
        '[devices.router1]\nplatform = "openwrt"\nhost = "192.0.2.1"\nuser = "root"\n\n'
    )
    lines = after.splitlines()
    assert lines[4] == ""
    assert lines[5] == "[devices.dc1]"
    assert "[devices.dc1-ops]" in lines
    data = tomllib.loads(after)["devices"]
    assert set(data) == {"router1", "dc1", "dc1-ops"}


# ---- the text that is written ------------------------------------------------


def test_a_value_is_written_as_a_toml_basic_string() -> None:
    assert write._toml_value('a"b\\c') == '"a\\"b\\\\c"'
    assert write._toml_value("plain") == '"plain"'
    assert write._toml_value(["a", "b"]) == '["a", "b"]'
    assert write._toml_value(True) == "true"


def test_the_table_of_an_entry_is_built_from_its_fields() -> None:
    text = write.toml_table_text("dc1", {"platform": "ad-samba", "host": "dc1.example.test"})
    assert text == '[devices.dc1]\nplatform = "ad-samba"\nhost = "dc1.example.test"'


def test_the_command_line_reads_the_text_on_stdin(
    inventory: Path,
    terminal: FakeTerminal,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``newton-ad-setup add-entry`` takes no argument: the entries come on
    stdin and the question goes to the terminal."""
    monkeypatch.setattr("sys.stdin", io.StringIO(PRINTOUT))

    code = write.main(["add-entry"])

    assert code == 0
    assert ADDED[0] in inventory.read_text(encoding="utf-8")


def test_the_command_line_refuses_an_argument() -> None:
    with pytest.raises(SystemExit) as refusal:
        write.main(["add-entry", "dc1"])
    assert refusal.value.code == 2


def test_a_placeholder_is_never_written(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    """A placeholder carries no value: the paths the inventory holds stay."""
    _run(PRINTOUT, capsys)

    text = inventory.read_text(encoding="utf-8")
    assert "<the private key" not in text
    assert "<the pinned known_hosts" not in text
    entry = tomllib.loads(text)["devices"]["lab-dc1"]
    assert entry["key_file"] == str(inventory.parent / "lab-dc1-ops")
    assert entry["known_hosts"] == str(inventory.parent / "dc1.known_hosts")


def test_the_added_lines_stay_in_their_table_when_another_table_follows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, Path],
    terminal: FakeTerminal, capsys: pytest.CaptureFixture[str],
) -> None:
    """A header that is not [devices.<name>] (here [settings]) still ends
    the table before it: the added lines go into the entry, not into the
    next table (Claude review, 2026-12-10)."""
    path = _write_inventory(tmp_path / "devices.toml", files, complete=False)
    path.write_text(path.read_text(encoding="utf-8") + "\n[settings]\nnote = \"x\"\n", encoding="utf-8")
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)

    code, out, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert data["settings"] == {"note": "x"}
    assert "ad_domain_guid" in data["devices"]["lab-dc1"]


# ---- Gemini review of the entry helper, 2026-12-10 ---------------------------


def test_an_upper_case_delegated_ou_guid_is_refused(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    before = inventory.read_bytes()
    text = '[devices.lab-dc1]\nplatform = "ad-samba-write"\ndelegated_ous = ["AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"]\n'

    code, _, err = _run(text, capsys)

    assert code == 2
    assert "delegated_ous" in err
    assert inventory.read_bytes() == before


def test_an_inventory_changed_while_asking_is_not_overwritten(
    inventory: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def edit_then_yes(prompt: str) -> str:
        inventory.write_text(inventory.read_text(encoding="utf-8") + "# edited meanwhile\n", encoding="utf-8")
        return "y"

    monkeypatch.setattr(write, "_ask_terminal", edit_then_yes)

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert "changed" in err
    assert inventory.read_text(encoding="utf-8").endswith("# edited meanwhile\n")
    assert _backups(inventory) == []


def test_an_inventory_made_while_asking_is_not_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "devices.toml"
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)
    table = write.toml_table_text("dc1", {
        "platform": "ad-samba", "host": "10.0.0.1", "user": "newton-ssh",
        "experimental_readonly": True, "key_file": str(files["dc1-audit"]),
        "known_hosts": str(files["known"]), "domain": "lab.newton.test",
    })

    def make_then_yes(prompt: str) -> str:
        path.write_text("# someone else's\n", encoding="utf-8")
        return "y"

    monkeypatch.setattr(write, "_ask_terminal", make_then_yes)

    code, _, err = _run(table + "\n", capsys)

    assert code == 2
    assert path.read_text(encoding="utf-8") == "# someone else's\n"


def test_a_change_that_cannot_be_placed_is_refused_before_asking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, Path],
    terminal: FakeTerminal, capsys: pytest.CaptureFixture[str],
) -> None:
    """An entry written as an inline table has no [devices.<name>] header to
    add lines after: refused before anything is shown or asked."""
    path = tmp_path / "devices.toml"
    path.write_text(
        '[devices]\nlab-dc1 = { platform = "ad-samba-write", ad_domain = "lab-dc1", '
        'host = "10.110.0.21", user = "newton-ops-ssh", domain = "lab.newton.test" }\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)

    code, out, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert terminal.prompts == []
    assert "adds" not in out


def test_a_bad_table_line_is_shown_escaped(
    inventory: Path, terminal: FakeTerminal, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = _run("[devices.dc1\x1b]52;c;x\x07]\nplatform = \"ad-samba\"\n", capsys)

    assert code == 2
    assert "\x1b" not in err and "\x07" not in err


# ---- flushed output, the checked backup, line endings and key paths ---------


def test_the_preview_is_out_of_the_buffer_before_the_question_is_asked(
    inventory: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """stdout is a pipe or a file here, so Python buffers what is printed:
    the preview has to be flushed before the question goes to the terminal,
    or the owner is asked y/N with nothing shown yet."""
    buffer = io.BytesIO()
    stream = io.TextIOWrapper(
        buffer, encoding="utf-8", write_through=False, line_buffering=False
    )
    monkeypatch.setattr(sys, "stdout", stream)
    seen: list[bytes] = []

    def ask(prompt: str) -> str:
        seen.append(buffer.getvalue())
        return "y"

    monkeypatch.setattr(write, "_ask_terminal", ask)

    code = write.add_entry(PRINTOUT)

    assert code == 0
    assert len(seen) == 1
    assert b"lab-dc1: adds" in seen[0]
    assert ADDED[0].encode("utf-8") in seen[0]


def test_the_backup_holds_the_bytes_that_were_checked(
    inventory: Path,
    terminal: FakeTerminal,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An edit that lands after the re-check must not go into the backup:
    the backup is the file as it was checked, so the bytes written are the
    ones the re-check read, never a second read of the file."""
    before = inventory.read_bytes()
    real = write._write_inventory

    def rewrite_then_write(path: Path, new_text: str, **keywords: object) -> Path | None:
        path.write_bytes(before + b"# edited after the check\n")
        assert keywords == {"original": before}
        return real(path, new_text, **keywords)

    monkeypatch.setattr(write, "_write_inventory", rewrite_then_write)

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    backups = _backups(inventory)
    assert len(backups) == 1
    assert backups[0].read_bytes() == before
    assert (backups[0].stat().st_mode & 0o777) == 0o600


def test_a_crlf_inventory_keeps_its_line_endings_byte_for_byte(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An inventory written with \\r\\n keeps every line it already had, byte
    for byte, and the lines add-entry adds end with \\r\\n too."""
    path = _write_inventory(tmp_path / "devices.toml", files, complete=False)
    path.write_bytes(
        path.read_text(encoding="utf-8").replace("\n", "\r\n").encode("utf-8")
    )
    before = path.read_bytes()
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)
    text = PRINTOUT + (
        "[devices.lab-dc2]\n"
        'platform = "ad-samba"\n'
        'host = "10.110.0.22"\n'
        'user = "newton-ssh"\n'
        f'key_file = "{files["dc1-audit"]}"\n'
        f'known_hosts = "{files["known"]}"\n'
        'domain = "lab.newton.test"\n'
    )

    code, _, err = _run(text, capsys)

    assert code == 0, err
    after = path.read_bytes()
    # every line the file had is still there, with its \r\n
    for line in before.split(b"\r\n"):
        if line:
            assert line + b"\r\n" in after, line
    # nothing was written with a bare \n, not even the lines that were added
    assert b"\n" not in after.replace(b"\r\n", b"")
    for added in ADDED:
        assert added.encode("utf-8") + b"\r\n" in after
    assert b'[devices.lab-dc2]\r\n' in after
    data = tomllib.loads(after.decode("utf-8"))
    assert data["devices"]["lab-dc1"]["ad_domain_guid"] == (
        "24785458-102f-471f-b208-db4e802f29e6"
    )
    assert data["devices"]["lab-dc2"]["user"] == "newton-ssh"
    backups = _backups(path)
    assert len(backups) == 1
    assert backups[0].read_bytes() == before


def test_an_inventory_whose_line_endings_changed_while_asking_is_not_overwritten(
    inventory: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the line endings changed while the question waited: the text the
    change was made against is not the text that is there now, so nothing is
    written."""
    before = inventory.read_bytes()

    def crlf_then_yes(prompt: str) -> str:
        inventory.write_bytes(before.replace(b"\n", b"\r\n"))
        return "y"

    monkeypatch.setattr(write, "_ask_terminal", crlf_then_yes)

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 2
    assert "changed" in err
    assert inventory.read_bytes() == before.replace(b"\n", b"\r\n")
    assert _backups(inventory) == []


def test_a_crlf_inventory_with_no_final_newline_gets_its_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, Path],
    terminal: FakeTerminal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A \\r\\n inventory whose last line has no line ending still takes the
    fields add-entry adds after that line: the last line gets its \\r\\n and
    no bare \\r or \\n is written (it was refused as not parsing)."""
    path = _write_inventory(tmp_path / "devices.toml", files, complete=False)
    lines = path.read_text(encoding="utf-8").rstrip("\n").split("\n")
    while lines[-1].startswith("#"):
        lines.pop()
    path.write_bytes("\r\n".join(lines).encode("utf-8"))
    before = path.read_bytes()
    assert not before.endswith(b"\n")
    assert before.rsplit(b"\r\n[", 1)[-1].startswith(b"devices.lab-dc1]")
    monkeypatch.setenv("NEWTON_INVENTORY", str(path))
    monkeypatch.delenv("NEWTON_HOME", raising=False)

    code, _, err = _run(PRINTOUT, capsys)

    assert code == 0, err
    after = path.read_bytes()
    assert after.startswith(before + b"\r\n")
    assert b"\n" not in after.replace(b"\r\n", b"")
    assert b"\r" not in after.replace(b"\r\n", b"")
    for added in ADDED:
        assert added.encode("utf-8") + b"\r\n" in after
    data = tomllib.loads(after.decode("utf-8"))
    assert data["devices"]["lab-dc1"]["ad_domain_guid"] == (
        "24785458-102f-471f-b208-db4e802f29e6"
    )
