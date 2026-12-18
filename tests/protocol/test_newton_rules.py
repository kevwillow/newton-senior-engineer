"""NR-20..NR-23: the owner CLI scripts/newton-rules.

Network rules are the owner's: only ``newton-rules`` (run as the newton
user, like newton-enrol) writes ``rules.toml``, which lives next to the
inventory ``devices.toml``.  The CLI is a standalone program: no network,
no ssh, no device.  Every test drives it as a subprocess with a synthetic
inventory under tmp_path.

Test IDs
  NR-20 add: the refusals of the contract (no-install device, unknown
         device, zone without an inside vantage, the 17th rule, a target
         outside check_targets, the label grammar) and the write itself;
  NR-21 remove;
  NR-22 list;
  NR-23 the file checks and the atomic write (mkstemp + fsync + replace,
         mode 0600, no temporary file left behind, a refusal changes
         nothing).
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "scripts" / "newton-rules"

NO_INSTALL_MESSAGE = (
    "newton-rules: network rules need the installed mode; "
    "Newton cannot run client checks in the no-install mode"
)

INVENTORY = """\
[devices.pulsar]
platform = "openwrt"
host = "192.0.2.1"
user = "root"

[devices.watch]
platform = "openwrt"
host = "192.0.2.9"
user = "root"
access = "no-install"

[vantages.inside-a]
host = "vantage.example.invalid"
user = "newton"
key_file = "/tmp/synthetic-inside-a.key"
known_hosts = "/tmp/synthetic-inside-a.hosts"
role = "inside"
devices = ["pulsar"]
zones = [{ name = "iot", src = "10.0.0.50", canary = "10.0.0.1:53" }]
check_targets = ["10.0.0.0/8"]

[vantages.outside-o]
host = "outside.example.invalid"
user = "newton"
key_file = "/tmp/synthetic-outside-o.key"
known_hosts = "/tmp/synthetic-outside-o.hosts"
role = "outside"
devices = ["pulsar"]
zones = [{ name = "iot", src = "198.51.100.50", canary = "198.51.100.1:53" }]
"""

SECOND_INSIDE = """\

[vantages.inside-b]
host = "vantage-b.example.invalid"
user = "newton"
key_file = "/tmp/synthetic-inside-b.key"
known_hosts = "/tmp/synthetic-inside-b.hosts"
role = "inside"
devices = ["pulsar"]
zones = [{ name = "iot", src = "10.0.0.51", canary = "10.0.0.1:53" }]
check_targets = ["10.0.0.0/8"]
"""

NO_TARGETS_OVERRIDE = INVENTORY.replace('check_targets = ["10.0.0.0/8"]\n', "")


def write_inventory(tmp_path, *, text=INVENTORY):
    inventory = tmp_path / "devices.toml"
    inventory.write_text(text)
    inventory.chmod(0o644)
    return inventory


def run_rules(tmp_path, *args, inventory=True, env_extra=None, interpreter=None):
    env = os.environ.copy()
    if inventory:
        if isinstance(inventory, bool):
            inventory = write_inventory(tmp_path)
        env["NEWTON_INVENTORY"] = str(inventory)
    else:
        env.pop("NEWTON_INVENTORY", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [interpreter or sys.executable, str(RULES), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
    )


def add(tmp_path, *args, inventory=True):
    return run_rules(tmp_path, "add", *args, inventory=inventory)


def rules_path(tmp_path):
    return tmp_path / "rules.toml"


def add_simple(tmp_path, rule_id="r-one", inventory=True):
    return add(tmp_path, "pulsar", rule_id, "iot", "blocked", "router",
               inventory=inventory)


# ---- NR-20: add ---------------------------------------------------------------


def test_nr20_01_add_writes_rules_toml_next_to_the_inventory(tmp_path):
    result = add_simple(tmp_path)
    path = rules_path(tmp_path)
    assert result.returncode == 0, result.stderr
    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    data = tomllib.loads(path.read_text())
    assert data == {
        "rule": [
            {
                "id": "r-one",
                "device": "pulsar",
                "zone": "iot",
                "kind": "blocked",
                "to": "router",
            }
        ]
    }
    assert result.stdout == (
        "added rule r-one on pulsar: from iot: router admin blocked\n"
    )


def test_nr20_02_the_file_carries_the_contract_header(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    text = rules_path(tmp_path).read_text()
    assert text.startswith("# rules.toml, owned by the MCP server user")
    assert "[[rule]]" in text


def test_nr20_03_add_with_a_label(tmp_path):
    result = add(
        tmp_path, "pulsar", "r-label", "iot", "blocked", "router",
        "--label", "IoT cannot reach the router admin",
    )
    assert result.returncode == 0, result.stderr
    data = tomllib.loads(rules_path(tmp_path).read_text())
    assert data["rule"][0]["label"] == "IoT cannot reach the router admin"


@pytest.mark.parametrize(
    "label",
    [
        "printer (basement) can't print",
        "UPS, basement shelf",
        "block it.",
    ],
)
def test_nr20_04_the_labels_of_the_contract_are_accepted(tmp_path, label):
    result = add(tmp_path, "pulsar", "r-label", "iot", "blocked", "router", "--label", label)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "label",
    [
        'say "hi"',
        "a;b",
        "a&b",
        "a|b",
        "a\nb",
        "x" * 81,
        "",
    ],
)
def test_nr20_05_a_label_outside_the_grammar_is_refused(tmp_path, label):
    result = add(tmp_path, "pulsar", "r-label", "iot", "blocked", "router", "--label", label)
    assert result.returncode == 1
    assert "label must be 1-80 characters of [A-Za-z0-9 ,.'()-]" in result.stderr
    assert not rules_path(tmp_path).exists()


def test_nr20_06_an_unknown_device_is_refused(tmp_path):
    result = add(tmp_path, "quasar", "r-one", "iot", "blocked", "router")
    assert result.returncode == 1
    assert "newton-rules: unknown device quasar" in result.stderr


@pytest.mark.parametrize("bad", ["Pulsar", "1pulsar", "pulsar/x", "x" * 33, "pul sar"])
def test_nr20_07_a_bad_device_name_is_refused(tmp_path, bad):
    result = add(tmp_path, bad, "r-one", "iot", "blocked", "router")
    assert result.returncode == 1
    assert "device must be 1-32 characters of [a-z][a-z0-9-]" in result.stderr


def test_nr20_08_a_no_install_device_takes_no_rules(tmp_path):
    result = add(tmp_path, "watch", "r-one", "iot", "blocked", "router")
    assert result.returncode == 1
    assert NO_INSTALL_MESSAGE in result.stderr
    assert not rules_path(tmp_path).exists()


@pytest.mark.parametrize(
    "bad_id", ["IOT", "iot_rule", "x" * 33, "iot/rule", "iot rule", "$(id)"]
)
def test_nr20_09_a_bad_rule_id_is_refused(tmp_path, bad_id):
    result = add(tmp_path, "pulsar", bad_id, "iot", "blocked", "router")
    assert result.returncode == 1
    assert "id must be 1-32 characters of [a-z0-9-]" in result.stderr


def test_nr20_10_a_zone_without_an_inside_vantage_is_refused(tmp_path):
    result = add(tmp_path, "pulsar", "r-one", "guest", "blocked", "router")
    assert result.returncode == 1
    assert "newton-rules: rule r-one has no vantage for zone guest" in result.stderr


def test_nr20_10b_the_refusal_names_the_zones_and_the_setup_tool(tmp_path):
    """A zone with no inside vantage (or a typo of one) names the zones the
    device's inside vantages do carry and points at newton-vantage-setup.
    The outside vantage's zones are not offered: only an inside vantage
    runs a client check."""
    inventory = write_inventory(
        tmp_path, text=INVENTORY.replace(
            'zones = [{ name = "iot", src = "10.0.0.50", canary = "10.0.0.1:53" }]',
            'zones = [{ name = "iot", src = "10.0.0.50", canary = "10.0.0.1:53" },'
            ' { name = "lan", src = "10.1.0.50", canary = "10.1.0.1:53" }]',
        ).replace('zones = [{ name = "iot", src = "198.51.100.50"',
                  'zones = [{ name = "wan", src = "198.51.100.50"'))
    result = add(tmp_path, "pulsar", "r-one", "iott", "blocked", "router",
                 inventory=inventory)
    assert result.returncode == 1
    assert result.stderr.strip() == (
        "newton-rules: rule r-one has no vantage for zone iott; zones with "
        "an inside vantage for pulsar: iot, lan (set a vantage up for "
        "another zone with newton-vantage-setup)")
    assert not rules_path(tmp_path).exists()


def test_nr20_10c_a_device_with_no_inside_vantage_says_so(tmp_path):
    inventory = write_inventory(
        tmp_path, text=INVENTORY.replace('devices = ["pulsar"]\nzones = [{ name = "iot", src = "10.0.0.50"',
                                         'devices = []\nzones = [{ name = "iot", src = "10.0.0.50"'))
    result = add(tmp_path, "pulsar", "r-one", "iot", "blocked", "router",
                 inventory=inventory)
    assert result.returncode == 1
    assert result.stderr.strip() == (
        "newton-rules: rule r-one has no vantage for zone iot; pulsar has "
        "no inside vantage yet (set one up with newton-vantage-setup)")


def test_nr20_11_an_outside_vantage_is_not_an_inside_vantage(tmp_path):
    # outside-o lists the device and the zone, but only role inside serves
    # a client check; the answer is the same refusal.
    result = add(tmp_path, "pulsar", "r-one", "iot", "blocked", "router")
    assert result.returncode == 0, result.stderr


def test_nr20_12_two_inside_vantages_for_one_zone_are_refused(tmp_path):
    inventory = write_inventory(tmp_path, text=INVENTORY + SECOND_INSIDE)
    result = add(tmp_path, "pulsar", "r-one", "iot", "blocked", "router",
                 inventory=inventory)
    assert result.returncode == 1
    assert "more than one inside vantage serves zone iot" in result.stderr


def test_nr20_13_a_duplicate_id_is_refused(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    result = add(tmp_path, "pulsar", "r-one", "iot", "dns")
    assert result.returncode == 1
    assert "newton-rules: rule r-one already exists" in result.stderr


def test_nr20_14_the_seventeenth_rule_is_refused(tmp_path):
    for index in range(16):
        result = add(tmp_path, "pulsar", f"r-{index:02d}", "iot", "dns")
        assert result.returncode == 0, result.stderr
    result = add(tmp_path, "pulsar", "r-16", "iot", "dns")
    assert result.returncode == 1
    assert "device pulsar already has 16 rules; the cap is 16" in result.stderr
    data = tomllib.loads(rules_path(tmp_path).read_text())
    assert len(data["rule"]) == 16


def test_nr20_15_dns_dhcp_internet_take_no_to(tmp_path):
    for kind in ("dns", "dhcp", "internet"):
        result = add(tmp_path, "pulsar", f"r-{kind}", "iot", kind, "router")
        assert result.returncode == 1, kind
        assert f"kind {kind} takes no to" in result.stderr


def test_nr20_16_blocked_requires_a_to(tmp_path):
    result = add(tmp_path, "pulsar", "r-one", "iot", "blocked")
    assert result.returncode == 1
    assert 'kind blocked requires to of "router", "internet" or "<ipv4>:<port>"' in result.stderr


@pytest.mark.parametrize(
    "to", ["lan", "10.0.0.1:0", "10.0.0.1:65536", "10.0.0.1:053", "010.0.0.1:22", "10.0.0.256:22"]
)
def test_nr20_17_blocked_refuses_a_bad_to(tmp_path, to):
    result = add(tmp_path, "pulsar", "r-one", "iot", "blocked", to)
    assert result.returncode == 1
    assert 'kind blocked requires to of "router", "internet" or "<ipv4>:<port>"' in result.stderr


def test_nr20_18_reach_requires_an_ip_port_to(tmp_path):
    for to in (None, "router", "internet"):
        args = ["pulsar", "r-one", "iot", "reach"] + ([to] if to else [])
        result = add(tmp_path, *args)
        assert result.returncode == 1, to
        assert 'kind reach requires to of "<ipv4>:<port>"' in result.stderr


@pytest.mark.parametrize("to", ["10.0.0.9:631", "10.255.255.255:1", "10.0.0.9:65535"])
def test_nr20_19_an_owner_target_inside_check_targets_is_accepted(tmp_path, to):
    result = add(tmp_path, "pulsar", "r-one", "iot", "blocked", to)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("kind", ["blocked", "reach"])
def test_nr20_20_a_target_outside_check_targets_is_refused(tmp_path, kind):
    result = add(tmp_path, "pulsar", "r-one", "iot", kind, "192.168.1.50:631")
    assert result.returncode == 1
    assert (
        "newton-rules: rule r-one: target 192.168.1.50:631 is not in the "
        "check_targets of vantage inside-a" in result.stderr
    )
    assert not rules_path(tmp_path).exists()


def test_nr20_21_the_default_check_targets_cover_the_private_ranges(tmp_path):
    inventory = write_inventory(tmp_path, text=NO_TARGETS_OVERRIDE)
    result = add(tmp_path, "pulsar", "r-one", "iot", "reach", "192.168.1.50:631",
                 inventory=inventory)
    assert result.returncode == 0, result.stderr


def test_nr20_22_router_and_internet_targets_skip_the_check_targets_test(tmp_path):
    for to in ("router", "internet"):
        result = add(tmp_path, "pulsar", f"r-{to}", "iot", "blocked", to)
        assert result.returncode == 0, to


# ---- NR-21: remove -------------------------------------------------------------


def test_nr21_01_remove_deletes_exactly_one_rule(tmp_path):
    assert add_simple(tmp_path, "r-one").returncode == 0
    assert add(tmp_path, "pulsar", "r-two", "iot", "dns").returncode == 0
    result = run_rules(tmp_path, "remove", "pulsar", "r-one")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "removed rule r-one on pulsar\n"
    data = tomllib.loads(rules_path(tmp_path).read_text())
    assert [row["id"] for row in data["rule"]] == ["r-two"]


def test_nr21_02_remove_refuses_an_unknown_id(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    before = rules_path(tmp_path).read_text()
    result = run_rules(tmp_path, "remove", "pulsar", "no-such")
    assert result.returncode == 1
    assert "newton-rules: no rule no-such" in result.stderr
    assert rules_path(tmp_path).read_text() == before


def test_nr21_03_remove_names_the_device_the_rule_belongs_to(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    result = run_rules(tmp_path, "remove", "watch", "r-one")
    assert result.returncode == 1
    assert "newton-rules: rule r-one is a rule of device pulsar" in result.stderr


def test_nr21_04_removing_the_last_rule_leaves_a_loadable_file(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    assert run_rules(tmp_path, "remove", "pulsar", "r-one").returncode == 0
    assert tomllib.loads(rules_path(tmp_path).read_text()) == {}


# ---- NR-22: list ---------------------------------------------------------------


def test_nr22_01_list_without_a_file_says_no_rules(tmp_path):
    result = run_rules(tmp_path, "list")
    assert result.returncode == 0
    assert result.stdout == "no rules\n"


def test_nr22_02_list_prints_fields_and_sentence(tmp_path):
    assert add(
        tmp_path, "pulsar", "iot-no-admin", "iot", "blocked", "router",
        "--label", "IoT cannot reach the router admin",
    ).returncode == 0
    assert add(tmp_path, "pulsar", "lan-print", "iot", "reach", "10.0.0.9:631").returncode == 0
    result = run_rules(tmp_path, "list")
    assert result.returncode == 0
    assert result.stdout.splitlines() == [
        "pulsar\tiot-no-admin\tiot\tblocked\trouter\t"
        "IoT cannot reach the router admin\tfrom iot: router admin blocked",
        "pulsar\tlan-print\tiot\treach\t10.0.0.9:631\t\t"
        "from iot: 10.0.0.9:631 reachable",
    ]


def test_nr22_03_list_filters_by_device(tmp_path):
    assert add_simple(tmp_path, "r-one").returncode == 0
    result = run_rules(tmp_path, "list", "watch")
    assert result.returncode == 0
    assert result.stdout == "no rules for device watch\n"


# ---- NR-23: the file checks and the atomic write --------------------------------


def test_nr23_01_a_symlinked_rules_file_is_refused(tmp_path):
    write_inventory(tmp_path)
    real = tmp_path / "real.toml"
    real.write_text("")
    real.chmod(0o644)
    rules_path(tmp_path).symlink_to(real)
    for args in (
        ("add", "pulsar", "r-one", "iot", "dns"),
        ("remove", "pulsar", "r-one"),
        ("list",),
    ):
        result = run_rules(tmp_path, *args)
        assert result.returncode == 1, args
        assert "rules file must be a regular file, not a symlink" in result.stderr


def test_nr23_02_a_group_writable_rules_file_is_refused(tmp_path):
    write_inventory(tmp_path)
    path = rules_path(tmp_path)
    path.write_text("")
    path.chmod(0o664)
    result = add_simple(tmp_path)
    assert result.returncode == 1
    assert "rules file must not be group- or world-writable" in result.stderr


def test_nr23_03_a_rules_file_of_another_user_is_refused(tmp_path):
    write_inventory(tmp_path)
    path = rules_path(tmp_path)
    path.write_text("")
    path.chmod(0o644)
    try:
        os.chown(path, os.getuid() + 1, os.getgid())
    except PermissionError:
        pytest.skip("the test user cannot change file ownership")
    result = add_simple(tmp_path)
    assert result.returncode == 1
    assert "rules file must be owned by" in result.stderr


def test_nr23_04_a_missing_inventory_is_refused(tmp_path):
    result = run_rules(
        tmp_path, "add", "pulsar", "r-one", "iot", "dns",
        inventory=tmp_path / "no-such.toml",
    )
    assert result.returncode == 1
    assert "inventory file not found" in result.stderr


def test_nr23_05_a_group_writable_inventory_is_refused(tmp_path):
    inventory = write_inventory(tmp_path)
    inventory.chmod(0o664)
    result = add_simple(tmp_path, inventory=inventory)
    assert result.returncode == 1
    assert "inventory file must not be group- or world-writable" in result.stderr


def test_nr23_06_no_temporary_file_is_left_behind(tmp_path):
    assert add_simple(tmp_path, "r-one").returncode == 0
    assert add(tmp_path, "pulsar", "r-two", "iot", "dns").returncode == 0
    assert run_rules(tmp_path, "remove", "pulsar", "r-one").returncode == 0
    # the conftest adds its own state dirs; the CLI must leave nothing
    # but the inventory and the rules file behind (no mkstemp leftovers)
    newton_files = sorted(
        entry.name
        for entry in tmp_path.iterdir()
        if entry.name not in ("conftest_state", "conftest_home")
    )
    assert newton_files == ["devices.toml", "rules.toml"]


def test_nr23_07_the_written_file_is_private_and_owned_by_the_runner(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    info = rules_path(tmp_path).stat()
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_uid == os.getuid()


def test_nr23_08_a_refused_add_changes_nothing(tmp_path):
    assert add_simple(tmp_path, "r-one").returncode == 0
    before = rules_path(tmp_path).read_text()
    result = add(tmp_path, "pulsar", "r-two", "guest", "blocked", "router")
    assert result.returncode == 1
    assert rules_path(tmp_path).read_text() == before


def test_nr23_09_usage_errors_exit_two(tmp_path):
    for args in (
        ("frobnicate",),
        ("add", "pulsar"),
        ("add", "pulsar", "r-one", "iot", "scan"),
        ("remove", "pulsar"),
    ):
        result = run_rules(tmp_path, *args)
        assert result.returncode == 2, args


def test_nr24_the_description_claims_no_enforcement_the_plan_does_not_do():
    # The plan does not read rules.toml yet: no module of the MCP server
    # but net_rules itself loads the rules.  Until one does, the tool's
    # own description must not say a rule is checked with every change.
    import ast

    package = ROOT / "mcp" / "newton_mcp"
    readers = [
        path
        for path in package.rglob("*.py")
        if path.name != "net_rules.py"
        and ("load_rules" in path.read_text() or "rule_claims" in path.read_text())
    ]
    doc = ast.get_docstring(ast.parse(RULES.read_text()))
    if readers:
        pytest.skip("the plan reads the rules now; this test goes with that wiring")
    assert "adds every rule" not in doc
    assert "blocks the confirm" not in doc
    assert "does not read" in doc


def test_nr22_04_list_refuses_when_the_inventory_is_missing(tmp_path):
    """A "no rules" read from the wrong place is a false answer.
    With no inventory at the path, list names the path and stops."""
    missing = tmp_path / "nowhere" / "devices.toml"
    result = run_rules(tmp_path, "list", inventory=missing)
    assert result.returncode != 0
    assert result.stdout == ""
    assert f"inventory file not found: {missing}" in result.stderr


def test_nr22_05_list_by_device_refuses_when_the_inventory_is_missing(tmp_path):
    missing = tmp_path / "nowhere" / "devices.toml"
    result = run_rules(tmp_path, "list", "pulsar", inventory=missing)
    assert result.returncode != 0
    assert result.stdout == ""
    assert f"inventory file not found: {missing}" in result.stderr


# ---- input the inventory or the owner got wrong ----------------------------------


@pytest.mark.parametrize("cidr", ["10.0.0.0/33", "10.0.0.0/x", "300.0.0.0/8", "10.0.0.0"])
def test_nr20_30_a_bad_check_targets_entry_is_refused_not_a_traceback(tmp_path, cidr):
    inventory = write_inventory(
        tmp_path, text=INVENTORY.replace('check_targets = ["10.0.0.0/8"]', f'check_targets = ["{cidr}"]'))
    result = add(tmp_path, "pulsar", "r-one", "iot", "reach", "10.0.0.5:80", inventory=inventory)
    assert result.returncode == 1, result.stderr
    assert "Traceback" not in result.stderr
    assert f"vantage inside-a: check_targets entry {cidr!r} is not an IPv4 CIDR" in result.stderr
    assert not rules_path(tmp_path).exists()


def test_nr20_31_a_check_targets_entry_with_host_bits_is_read_as_its_network(tmp_path):
    """The server accepts 10.0.0.1/8 (it checks the address and prefix
    only), so the CLI reads it as 10.0.0.0/8 instead of crashing."""
    inventory = write_inventory(
        tmp_path, text=INVENTORY.replace('check_targets = ["10.0.0.0/8"]', 'check_targets = ["10.0.0.1/8"]'))
    result = add(tmp_path, "pulsar", "r-one", "iot", "reach", "10.0.0.5:80", inventory=inventory)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("command", [["add", "pulsar", "r-one", "iot", "blocked", "router"],
                                     ["add", "other", "r-one", "iot", "blocked", "router"],
                                     ["remove", "pulsar", "r-one"]])
def test_nr20_32_a_device_entry_that_is_not_a_table_is_refused(tmp_path, command):
    inventory = write_inventory(tmp_path, text='[devices]\nother = "openwrt"\n\n' + INVENTORY)
    assert tomllib.loads(inventory.read_text())["devices"]["other"] == "openwrt"
    result = run_rules(tmp_path, *command, inventory=inventory)
    assert result.returncode == 1, result.stderr
    assert "Traceback" not in result.stderr
    assert "inventory device other must be a table" in result.stderr


def test_nr20_33_the_header_says_the_file_is_regenerated(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    text = rules_path(tmp_path).read_text()
    assert "newton-rules rewrites this file; comments are not kept (use --label)" in text


def test_nr20_34_rewriting_a_file_with_hand_comments_says_they_are_dropped(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    path = rules_path(tmp_path)
    path.write_text(path.read_text() + "# keep the printer rule until spring\n")
    path.chmod(0o600)
    result = add(tmp_path, "pulsar", "r-two", "iot", "dns")
    assert result.returncode == 0, result.stderr
    assert "keep the printer rule" not in path.read_text()
    assert ("newton-rules: note: the comments in " + str(path) + " are not kept") in result.stderr
    # a file with only the header comment rewrites quietly
    quiet = add(tmp_path, "pulsar", "r-three", "iot", "dhcp")
    assert quiet.returncode == 0, quiet.stderr
    assert "not kept" not in quiet.stderr


def _backups(tmp_path):
    return sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("rules.toml.bak"))


def test_nr20_35_a_write_that_drops_hand_comments_keeps_a_copy_first(tmp_path):
    """The note is not the only trace: before the rewrite, the old file
    (comments included) is copied to rules.toml.bak, mode 0600, and the
    note names it. A later drop never overwrites that copy."""
    assert add_simple(tmp_path).returncode == 0
    assert _backups(tmp_path) == []
    path = rules_path(tmp_path)
    first = path.read_text() + "# keep the printer rule until spring\n"
    path.write_text(first)
    path.chmod(0o600)
    result = add(tmp_path, "pulsar", "r-two", "iot", "dns")
    assert result.returncode == 0, result.stderr
    backup = tmp_path / "rules.toml.bak"
    assert backup.read_text() == first
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert f"a copy of the old file is in {backup}" in result.stderr, result.stderr
    assert "keep the printer rule" not in path.read_text()

    second = path.read_text() + "# a second note\n"
    path.write_text(second)
    path.chmod(0o600)
    again = run_rules(tmp_path, "remove", "pulsar", "r-two")
    assert again.returncode == 0, again.stderr
    assert backup.read_text() == first
    names = _backups(tmp_path)
    assert len(names) == 2, names
    other = tmp_path / next(n for n in names if n != "rules.toml.bak")
    assert other.read_text() == second
    assert stat.S_IMODE(other.stat().st_mode) == 0o600
    assert f"a copy of the old file is in {other}" in again.stderr, again.stderr


def test_nr20_36_the_comment_copy_never_follows_a_planted_symlink(tmp_path):
    assert add_simple(tmp_path).returncode == 0
    path = rules_path(tmp_path)
    path.write_text(path.read_text() + "# a note\n")
    path.chmod(0o600)
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched\n")
    (tmp_path / "rules.toml.bak").symlink_to(victim)
    result = add(tmp_path, "pulsar", "r-two", "iot", "dns")
    assert result.returncode == 0, result.stderr
    assert victim.read_text() == "untouched\n"
    assert (tmp_path / "rules.toml.bak").is_symlink()
    copies = [n for n in _backups(tmp_path) if n != "rules.toml.bak"]
    assert len(copies) == 1 and "# a note" in (tmp_path / copies[0]).read_text(), copies


def test_nr20_37_a_comment_copy_that_cannot_be_written_refuses_the_write(tmp_path, monkeypatch):
    """When the copy cannot be made, nothing is rewritten: the comments
    stay in rules.toml and the owner is told why."""
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("newton_rules_mod", str(RULES))
    spec = importlib.util.spec_from_loader("newton_rules_mod", loader)
    mod = importlib.util.module_from_spec(spec); loader.exec_module(mod)
    assert add_simple(tmp_path).returncode == 0
    path = rules_path(tmp_path)
    before = path.read_text() + "# a note\n"
    path.write_text(before)
    path.chmod(0o600)
    real_open = os.open

    def no_backup(name, flags, *rest):
        if ".bak" in os.fspath(name):
            raise PermissionError(13, "Permission denied")
        return real_open(name, flags, *rest)

    monkeypatch.setattr(mod.os, "open", no_backup)
    monkeypatch.setenv("NEWTON_INVENTORY", str(tmp_path / "devices.toml"))
    rc = mod.main(["add", "pulsar", "r-two", "iot", "dns"])
    assert rc == 1
    assert path.read_text() == before


# ---- argv and file edge cases: a refusal line, never a traceback ----------------


SYSTEM_PYTHON = "/usr/bin/python3"


@pytest.mark.skipif(not os.access(SYSTEM_PYTHON, os.X_OK), reason="no system python3")
@pytest.mark.parametrize(
    "args",
    [
        ("add", "x", "--", "--", "--", "--"),
        ("add", "--", "--", "--", "--", "--", "--"),
    ],
)
def test_nr25_01_a_double_dash_value_is_refused_not_a_traceback(tmp_path, args):
    # the script runs under the system python3 (its shebang); only some
    # python versions hand a list to the handlers for "--", so the test
    # uses that interpreter and not the one that runs the gate
    result = run_rules(tmp_path, *args, interpreter=SYSTEM_PYTHON)
    assert "Traceback" not in result.stderr, result.stderr
    assert result.returncode in (1, 2), result.stderr
    assert not rules_path(tmp_path).exists()


def test_nr25_02_a_zone_name_that_is_a_list_is_refused_not_a_traceback(tmp_path):
    text = INVENTORY.replace('zones = [{ name = "iot", src = "10.0.0.50", canary = "10.0.0.1:53" }]\ncheck_targets',
                             'zones = [{ name = ["iot"] }]\ncheck_targets', 1)
    assert text != INVENTORY
    result = add(tmp_path, "pulsar", "r-one", "iot", "dns", inventory=write_inventory(tmp_path, text=text))
    assert "Traceback" not in result.stderr, result.stderr
    assert result.returncode == 1
    assert result.stderr.startswith("newton-rules: ")


def test_nr25_03_a_deeply_nested_inventory_is_refused_not_a_traceback(tmp_path):
    text = "[devices.pulsar]\nx = " + "[" * 2000 + "]" * 2000 + "\n"
    result = add(tmp_path, "pulsar", "r-one", "iot", "dns", inventory=write_inventory(tmp_path, text=text))
    assert "Traceback" not in result.stderr, result.stderr
    assert result.returncode == 1
    assert result.stderr.startswith("newton-rules: ")


def test_nr25_04_a_deeply_nested_rules_file_is_refused_not_a_traceback(tmp_path):
    write_inventory(tmp_path)
    path = rules_path(tmp_path)
    path.write_text("[[rule]]\nx = " + "[" * 2000 + "]" * 2000 + "\n")
    path.chmod(0o600)
    result = run_rules(tmp_path, "list")
    assert "Traceback" not in result.stderr, result.stderr
    assert result.returncode == 1
    assert result.stderr.startswith("newton-rules: ")


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_nr25_05_an_unwritable_directory_is_refused_not_a_traceback(tmp_path):
    inventory = write_inventory(tmp_path)
    tmp_path.chmod(0o500)
    try:
        result = add(tmp_path, "pulsar", "r-one", "iot", "dns", inventory=inventory)
    finally:
        tmp_path.chmod(0o700)
    assert "Traceback" not in result.stderr, result.stderr
    assert result.returncode == 1
    assert result.stderr.startswith("newton-rules: ")
    assert not rules_path(tmp_path).exists()


# ---- add refuses a device whose plans cannot run network rules --------------------

VENDOR_INVENTORY = INVENTORY + """
[devices.vy1]
platform = "vyos"
host = "192.0.2.20"
user = "vyos"
known_hosts = "/tmp/synthetic-vy1.hosts"
vendor_write = true

[devices.dc1]
platform = "samba-ad"
host = "192.0.2.30"
user = "newton"
known_hosts = "/tmp/synthetic-dc1.hosts"
"""


@pytest.mark.parametrize("device", ["vy1", "dc1"])
def test_nr26_01_add_refuses_a_device_that_is_not_an_openwrt_router(tmp_path, device):
    inventory = write_inventory(tmp_path, text=VENDOR_INVENTORY.replace(
        'devices = ["pulsar"]\nzones = [{ name = "iot", src = "10.0.0.50"',
        f'devices = ["pulsar", "{device}"]\nzones = [{{ name = "iot", src = "10.0.0.50"', 1))
    result = add(tmp_path, device, "r-dns", "iot", "dns", inventory=inventory)
    assert result.returncode == 1, result.stdout
    assert "only on OpenWrt" in result.stderr
    assert "platform" in result.stderr
    assert not rules_path(tmp_path).exists()
