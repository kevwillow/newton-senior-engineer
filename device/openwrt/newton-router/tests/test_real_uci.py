"""The staged list against OpenWrt's real `uci` (build-uci.sh builds it).

`uci changes` prints a rename and a reorder like a plain setting; only the
files in the session's folder say "@" and "^". Every batch here is staged by
the real `uci` and read back through the real helper, the router's seal and
the host's parser.
"""
import hashlib
import os
import random
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from newton_mcp import network_replay, policy

from conftest import SID

REAL = Path(os.environ.get("NEWTON_UCI")
            or Path.home() / ".local/opt/uci-74f6277a/uci")
pytestmark = pytest.mark.skipif(
    not os.access(REAL, os.X_OK),
    reason="no real uci: build it with device/openwrt/newton-router/tests/build-uci.sh "
           "(or set NEWTON_UCI)",
)

CONFIGS = {
    "dhcp": "config host 'h1'\n\toption ip '192.0.2.5'\n\toption name 'one'\n\n"
            "config host 'h2'\n\toption ip '192.0.2.6'\n",
    "firewall": "config zone 'z1'\n\toption name 'lan'\n\toption input 'ACCEPT'\n\n"
                "config rule 'f1'\n\toption name 'r'\n\toption target 'DROP'\n",
    # the route is not first, so a move to the top is a change
    "network": "config interface 'lan'\n\toption proto 'static'\n\tlist dns '192.0.2.9'\n\n"
               "config route 'r1'\n\toption target '198.51.100.0/24'\n\toption interface 'lan'\n",
}

# the batch of the fault: what `uci changes` prints, and the file rpcd holds
FAULT_BATCH = [
    "set network.r1.note='10.0.0.0/8'",
    "rename network.r1.note=target",
    "rename network.r1=r2",
    "reorder network.r2=0",
    "set network.new=route",
    "add network route",
    "add_list network.lan.dns='192.0.2.1'",
    "del_list network.lan.dns='192.0.2.9'",
]


class Real:
    """The router harness with the real `uci` in place of the fake."""

    def __init__(self, router):
        self.router = router
        uci = router.root / "bin/uci"
        uci.unlink()
        router.write("bin/uci", "#!/usr/bin/busybox sh\n"
                     # by name: its error lines start "uci:", as on the router
                     f'PATH={REAL.parent}:$PATH\nexec {REAL.name} -c "${{0%/bin/uci}}/etc/config" "$@"\n',
                     mode=0o755)
        for name, text in CONFIGS.items():
            router.write("etc/config/" + name, text)
        self.folder = router.root / "var/run/rpcd" / ("uci-" + "a" * 32)
        self.lock = router.root / "tmp/owrt-safe-apply.lock"
        router.write("control/sessions", SID + "\n")

    def uci(self, *args, stdin=None):
        return subprocess.run([str(REAL), "-c", str(self.router.root / "etc/config"),
                               "-P", str(self.folder), *args],
                              input=stdin, capture_output=True, timeout=20)

    def fresh(self):
        shutil.rmtree(self.folder, ignore_errors=True)
        self.folder.mkdir(parents=True)
        shutil.rmtree(self.lock, ignore_errors=True)
        (self.lock / f"{SID}.txn").mkdir(parents=True)
        for name, text in (("owner", "agent-one\n"), ("stage-up", "100\n"), ("boot", "boot-one\n")):
            (self.lock / f"{SID}.txn" / name).write_text(text)
        (self.lock / "sid").write_text(SID + "\n")
        (self.lock / f"{SID}.dir").write_text(f"/var/run/rpcd/{self.folder.name}\n")
        self.router.write("control/sessions", SID + "\n")

    def helper(self, verb, *args):
        env = dict(os.environ,
                   NEWTON_ROUTER_ROOT=str(self.router.root),
                   NEWTON_LOCK=str(self.lock),
                   NEWTON_RPCD_ROOT=str(self.router.root),
                   NEWTON_CONFIG_DIR=str(self.router.root / "etc/config"),
                   PATH=f"{self.router.root / 'bin'}:{os.environ['PATH']}")
        helper = self.router.root / "usr/libexec/newton/newton-safe-apply"
        return subprocess.run(["/usr/bin/busybox", "sh", str(helper), verb, *args],
                              env=env, capture_output=True, timeout=30)

    def diff(self):
        res = self.helper("diff", SID)
        assert (res.returncode, res.stderr) == (0, b""), res
        return res.stdout

    def seal(self):
        res = self.router.seal(SID, 90)
        assert (res.rc, res.err) == (0, ""), res
        return res

    def sealed_diff_sha(self):
        return (self.lock / f"{SID}.txn/diff").read_text().strip()


@pytest.fixture
def real(router):
    return Real(router)


def marked_renames(diff):
    """The renames and reorders the host's parser reads in a staged list."""
    changes = [policy.parse_diff_line(line) for line in diff.splitlines()]
    return [c.op + c.line for c in changes if c is not None and c.parsed and c.op in ("@", "^")]


def test_the_batch_of_the_fault(real):
    real.fresh()
    for line in FAULT_BATCH:
        verb, rest = line.split(" ", 1)
        args = rest.split(" ") if verb == "add" else [rest.replace("'", "")]
        res = real.uci(verb, *args)
        assert res.returncode == 0, (line, res.stderr)
    assert real.uci("delete", "network.r2.target").returncode == 0
    plain = real.uci("changes").stdout.decode()
    new = plain.split("network.cfg")[1].split("=")[0]
    want = [
        "network.r1.note='10.0.0.0/8'",
        "@network.r1.note='target'",
        "@network.r1='r2'",
        "^network.r2='0'",
        "network.new='route'",
        f"network.cfg{new}='route'",
        "network.lan.dns+='192.0.2.1'",
        "network.lan.dns-='192.0.2.9'",
        "-network.r2.target",
    ]
    got = real.diff().decode()
    assert got == "".join(line + "\n" for line in want)
    assert got.replace("@", "").replace("^", "") == plain
    real.seal()
    assert real.sealed_diff_sha() == hashlib.sha256(got.encode()).hexdigest()
    assert marked_renames(got) == ["@network.r1.note='target'", "@network.r1='r2'",
                                   "^network.r2='0'"]
    assert real.helper("named", SID).returncode == 0


LAB = SimpleNamespace(profile="lab", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",))
RETARGET = ["set network.r1.note=192.168.1.0/24", "rename network.r1.note=target"]


def test_a_renamed_target_is_judged_as_one(real):
    """The approval rules see the rename (they missed it)."""
    real.fresh()
    for line in RETARGET:
        verb, rest = line.split(" ", 1)
        assert real.uci(verb, rest).returncode == 0
    diff = real.diff().decode()
    assert diff.splitlines()[1] == "@network.r1.note='target'"
    verdict = policy.classify(LAB, "\n".join(RETARGET), diff)
    assert verdict["requires_approval"] is True, verdict
    seal = real.seal()
    assert "approval required" in seal.out.splitlines()


VALUES = ["x", "10.0.0.0/8", "a b", "it's", "a\nb", "a\n@x", "@at", "^up", "-d", "q\"q", "b\\",
          "\\'", "''", "a=b", "é", ""]
NAMES = ["n1", "n2", "target", "ip", "name", "input"]


def quoted(value):
    return "'" + value.replace("'", "'\\''") + "'"


def random_batch(real, rng):
    """Stage random ops one by one; return the list `uci changes` should be, marked."""
    sections = {"dhcp": ["h1", "h2"], "firewall": ["z1", "f1"], "network": ["r1", "lan"]}
    records = {name: [] for name in sections}
    size = 0
    for _ in range(rng.randint(1, 8)):
        config = rng.choice(sorted(sections))
        section = rng.choice(sections[config])
        option = rng.choice(NAMES + ["dns", "proto"])
        name, value = rng.choice(NAMES), rng.choice(VALUES)
        place = str(rng.randint(0, 3))
        dotted = f"{config}.{section}.{option}"
        verb = rng.choice(["set", "set", "rename", "rename-section", "reorder", "add",
                           "add_list", "del_list", "delete"])
        if verb == "set":
            args = ["set", f"{dotted}={value}"]
            # uci stages an empty value as a delete
            record = f"{dotted}={quoted(value)}" if value else f"-{dotted}"
        elif verb == "rename":
            args, record = ["rename", f"{dotted}={name}"], f"@{dotted}={quoted(name)}"
        elif verb == "rename-section":
            new = f"s{rng.randint(0, 99)}"
            args, record = ["rename", f"{config}.{section}={new}"], f"@{config}.{section}={quoted(new)}"
        elif verb == "reorder":
            args = ["reorder", f"{config}.{section}={place}"]
            record = f"^{config}.{section}={quoted(place)}"
        elif verb == "add":
            args, record = ["add", config, "thing"], None
        elif verb in ("add_list", "del_list"):
            args = [verb, f"{dotted}={value}"]
            record = f"{dotted}{'+' if verb == 'add_list' else '-'}={quoted(value)}"
        else:
            args, record = ["delete", dotted], f"-{dotted}"
        res = real.uci(*args)
        now = sum(f.stat().st_size for f in real.folder.iterdir())
        if res.returncode != 0 or now == size:
            continue  # uci refused it, or it staged nothing
        size = now
        if verb == "add":
            new = res.stdout.decode().strip()
            record = f"{config}.{new}='thing'"
            sections[config].append(new)
        elif verb == "rename-section":
            sections[config][sections[config].index(section)] = new
        records[config].append(record)
    return "".join(r + "\n" for config in sorted(records) for r in records[config])


@pytest.mark.parametrize("chunk", range(10))
def test_random_batches(real, chunk):
    """500 batches: the helper, the seal and the host read the renames that went in."""
    rng = random.Random(1223 + chunk)
    for number in range(50):
        real.fresh()
        want = random_batch(real, rng)
        got = real.diff()
        assert got == want.encode(), (chunk, number)
        if not want:
            continue
        real.seal()
        assert real.sealed_diff_sha() == hashlib.sha256(want.encode()).hexdigest()
        renames = marked_renames(want)
        assert marked_renames(got.decode()) == renames
        if not renames:
            # without a rename or a reorder: the same bytes, so the same hash, as before
            assert got == real.uci("changes").stdout, (chunk, number)


def test_a_list_delete_by_index_is_an_ordinary_change(real):
    real.fresh()
    assert real.uci("delete", "network.lan.dns=0").returncode == 0
    assert (real.folder / "network").read_text() == "-network.lan.dns='0'\n"
    assert real.diff() == real.uci("changes").stdout == b"-network.lan.dns\n"
    real.seal()


# ---- the replay next to what uci commits -------------------------------------


def commit_as_rpcd(real):
    """rpcd's apply: the session's file goes to the save folder, then a plain commit."""
    save = real.router.root / "save"
    shutil.rmtree(save, ignore_errors=True)
    shutil.copytree(real.folder, save)
    subprocess.run([str(REAL), "-c", str(real.router.root / "etc/config"), "-t", str(save),
                    "commit", "network"], check=True, timeout=20)


def shown(real):
    return network_replay.parse_show(subprocess.run(
        [str(REAL), "-c", str(real.router.root / "etc/config"), "show", "network"],
        capture_output=True, text=True, check=True, timeout=20).stdout)


def comparable(sections):
    """The kept options of every section; an id and an @type[n] name are one unnamed section."""
    return sorted(
        ("" if name is None or name.startswith(("@", "cfg")) else name, state.type,
         sorted((k, v if isinstance(v, list) else [v]) for k, v in state.options.items()))
        for name, state in sections)


def replayed(committed, diff):
    """The network config as the replay leaves it (raises ReplayError)."""
    run = network_replay._Replay(committed, lambda name: None, False)
    for change in network_replay.network_changes(diff):
        run.run(change)
    return [(item.name, item.now) for item in run.items if item.now is not None]


def stage(real, lines):
    real.fresh()
    for line in lines:
        verb, rest = line.split(" ", 1)
        res = real.uci(verb, rest)
        assert res.returncode == 0, (line, res.stderr)
    return real.diff().decode()


ONTO_HELD = [
    pytest.param(["set network.r1.netmask=0.0.0.0/0", "rename network.r1.netmask=target",
                  "delete network.r1.target"], "r1", "0.0.0.0/0", id="then-the-first-copy-deleted"),
    pytest.param(["set network.r2=route", "set network.r2.interface=lan",
                  "set network.r2.gateway=192.168.1.2", "set network.r2.netmask=203.0.113.0/24",
                  "set network.r2.target=0.0.0.0/0", "rename network.r2.netmask=target"],
                 "r2", "0.0.0.0/0", id="over-the-target-of-a-new-route"),
]


@pytest.mark.parametrize("lines, section, target", ONTO_HELD)
def test_a_rename_onto_a_held_option_is_not_followed(real, lines, section, target):
    """uci commits a target the lines do not show in its place: the replay refuses."""
    committed = (real.fresh(), shown(real))[1]
    diff = stage(real, lines)
    commit_as_rpcd(real)
    assert dict(shown(real))[section].options["target"] == target
    with pytest.raises(network_replay.ReplayError):
        replayed(committed, diff)


def test_a_rename_to_its_own_name_changes_nothing(real):
    committed = (real.fresh(), shown(real))[1]
    diff = stage(real, ["rename network.r1.target=target"])
    commit_as_rpcd(real)
    assert comparable(replayed(committed, diff)) == comparable(shown(real)) == comparable(committed)


KEPT_NAMES = ["target", "netmask", "ipaddr", "disabled", "proto"]
PLAIN = ["0", "1", "10.0.0.0/8", "0.0.0.0/0", "192.0.2.7", "static"]


def random_network_line(rng, sections):
    section = rng.choice(sections)
    dotted = f"network.{section}.{rng.choice(KEPT_NAMES + ['note', 'dns'])}"
    verb = rng.choice(["set", "set", "rename", "rename", "rename", "delete", "add_list",
                       "rename-section", "reorder"])
    if verb == "rename":
        return f"rename {dotted}={rng.choice(KEPT_NAMES + ['note'])}"
    if verb == "delete":
        return f"delete {dotted}"
    if verb == "rename-section":
        return f"rename network.{section}=s{rng.randint(0, 9)}"
    if verb == "reorder":
        return f"reorder network.{section}={rng.randint(0, 2)}"
    return f"{verb} {dotted}={rng.choice(PLAIN)}"


def test_random_batches_replayed_equal_what_uci_commits(real):
    """The replay ends where uci ends, or it refuses."""
    rng = random.Random(1223)
    followed = refused = 0
    for number in range(400):
        real.router.write("etc/config/network", CONFIGS["network"])
        real.fresh()
        committed = shown(real)
        sections, lines = ["r1", "lan"], []
        for _ in range(rng.randint(1, 6)):
            line = random_network_line(rng, sections)
            verb, rest = line.split(" ", 1)
            if real.uci(verb, rest).returncode != 0:
                continue
            lines.append(line)
            if verb == "rename" and rest.split("=")[0].count(".") == 1:
                old, new = rest.split("=")
                sections[sections.index(old.split(".")[1])] = new
        diff = real.diff().decode()
        try:
            got = replayed(committed, diff)
        except network_replay.ReplayError:
            refused += 1
            continue
        commit_as_rpcd(real)
        followed += 1
        assert comparable(got) == comparable(shown(real)), (number, lines, diff)
    assert followed > 100 and refused > 0, (followed, refused)
