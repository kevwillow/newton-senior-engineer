import os
import shlex
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parents[2] / "scripts" / "owrt-safe-apply.sh"
SID = "0123456789abcdef0123456789abcdef"


class HelperLab:
    """Runs the real helper under `busybox sh` with shell-function fakes:
    `ubus` (logs every call, always succeeds), `date +%s` (prints a fake
    epoch from the environment), NEWTON_LOCK and NEWTON_UPTIME_FILE in
    tmp_path (CH-10: wall-clock steps must not move the deadline)."""

    def __init__(self, tmp_path):
        self.lock = tmp_path / "lock"
        self.lock.mkdir()
        self.uptime = tmp_path / "uptime"
        self.calls = tmp_path / "ubus.log"
        self.calls.write_text("")
        self.set_uptime(500.37)
        self.epoch = 1_700_000_000

    def set_uptime(self, up):
        self.uptime.write_text(f"{up} 480.00\n")

    def applied_file(self):
        return self.lock / f"{SID}.applied"

    def ubus_calls(self):
        return self.calls.read_text().splitlines()

    def run(self, *cmd, uptime_file=None, session_gone=False, prelude=""):
        shell = textwrap.dedent(
            f"""\
            ubus() {{
                printf '%s\\n' "$*" >> {shlex.quote(str(self.calls))}
                if [ -n "${{FAKE_SESSION_GONE:-}}" ] && [ "$2" = session ] && [ "$3" = list ]; then
                    return 4
                fi
                return 0
            }}
            uci() {{ return 1; }}
            date() {{
                if [ "${{1:-}}" = "+%s" ]; then
                    printf '%s\\n' "$FAKE_EPOCH"
                else
                    command date "$@"
                fi
            }}
            umask 022
            {{prelude}}
            set -- {shlex.join(cmd)}
            . {shlex.quote(str(HELPER))}
            """
        ).replace("{prelude}", prelude)
        busybox = shutil.which("busybox")
        assert busybox is not None
        env = os.environ.copy()
        env["NEWTON_LOCK"] = str(self.lock)
        env["NEWTON_UPTIME_FILE"] = str(uptime_file or self.uptime)
        env["FAKE_EPOCH"] = str(self.epoch)
        if session_gone:
            env["FAKE_SESSION_GONE"] = "1"
        return subprocess.run(
            [busybox, "sh", "-c", shell],
            env=env,
            text=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )


@pytest.fixture
def lab(tmp_path):
    return HelperLab(tmp_path)


def test_apply_writes_uptime_deadline(lab):
    """(a) `apply SID 90` with uptime 500.37 writes exactly "up 590\\n"
    and calls `ubus call uci apply` once."""
    res = lab.run("apply", SID, "90")

    assert res.returncode == 0
    assert "APPLIED with rollback" in res.stdout
    assert lab.applied_file().read_text() == "up 590\n"
    assert [c for c in lab.ubus_calls() if "uci apply" in c] == [
        f"call uci apply {{\"rollback\":true,\"timeout\":90,\"ubus_rpc_session\":\"{SID}\"}}"
    ]


def apply_quietly(lab):
    res = lab.run("apply", SID, "90")
    assert res.returncode == 0


def test_forward_wall_clock_step_confirm_still_works(lab):
    """(b) NTP steps the wall clock +2000 s inside the window while uptime
    moves only +10 s: status stays applied-pending-confirm and confirm
    still CONFIRMs (rpcd is the authority, uptime is the ruler)."""
    apply_quietly(lab)
    lab.epoch += 2000
    lab.set_uptime(510.37)

    status = lab.run("status", SID)
    assert status.returncode == 0
    assert status.stdout == "applied-pending-confirm\n"

    confirm = lab.run("confirm", SID)
    assert confirm.returncode == 0
    assert "CONFIRMED" in confirm.stdout
    assert any("uci confirm" in c for c in lab.ubus_calls())


def test_forward_wall_clock_step_abort_rolls_back(lab):
    """(c) same step: abort calls `uci rollback` and prints ROLLED BACK,
    not "already happened"."""
    apply_quietly(lab)
    lab.epoch += 2000
    lab.set_uptime(510.37)

    abort = lab.run("abort", SID)
    assert abort.returncode == 0
    assert "ROLLED BACK" in abort.stdout
    assert "already happened" not in abort.stdout
    assert any("uci rollback" in c for c in lab.ubus_calls())


def test_uptime_past_deadline(lab):
    """(d) uptime past deadline + 5 with the wall clock unchanged:
    status rolled-back; confirm refuses with no uci confirm call; abort
    reports the automatic rollback with no uci rollback call."""
    apply_quietly(lab)
    lab.set_uptime(596.37)

    status = lab.run("status", SID)
    assert status.stdout == "rolled-back\n"

    confirm = lab.run("confirm", SID)
    assert confirm.returncode == 1
    assert "rollback deadline passed" in confirm.stdout + confirm.stderr
    assert not any("uci confirm" in c for c in lab.ubus_calls())

    # fresh session for the abort half (confirm above dropped the state)
    lab.set_uptime(500.37)
    apply_quietly(lab)
    lab.set_uptime(596.37)
    abort = lab.run("abort", SID)
    assert abort.returncode == 0
    assert "automatic rollback already happened" in abort.stdout
    assert not any("uci rollback" in c for c in lab.ubus_calls())


def test_backward_wall_clock_step_uptime_decides(lab):
    """(e) wall clock jumps back 2000 s but uptime is past deadline + 5:
    still rolled-back (uptime decides, CH-10)."""
    apply_quietly(lab)
    lab.epoch -= 2000
    lab.set_uptime(600.00)

    status = lab.run("status", SID)
    assert status.stdout == "rolled-back\n"


@pytest.mark.parametrize(
    ("epoch_offset", "expected"),
    [(100, "rolled-back\n"), (0, "applied-pending-confirm\n")],
)
def test_old_epoch_format_still_judged_by_wall_clock(lab, epoch_offset, expected):
    """(f) a bare epoch (older router program) keeps the wall-clock
    judgement: past the fake window -> rolled-back, inside it -> pending."""
    apply_quietly(lab)
    written = 1_700_000_000
    lab.applied_file().write_text(f"{written}\n")
    lab.epoch = written + epoch_offset

    status = lab.run("status", SID)
    assert status.stdout == expected


def test_garbage_deadline_file_defers_to_rpcd(lab):
    """(g) garbage in the deadline file: not expired, so status says
    applied-pending-confirm and confirm asks rpcd (`uci confirm` called)."""
    apply_quietly(lab)
    lab.applied_file().write_text("garbage\n")

    status = lab.run("status", SID)
    assert status.stdout == "applied-pending-confirm\n"

    confirm = lab.run("confirm", SID)
    assert confirm.returncode == 0
    assert "CONFIRMED" in confirm.stdout
    assert any("uci confirm" in c for c in lab.ubus_calls())


def test_unreadable_uptime_apply_refused(lab, tmp_path):
    """(h) uptime unreadable: apply dies with "cannot read uptime" and
    never calls `uci apply`."""
    res = lab.run("apply", SID, "90", uptime_file=tmp_path / "no-such-uptime")

    assert res.returncode == 1
    assert "cannot read uptime" in res.stdout + res.stderr
    assert not any("uci apply" in c for c in lab.ubus_calls())


@pytest.mark.parametrize("was_applied", [True, False])
def test_abort_of_a_gone_session_says_the_outcome_is_not_known(lab, was_applied):
    """(i) rpcd restarted or the router rebooted: the session is gone. The
    abort rolled nothing back, so it never says ABORTED, says the outcome
    is not known from here and how to check, and exits non-zero."""
    if was_applied:
        apply_quietly(lab)
    abort = lab.run("abort", SID, session_gone=True)

    out = abort.stdout + abort.stderr
    assert abort.returncode != 0
    assert "ABORTED" not in out
    assert f"session {SID} is gone" in out
    assert "not known from here" in out
    assert "uci show" in out
    assert not any("uci rollback" in c for c in lab.ubus_calls())
    if was_applied:
        assert "an apply of this session was recorded" in out


def test_apply_whose_deadline_record_cannot_be_written_rolls_back_and_fails(lab):
    """The deadline file is the helper's only record of the apply: when it
    cannot be written, status would say staged and abort would not roll back
    an applied change, so the helper rolls the change back at once and fails
    instead of printing APPLIED."""
    lab.lock.chmod(0o500)
    try:
        res = lab.run("apply", SID, "90")
    finally:
        lab.lock.chmod(0o700)

    assert res.returncode == 1, res.stdout
    assert "APPLIED" not in res.stdout
    assert "cannot record the apply deadline" in res.stderr
    assert "rolled the change back" in res.stderr
    calls = lab.ubus_calls()
    apply_at = next(i for i, c in enumerate(calls) if "uci apply" in c)
    assert any("uci rollback" in c for c in calls[apply_at:]), calls


# --- the transaction lock (blind review B6 and B22, 2026-12-12) ---------------
#
# /tmp is shared with every user of the router, and the helper may run
# without newton-router (which sets umask 077 and holds the program lock):
# the lock it finds there is checked before anything in it is trusted.


def test_the_deadline_record_is_private_whatever_the_callers_umask(lab):
    """The helper sets umask 077 itself: the files it keeps in the lock
    (the session id, the deadline) are never readable by another user."""
    apply_quietly(lab)
    assert lab.applied_file().stat().st_mode & 0o077 == 0


def test_a_lock_that_is_a_symlink_is_refused_and_never_followed(lab, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "sid").write_text(SID + "\n")
    lab.lock.rmdir()
    lab.lock.symlink_to(target)

    res = lab.run("stage")

    assert res.returncode == 1
    assert "not a directory this user owns" in res.stderr
    assert lab.lock.is_symlink()
    assert (target / "sid").read_text() == SID + "\n"
    assert lab.ubus_calls() == []


def test_a_lock_that_is_a_file_is_refused(lab):
    lab.lock.rmdir()
    lab.lock.write_text("x")

    res = lab.run("stage")

    assert res.returncode == 1
    assert "not a directory this user owns" in res.stderr
    assert lab.lock.read_text() == "x"


# BusyBox flock, the router's, takes only -s -x -u -n: no -w.  This fake
# logs each call and fails -n while the "held" count is above zero.
BUSYBOX_FLOCK = """
flock() {
    printf '%s\\n' "$*" >> "$FLOCK_LOG"
    case "$1" in -s|-x|-u|-n) ;; *) echo "flock: unrecognized option '$1'" >&2; return 1 ;; esac
    held=$(cat "$FLOCK_HELD")
    if [ "$held" -gt 0 ]; then echo $((held - 1)) > "$FLOCK_HELD"; return 1; fi
    return 0
}
"""


def run_with_busybox_flock(lab, tmp_path, held):
    log = tmp_path / "flock.log"
    log.write_text("")
    count = tmp_path / "flock.held"
    count.write_text(f"{held}\n")
    prelude = f"FLOCK_LOG={shlex.quote(str(log))}; FLOCK_HELD={shlex.quote(str(count))}\n" + BUSYBOX_FLOCK
    return lab.run("stage", prelude=prelude), log.read_text().splitlines()


def test_stage_takes_the_lock_with_busybox_flock(lab, tmp_path):
    """The router's flock has no -w: stage takes the lock with -n."""
    res, calls = run_with_busybox_flock(lab, tmp_path, held=0)

    assert "could not take transaction lock" not in res.stderr
    assert calls == ["-n 9"]


def test_stage_waits_for_a_held_lock(lab, tmp_path):
    """A lock another stage holds is tried again once a second."""
    res, calls = run_with_busybox_flock(lab, tmp_path, held=2)

    assert "could not take transaction lock" not in res.stderr
    assert calls == ["-n 9"] * 3


def test_a_lock_file_that_is_a_symlink_is_refused(lab, tmp_path):
    target = tmp_path / "elsewhere"
    flock_path = Path(str(lab.lock) + ".flock")
    flock_path.symlink_to(target)

    res, calls = run_with_busybox_flock(lab, tmp_path, held=0)

    assert res.returncode == 1
    assert "is a symlink" in res.stderr
    assert not target.exists()
    assert calls == []


@pytest.mark.parametrize(
    "planted",
    ['../../etc/config/network', 'x","ubus_rpc_session":"' + SID, SID[:31], SID.upper()],
)
def test_a_session_id_in_the_lock_that_is_not_32_hex_is_never_used(lab, planted):
    """A stale lock's session id goes into a ubus JSON string and into
    paths: one that is not 32 lower-case hex digits is ignored."""
    (lab.lock / "sid").write_text(planted + "\n")

    lab.run("stage")

    assert not any(planted in call for call in lab.ubus_calls())


def test_a_stale_lock_with_a_good_session_id_is_still_dropped(lab):
    (lab.lock / "sid").write_text(SID + "\n")

    lab.run("stage", session_gone=True)

    assert f'call session destroy {{"ubus_rpc_session":"{SID}"}}' in lab.ubus_calls()


def test_the_installed_helper_ignores_every_test_path():
    """At its installed path the helper drops every NEWTON_* test path,
    not only NEWTON_RPCD_ROOT (blind review B7)."""
    text = HELPER.read_text()
    block = text.split('if [ "$0" = /usr/libexec/newton/newton-safe-apply ]; then', 1)[1].split("fi", 1)[0]
    for name in ("NEWTON_RPCD_ROOT", "NEWTON_LOCK", "NEWTON_UPTIME_FILE", "NEWTON_CONFIG_DIR", "NEWTON_FIREWALL_INIT"):
        assert name in block
