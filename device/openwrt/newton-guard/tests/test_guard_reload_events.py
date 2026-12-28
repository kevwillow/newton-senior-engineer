"""A guard restore outside boot tells procd about every config it put back.

`reload_config` sends events only for configs that differ from the md5 list
of its own last run. rpcd's apply never updates that list, so after a lost
rpcd rollback the restored files match it and it sends nothing: the files
are back and the undone change keeps running. The guard sends the events
itself.
"""

import contextlib
import fcntl
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from conftest import BUSYBOX, GUARD, arm, run_guard, snapshot


def events(root):
    path = root / "control/ubus.calls"
    out = []
    for line in path.read_text().splitlines() if path.exists() else []:
        prefix = "-t 5 call service event "  # bounded: the guard holds its lock
        assert line.startswith(prefix), line
        body = json.loads(line[len(prefix):])
        assert body["type"] == "config.change"
        out.append(body["data"]["package"])
    return out


def changed(root):
    """The list's lines. Each is written with a newline before it; readers skip the empty ones."""
    path = root / "etc/newton/restore_changed"
    text = path.read_text() if path.exists() else ""
    return "".join(line for line in text.splitlines(keepends=True) if line != "\n")


def two_names(root):
    return sorted(p.name for p in (root / "etc/config").iterdir())[:2]


def test_every_restored_config_gets_one_event(router):
    first, second = two_names(router)
    arm(router)
    for name in (first, second):
        (router / "etc/config" / name).write_text("config changed\n")
    (router / "etc/config/added").write_text("config added\n")
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    assert sorted(events(router)) == sorted([first, second, "added"])
    assert sorted(changed(router).splitlines(keepends=True)) == sorted(
        f"txn-0001 {n}\n" for n in (first, second, "added"))


def test_a_restore_that_changed_nothing_sends_no_event(router):
    """rpcd rolled back first: its own events did the work."""
    arm(router)
    assert run_guard(router, "restore", "abort").returncode == 0
    assert events(router) == []
    assert changed(router) == ""


def test_a_failed_event_reports_unreloaded(router):
    name = two_names(router)[0]
    arm(router)
    (router / "etc/config" / name).write_text("config changed\n")
    (router / "control/ubus-fails").touch()
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"


def test_a_boot_restore_sends_no_event(router):
    """At boot no service runs yet; each one starts from the restored files."""
    name = two_names(router)[0]
    arm(router)
    (router / "etc/config" / name).write_text("config changed\n")
    assert "restored txn-0001 boot" in run_guard(router, "boot").stdout
    assert events(router) == []


def test_a_killed_restore_still_sends_the_event_on_the_retry(tmp_path, router):
    """The first try put the file back and died; the retry finds nothing to
    copy and must still tell the service."""
    import shutil

    name = two_names(router)[0]
    before = snapshot(router)
    arm(router)
    (router / "etc/config" / name).write_text("config changed\n")
    (router / "proc/uptime").write_text("9999.00 1.00\n")
    killed = 0
    for point in range(1, 60):
        root = tmp_path / f"copy-{point}"
        shutil.copytree(router, root, symlinks=True)
        if run_guard(root, "tick", crash=point).returncode != -9:
            break
        killed += 1
        pending = (root / "etc/newton/pending").exists()
        assert run_guard(root, "tick").returncode == 0
        assert snapshot(root) == before
        assert name in events(root), (point, pending)
    assert killed > 5


def test_a_new_arm_and_a_quiet_boot_clear_the_list(router):
    name = two_names(router)[0]
    for clear in (lambda: arm(router, "txn-0009"), lambda: run_guard(router, "boot")):
        arm(router, "txn-0001") if not (router / "etc/newton/lkg/txn-0001").exists() else arm(router, "txn-0002")
        (router / "etc/config" / name).write_text("config changed\n")
        run_guard(router, "restore", "abort")
        assert changed(router)
        clear()
        assert changed(router) == ""
        run_guard(router, "restore", "abort")


def test_a_list_that_cannot_be_written_never_stops_the_restore(router):
    """Putting the file back comes first; the event is still sent. The
    status reads the list, so without it nothing may claim "restored"."""
    name = two_names(router)[0]
    before = snapshot(router)
    arm(router)
    (router / "etc/config" / name).write_text("config changed\n")
    (router / "etc/newton/restore_changed").mkdir()
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert snapshot(router) == before
    assert events(router) == [name]


def change_twelve(root):
    """Arm with 12 configs, then change every one of them."""
    cfg = root / "etc/config"
    for index in range(12 - len(list(cfg.iterdir()))):
        (cfg / f"extra{index}").write_text("config extra\n")
    before = snapshot(root)
    assert len(before) == 12
    arm(root)
    for name in before:
        (cfg / name).write_text("config changed\n")
    return before


def reloads(root):
    path = root / "control/reload.calls"
    return path.read_text().splitlines() if path.exists() else []


def assert_lock_free(root):
    """No leftover child of the guard may keep its lock."""
    with open(root / "etc/newton/guard.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_a_hanging_ubus_is_asked_twice(router):
    """Without the bound and the stop, 12 configs hold the lock for a minute."""
    before = change_twelve(router)
    (router / "control/ubus-hangs").touch()
    started = time.monotonic()
    result = run_guard(router, "restore", "abort")
    assert time.monotonic() - started < 15
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert_lock_free(router)
    assert len(events(router)) == 2
    assert events(router)[0] == events(router)[1]
    assert reloads(router) == []
    assert snapshot(router) == before


# A router's ash runs sleep as a program; this BusyBox has it built in. A child
# that forks one keeps every descriptor it did not close.
FORKING_SLEEP = 'sleep() { /usr/bin/sleep "$@"; }; . "$0"'
# newton-router holds its step lock on fd 8 while it runs the guard. The exec
# makes the guard the process the test started.
AS_ROUTER = 'exec 8>>"$1"; flock 8; shift; exec "$@"'


def as_router(root):
    """Argv and env of `restore abort` run the way newton-router runs it."""
    return ([BUSYBOX, "sh", "-c", AS_ROUTER, "_", str(root / "router.lock"),
             BUSYBOX, "sh", "-c", FORKING_SLEEP, str(GUARD), "restore", "abort"],
            {**os.environ, "NEWTON_GUARD_ROOT": str(root)})


def assert_both_locks_free(root):
    assert_lock_free(root)
    with open(root / "router.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)


def change_one(root):
    name = two_names(root)[0]
    arm(root)
    (root / "etc/config" / name).write_text("config changed\n")


def guard_processes(group):
    """Processes of the group that still run the guard's shell."""
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if os.getpgid(int(proc.name)) == group and str(GUARD).encode() in (proc / "cmdline").read_bytes():
                found.append(int(proc.name))
        except (ProcessLookupError, FileNotFoundError):
            pass
    return found


def test_an_answered_call_leaves_no_lock_and_no_watchdog(router):
    change_one(router)
    argv, env = as_router(router)
    guard = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        assert guard.communicate(timeout=60)[0] == "restored txn-0001 abort\n"
        assert_both_locks_free(router)
        deadline = time.monotonic() + 2  # the watchdog's own sleep is 6 s
        while guard_processes(guard.pid):
            assert time.monotonic() < deadline, guard_processes(guard.pid)
            time.sleep(0.05)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(guard.pid, signal.SIGKILL)


def test_a_guard_killed_during_a_call_leaves_both_locks_free(router):
    """The call and its watchdog outlive the guard; the next command must not wait for them."""
    change_one(router)
    (router / "control/ubus-hangs").touch()
    argv, env = as_router(router)
    guard = subprocess.Popen(argv, env=env, stdout=subprocess.DEVNULL, start_new_session=True)
    try:
        deadline = time.monotonic() + 30
        while not (router / "control/ubus.calls").exists():
            assert time.monotonic() < deadline
            time.sleep(0.05)
        time.sleep(0.5)  # let the watchdog start
        guard.kill()  # the guard alone: the call and the watchdog live on
        guard.wait()
        assert guard_processes(guard.pid), "the watchdog should still be there"
        time.sleep(0.2)
        assert_both_locks_free(router)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(guard.pid, signal.SIGKILL)
        guard.wait()


def test_a_ubus_timeout_stops_the_events(router):
    before = change_twelve(router)
    (router / "control/ubus-times-out").touch()
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert len(events(router)) == 2
    assert reloads(router) == []
    assert snapshot(router) == before


def times_out(root, calls):
    (root / "control/ubus-times-out-calls").write_text(calls + "\n")


def test_one_timeout_is_tried_again_and_the_restore_goes_on(router):
    before = change_twelve(router)
    times_out(router, "1")
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    sent = events(router)
    assert sent[0] == sent[1]
    assert sorted(sent[1:]) == sorted(before)
    assert "network" in sent
    assert reloads(router) == ["reload"]


def test_a_killed_call_is_tried_again(router):
    before = change_twelve(router)
    (router / "control/ubus-hangs-once").touch()
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    assert len(events(router)) == 13
    assert sorted(set(events(router))) == sorted(before)
    assert reloads(router) == ["reload"]


def test_there_is_one_retry_in_a_whole_restore(router):
    before = change_twelve(router)
    times_out(router, "1 5")  # the first config, its good retry, two more, then no answer
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert len(events(router)) == 5
    assert len(set(events(router))) == 4
    assert reloads(router) == []
    assert snapshot(router) == before


def test_no_answer_stops_the_names_the_list_missed(router):
    before = change_twelve(router)
    (router / "etc/newton/restore_changed").mkdir()
    times_out(router, "1 2")
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert len(events(router)) == 2
    assert reloads(router) == []
    assert snapshot(router) == before


def test_a_list_that_opens_but_takes_no_write_is_unreloaded(router):
    """A full flash: the file opens, every write fails."""
    change_one(router)
    name = two_names(router)[0]
    (router / "etc/newton/restore_changed").symlink_to("/dev/full")
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert events(router) == [name]


def test_a_refused_event_does_not_stop_the_others(router):
    before = change_twelve(router)
    (router / "control/ubus-fails").touch()
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert sorted(events(router)) == sorted(before)
    assert reloads(router) == ["reload"]


# Every ubus status but 0 and 7 (timeout), and 255: ubus could not connect.
@pytest.mark.parametrize("code", [1, 2, 3, 4, 5, 6, 8, 9, 10, 255])
def test_no_refusal_code_stops_the_events(router, code):
    before = change_twelve(router)
    refused = sorted(before)[0]  # first in the list, so a stop shows
    (router / "control/ubus-refuses").write_text(f"{code} {refused}\n")
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert sorted(events(router)) == sorted(before)
    assert reloads(router) == ["reload"]
    assert snapshot(router) == before


def test_answered_events_leave_no_lock_behind(router):
    change_twelve(router)
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    assert_lock_free(router)
    assert reloads(router) == ["reload"]


def test_a_name_the_list_missed_is_written_again(router):
    """The first write fails, the list works again after the copy."""
    name = two_names(router)[0]
    arm(router)
    (router / "etc/config" / name).write_text("config changed\n")
    (router / "etc/newton/restore_changed").mkdir()
    (router / "control/cp-hook-once").write_text(
        '\nrmdir "$NEWTON_GUARD_ROOT/etc/newton/restore_changed"\n')
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    assert changed(router) == f"txn-0001 {name}\n"
    assert events(router) == [name]


def test_an_unwritable_list_never_says_restored_after_a_kill(tmp_path, router):
    """A retry may find nothing to copy and no list: it cannot know what to reload."""
    name = two_names(router)[0]
    before = snapshot(router)
    arm(router)
    (router / "etc/config" / name).write_text("config changed\n")
    (router / "etc/newton/restore_changed").mkdir()
    (router / "proc/uptime").write_text("9999.00 1.00\n")
    killed = 0
    for point in range(1, 60):
        root = tmp_path / f"copy-{point}"
        shutil.copytree(router, root, symlinks=True)
        if run_guard(root, "tick", crash=point).returncode != -9:
            break
        killed += 1
        assert run_guard(root, "tick").returncode == 0
        assert snapshot(root) == before, point
        status = run_guard(root, "status").stdout
        assert status.startswith("unreloaded txn-0001 "), (point, status)
    assert killed > 5


@pytest.mark.parametrize("cut", ["txn-00", "txn-0001", "txn-0001 ", "txn-0001 ne", "txn-0001 network"])
def test_a_cut_last_line_does_not_swallow_the_next_name(router, cut):
    before = snapshot(router)
    arm(router)
    (router / "etc/config/network").write_text("config changed\n")
    (router / "etc/newton/restore_changed").write_text(cut)  # no newline: a write that was cut
    result = run_guard(router, "restore", "abort")
    assert snapshot(router) == before
    assert result.stdout == "restored txn-0001 abort\n"
    assert 1 <= events(router).count("network") <= 2


def test_a_name_cut_just_before_its_newline_is_still_sent(router):
    """A retry with nothing to copy appends no line that would end this one."""
    arm(router)
    (router / "etc/newton/restore_changed").write_text("\ntxn-0001 network")
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    assert events(router) == ["network"]


def test_a_write_cut_in_this_restore_does_not_swallow_the_name(router):
    """The first write leaves part of its line and fails; the second one works."""
    arm(router)
    (router / "etc/config/network").write_text("config changed\n")
    (router / "etc/newton/restore_changed").mkdir()  # the first write fails
    # after the copy: the list is a file again, holding what the failed write left
    (router / "control/cp-hook-once").write_text(
        '\nf="$NEWTON_GUARD_ROOT/etc/newton/restore_changed"; rmdir "$f"; printf txn-00 > "$f"\n')
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "restored txn-0001 abort\n"
    assert "network" in events(router)


def test_the_one_retry_is_shared_by_both_loops(router):
    """One name only in memory, two in the list: the retry goes to the first silence."""
    arm(router)
    (router / "etc/config/network").write_text("config changed\n")
    listed = router / "etc/newton/restore_changed"
    listed.write_text("\ntxn-0001 dhcp\n\ntxn-0001 system\n")
    listed.chmod(0o400)  # read but not written: network stays in memory
    times_out(router, "1 3")  # network, its good retry, then dhcp
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n"
    assert events(router) == ["network", "network", "dhcp"]
    assert reloads(router) == []
