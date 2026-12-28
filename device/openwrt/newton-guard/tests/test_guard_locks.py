"""Only the undo timer and the boot restore wait forever for the state lock,
and a child that reload_config leaves behind keeps no lock. reload_config and
the ubus event calls close fd 8 and 9; other children of a restore inherit them."""

import contextlib
import fcntl
import os
import signal
import subprocess
import time

import pytest

from conftest import BUSYBOX, GUARD, arm, run_guard, snapshot


@contextlib.contextmanager
def lock_held(root):
    (root / "etc/newton").mkdir(parents=True, exist_ok=True)
    with open(root / "etc/newton/guard.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def is_free(path):
    return subprocess.run(["/usr/bin/flock", "-n", str(path), "true"]).returncode == 0


def files(root):
    """Every file the guard could change, with its bytes."""
    out = {}
    for top in ("etc/config", "etc/newton"):
        for path in sorted((root / top).rglob("*")):
            if path.is_file() and path.name != "guard.lock":
                out[str(path.relative_to(root))] = path.read_bytes()
    return out


def changed_under_guard(root):
    arm(root)
    before = snapshot(root)
    (root / "etc/config/dhcp").write_text("changed\n")
    return before


def expire(root):
    (root / "proc/uptime").write_text("400.00 1.00\n")


BOUNDED = {
    "arm": ["arm", "txn-0002", "60"],
    "confirm": ["confirm", "txn-0001"],
    "restore": ["restore", "abort"],
    "recover": ["recover"],
    "recover-restore": ["recover", "restore", "txn-0001"],
    "expired-tick": ["tick"],
    "damaged-tick": ["tick"],
}


@pytest.mark.parametrize("case", BOUNDED)
def test_a_held_lock_ends_in_lock_timeout_and_changes_nothing(router, case):
    changed_under_guard(router)
    if case == "expired-tick":
        expire(router)
    if case == "damaged-tick":
        (router / "etc/newton/pending").write_text("junk\n")
    (router / "control/sleep-instant").touch()
    before = files(router)
    with lock_held(router):
        result = run_guard(router, *BOUNDED[case], timeout=20)
    assert (result.returncode, result.stdout) == (1, "error lock-timeout\n"), result.stderr
    assert files(router) == before
    assert (router / "control/sleep.calls").read_text() == "1\n" * 30


@pytest.mark.parametrize("command", ["timer", "boot"])
def test_the_timer_and_the_boot_restore_wait_past_the_limit(router, command):
    original = changed_under_guard(router)
    expire(router)
    (router / "control/sleep-instant").touch()
    env = {**os.environ, "NEWTON_GUARD_ROOT": str(router)}
    with lock_held(router):
        proc = subprocess.Popen([BUSYBOX, "sh", str(GUARD), command], env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        try:
            # far longer than 30 instant sleeps
            time.sleep(3)
            assert proc.poll() is None
            assert not (router / "control/sleep.calls").exists()
        except BaseException:
            os.killpg(proc.pid, signal.SIGKILL)
            raise
    out, err = proc.communicate(timeout=30)
    assert proc.returncode == 0, (out, err)
    assert "lock-timeout" not in out
    assert snapshot(router) == original


def test_a_reload_that_leaves_a_child_keeps_no_lock(router):
    changed_under_guard(router)
    reload_config = router / "sbin/reload_config"
    reload_config.write_text(
        "#!/bin/sh\n"
        '/usr/bin/sleep 20 </dev/null >/dev/null 2>&1 &\n'
        'echo $! > "$NEWTON_GUARD_ROOT/control/child"\n'
    )
    # fd 8 is the router program's lock, open when it calls the guard
    router_lock = router / "tmp/flock"
    env = {**os.environ, "NEWTON_GUARD_ROOT": str(router)}
    result = subprocess.run(
        [BUSYBOX, "sh", "-c", 'exec 8>>"$1"; flock -n 8; exec "$2" sh "$3" restore abort',
         "sh", str(router_lock), BUSYBOX, str(GUARD)],
        env=env, text=True, capture_output=True, timeout=30,
    )
    child = int((router / "control/child").read_text())
    try:
        assert result.stdout == "restored txn-0001 abort\n", result.stderr
        assert is_free(router / "etc/newton/guard.lock")
        assert is_free(router_lock)
    finally:
        os.kill(child, signal.SIGKILL)


def test_an_unreadable_changed_list_reports_unreloaded(router):
    changed_under_guard(router)
    (router / "etc/newton/restore_changed").touch(mode=0o200)
    result = run_guard(router, "restore", "abort")
    assert result.stdout == "unreloaded txn-0001 abort\n", result.stderr


def test_arm_clears_a_folder_where_the_changed_list_goes(router):
    (router / "etc/newton/restore_changed/x").mkdir(parents=True)
    result = arm(router)
    assert result.stderr == ""
    (router / "etc/config/dhcp").write_text("changed\n")
    assert run_guard(router, "restore", "abort").stdout == "restored txn-0001 abort\n"


# a shell function shadows the program: the guard fixes its own PATH
NO_FLOCK = {"missing": '/no/such/flock "$@"', "broken": "return 1"}


def guard_without_flock(root, how):
    """A copy of the guard whose every flock call fails, and is logged."""
    text = GUARD.read_text()
    assert text.count("\nexport PATH\n") == 1
    stub = ('flock() { echo "$*" >> "$NEWTON_GUARD_ROOT/control/flock.calls"; '
            f"{NO_FLOCK[how]}; }}\n")
    path = root / "control/newton-guard-no-flock"
    path.write_text(text.replace("\nexport PATH\n", "\nexport PATH\n" + stub))
    return path


def run_without_flock(root, how, *args):
    return subprocess.run(
        [BUSYBOX, "sh", str(guard_without_flock(root, how)), *args],
        env={**os.environ, "NEWTON_GUARD_ROOT": str(root)},
        text=True, capture_output=True, timeout=30, start_new_session=True,
    )


@pytest.mark.parametrize("how", NO_FLOCK)
def test_without_flock_arm_gives_up_and_changes_nothing(router, how):
    (router / "control/sleep-instant").touch()
    before = files(router)
    result = run_without_flock(router, how, "arm", "txn-0001", "60")
    assert (result.returncode, result.stdout) == (1, "error lock-timeout\n"), result.stderr
    assert files(router) == before
    assert "-n 9" in (router / "control/flock.calls").read_text()


@pytest.mark.parametrize("command", ["timer", "boot"])
@pytest.mark.parametrize("how", NO_FLOCK)
def test_without_flock_the_timer_and_the_boot_restore_still_restore(router, how, command):
    original = changed_under_guard(router)
    expire(router)
    result = run_without_flock(router, how, command)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "lock-timeout" not in result.stdout
    assert snapshot(router) == original
    assert not (router / "etc/newton/pending").exists()
    assert "9" in (router / "control/flock.calls").read_text().splitlines()
