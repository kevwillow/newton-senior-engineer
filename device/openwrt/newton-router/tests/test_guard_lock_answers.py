"""What apply, confirm, abort and status answer when the guard gives up on
its state lock, and that a later tick still restores."""

import contextlib
import fcntl
import os
import signal

from conftest import SID, _executable

from test_abort import apply_happy, ready_for_arm, snapshot_config
from test_confirm import applied


@contextlib.contextmanager
def guard_lock_held(router):
    instant_sleep(router)
    (router.root / "etc/newton").mkdir(parents=True, exist_ok=True)
    with open(router.root / "etc/newton/guard.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def instant_sleep(router):
    """The guard's 30 tries take no time."""
    (router.root / "bin/sleep").unlink(missing_ok=True)
    _executable(router.root / "bin/sleep", "#!/bin/sh\nexit 0\n")


def later_tick_restores(router, live):
    router.set_uptime(400)
    assert router.guard("tick").rc == 0
    assert router.guard_status() == f"restored {SID} deadline"
    assert snapshot_config(router) == live


def test_apply_when_arm_gives_up(router):
    plan = router.fresh_plan()
    live = snapshot_config(router)
    ready_for_arm(router)
    with guard_lock_held(router):
        res = router.apply(plan.sid, plan.t)
    assert (res.rc, res.out, res.err) == (3, "", "error guard error lock-timeout\n")
    assert router.guard_status() == "idle"
    assert not router.calls_matching("ubus uci-apply")
    assert snapshot_config(router) == live


def test_apply_when_the_restore_of_a_failed_apply_gives_up(router):
    plan = router.fresh_plan()
    live = snapshot_config(router)
    ready_for_arm(router)
    instant_sleep(router)
    ubus = router.root / "bin/ubus"
    fake = ubus.resolve()
    ubus.unlink()
    # uci apply fails, and from then on someone else holds the guard's lock
    _executable(
        ubus,
        "#!/bin/sh\n"
        'if [ "$1 $2 $3" = "call uci apply" ]; then\n'
        '  exec 7>>"$NEWTON_ROUTER_ROOT/etc/newton/guard.lock"\n'
        "  /usr/bin/flock -n 7\n"
        "  /usr/bin/sleep 60 </dev/null >/dev/null 2>&1 8>&- &\n"
        '  echo $! > "$NEWTON_ROUTER_ROOT/control/holder"\n'
        "  exit 1\n"
        "fi\n"
        f'exec "{fake}" "$@"\n',
    )
    res = router.apply(plan.sid, plan.t)
    holder = int((router.root / "control/holder").read_text())
    try:
        assert (res.rc, res.out, res.err) == (1, "", "error apply-failed error lock-timeout\n")
        assert router.guard_status().startswith(f"pending {SID} ")
    finally:
        os.kill(holder, signal.SIGKILL)
    later_tick_restores(router, live)


def test_confirm_when_the_guard_gives_up(router):
    live = snapshot_config(router)
    plan = applied(router)
    live["dhcp"] = (router.root / "etc/newton/lkg" / SID / "dhcp").read_bytes()
    with guard_lock_held(router):
        res = router.forced(f"confirm {plan.sid}")
    assert (res.rc, res.out, res.err) == (1, "", "error confirm-incomplete error lock-timeout\n")
    assert router.guard_status().startswith(f"pending {SID} ")
    later_tick_restores(router, live)


def test_abort_when_the_guard_gives_up_can_be_run_again(router):
    plan = router.fresh_plan()
    live = snapshot_config(router)
    apply_happy(router, plan)
    with guard_lock_held(router):
        res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (
        1, "", "error rollback-failed guard: error lock-timeout (exit 1)\n")
    assert plan.txn.is_dir()
    res = router.forced(f"abort {plan.sid}")
    assert res.rc == 0, (res.rc, res.out, res.err)
    assert snapshot_config(router) == live


def test_abort_by_another_caller_ignores_a_tick_that_gives_up(router):
    plan = router.fresh_plan()
    live = snapshot_config(router)
    apply_happy(router, plan)
    router.set_uptime(400)
    with guard_lock_held(router):
        res = router.forced(f"abort {plan.sid}", caller="agent-two")
    assert (res.rc, res.out, res.err) == (3, "", "error not-owner\n")
    later_tick_restores(router, live)


def test_status_still_answers_when_the_tick_gives_up(router):
    plan = router.fresh_plan()
    live = snapshot_config(router)
    apply_happy(router, plan)
    router.set_uptime(400)
    with guard_lock_held(router):
        res = router.forced(f"status {plan.sid}", role="read")
    assert res.rc == 0, (res.rc, res.out, res.err)
    assert " guard=pending " in res.out, res.out
    later_tick_restores(router, live)
