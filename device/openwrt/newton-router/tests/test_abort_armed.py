"""An abort never says a change is gone while the guard is armed for it or
while the change is live."""

from conftest import SID

from test_abort import apply_happy, cleaned, ready_for_arm, snapshot_config


def test_abort_of_a_staged_change_under_an_armed_guard_rolls_back(router):
    """An apply killed right after `arm` leaves a txn with no `applying`
    and a guard that is still pending. "discarded" would leave it armed."""
    plan = router.fresh_plan()
    live = snapshot_config(router)
    ready_for_arm(router)
    assert router.guard("arm", plan.sid, "120").rc == 0
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (0, f"aborted {plan.sid} rolled-back-by-guard\n", "")
    assert router.guard_status() == f"restored {plan.sid} abort"
    assert snapshot_config(router) == live
    cleaned(router, plan.sid, "rolled-back-by-guard")


def test_apply_sends_nothing_when_applying_cannot_be_written(router):
    """A full /tmp: without the `applying` marker no later abort can tell
    that uci apply was sent, so it must not be sent."""
    plan = router.fresh_plan()
    live = snapshot_config(router)
    ready_for_arm(router)
    # dangling: `-e` says absent, the write fails
    (plan.txn / "applying").symlink_to(router.root / "no-such-dir/applying")
    res = router.apply(plan.sid, plan.t)
    assert (res.rc, res.out, res.err) == (
        1, "", f"error internal applying restored {plan.sid} apply-failed\n")
    assert not router.calls_matching("ubus uci-apply")
    assert router.guard_status() == f"restored {plan.sid} apply-failed"
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (0, f"aborted {plan.sid} discarded\n", "")
    assert snapshot_config(router) == live


def test_abort_after_a_kill_before_applying(router):
    """Crash point 1 of apply: armed, `applying` not yet written."""
    plan = router.fresh_plan()
    live = snapshot_config(router)
    ready_for_arm(router)
    res = router.forced(f"apply {plan.sid} {plan.t} none 0 0",
                        env={"NEWTON_ROUTER_CRASH_AT": "1"})
    assert res.rc == -9, (res.rc, res.out, res.err)
    assert not (plan.txn / "applying").exists()
    assert router.guard_status() == f"pending {plan.sid} 121"
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out) == (0, f"aborted {plan.sid} rolled-back-by-guard\n")
    assert router.guard_status() == f"restored {plan.sid} abort"
    assert snapshot_config(router) == live


def timer_wins_the_race(router):
    """The undo timer restores after abort has read `pending`, just before
    abort's own restore: a wrapper ticks the real guard past the deadline."""
    guard = router.root / "usr/libexec/newton-guard"
    real = guard.with_name("newton-guard.real")
    guard.rename(real)
    guard.write_text(
        "#!/usr/bin/busybox sh\n"
        'if [ "$1" = restore ]; then\n'
        '  echo "400.00 1.00" > "$NEWTON_GUARD_ROOT/proc/uptime"\n'
        f'  /usr/bin/busybox sh "{real}" tick >/dev/null\n'
        "fi\n"
        f'exec /usr/bin/busybox sh "{real}" "$@"\n'
    )
    guard.chmod(0o755)


def test_abort_that_loses_the_race_reports_the_rollback(router):
    plan = router.fresh_plan()
    live = snapshot_config(router)
    apply_happy(router, plan)
    timer_wins_the_race(router)
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (0, f"aborted {plan.sid} rolled-back\n", "")
    assert router.guard_status() == f"restored {plan.sid} deadline"
    assert snapshot_config(router) == live


def test_abort_that_loses_the_race_to_a_failed_reload_fails(router):
    plan = router.fresh_plan()
    apply_happy(router, plan)
    timer_wins_the_race(router)
    router.write("control/reload-fails", "")
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (
        1, "",
        "error rollback-failed guard: nothing-pending, then "
        f"unreloaded {plan.sid} deadline (exit 0)\n",
    )
    assert plan.txn.is_dir(), "the txn stays for another abort"


def test_abort_leaves_another_sessions_armed_guard_alone(router):
    plan = router.fresh_plan()
    ready_for_arm(router)
    assert router.guard("arm", "txn-other-01", "120").rc == 0
    router.write("etc/config/dhcp", b"the other session's change\n")
    live = snapshot_config(router)
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (0, f"aborted {plan.sid} discarded\n", "")
    assert router.guard_status() == "pending txn-other-01 121"
    assert snapshot_config(router) == live


def unreloaded(router, sid):
    """Armed for `sid`, then restored with a reload that fails."""
    ready_for_arm(router)
    assert router.guard("arm", sid, "120").rc == 0
    router.write("control/reload-fails", "")
    assert router.guard("restore", "abort").out == f"unreloaded {sid} abort\n"


def test_abort_of_a_staged_change_that_did_not_reload_fails(router):
    plan = router.fresh_plan()
    unreloaded(router, plan.sid)
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (
        1, "", f"error inconsistent guard unreloaded {plan.sid} abort\n")
    assert plan.txn.is_dir()


def test_another_sessions_unreloaded_restore_does_not_fail_an_abort(router):
    plan = router.fresh_plan()
    unreloaded(router, "txn-other-01")
    res = router.forced(f"abort {plan.sid}")
    assert (res.rc, res.out, res.err) == (0, f"aborted {plan.sid} discarded\n", "")
