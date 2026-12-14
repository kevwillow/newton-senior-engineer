"""The owner's check targets (blind review B28, 2026-12-12).

After every change the router pings one address and resolves one name
through its own dnsmasq before it lets the change be confirmed.  The
owner sets the two in etc/newton/checks (newton-router-setup writes it);
the defaults are 1.1.1.1 and openwrt.org.  A value that is not an
address or a host name is ignored, so the check never runs an option or
a word the owner did not mean.
"""

import pytest

from test_verify import applied, verify


def write_checks(router, text):
    router.write("etc/newton/checks", text)


def test_verify_uses_the_owner_targets(router):
    write_checks(router, "ping 9.9.9.9\nname example.com\n")
    plan = applied(router)
    res = verify(router, plan.sid, 0)
    assert (res.rc, res.out, res.err) == (0, "", "")
    calls = router.calls()
    assert any(c.startswith("ping -c1 -W3 9.9.9.9") for c in calls), calls
    assert any(c.startswith("nslookup example.com 127.0.0.1") for c in calls), calls
    assert not any("1.1.1.1" in c or "openwrt.org" in c for c in calls), calls


def test_a_failed_owner_ping_names_the_owner_target(router):
    write_checks(router, "ping 2606:4700:4700::1111\n")
    plan = applied(router)
    router.set_fake("ping", rc=1)
    res = verify(router, plan.sid, 0)
    assert (res.rc, res.err) == (1, "verify: ping -c1 -W3 2606:4700:4700::1111 failed\n")


def test_without_the_file_the_defaults_run(router):
    plan = applied(router)
    verify(router, plan.sid, 0)
    calls = router.calls()
    assert any(c.startswith("ping -c1 -W3 1.1.1.1") for c in calls), calls
    assert any(c.startswith("nslookup openwrt.org 127.0.0.1") for c in calls), calls


@pytest.mark.parametrize(
    "text",
    [
        "ping -f\nname -x\n",
        "ping 1.1.1.1;reboot\nname a b\n",
        "ping example.com\nname 9.9.9.9;x\n",
        "ping " + "1" * 46 + "\nname " + "a" * 254 + "\n",
        "ping\nname\n",
        "ping 1.2.3.4 extra\nname .example.com\n",
        "ping ::1\nname " + "a" * 101 + "\n",
    ],
)
def test_a_bad_value_falls_back_to_the_default(router, text):
    write_checks(router, text)
    plan = applied(router)
    verify(router, plan.sid, 0)
    calls = router.calls()
    assert any(c.startswith("ping -c1 -W3 1.1.1.1") for c in calls), calls
    assert any(c.startswith("nslookup openwrt.org 127.0.0.1") for c in calls), calls


def test_dns_dhcp_check_resolves_the_owner_name(router):
    write_checks(router, "name example.net\n")
    router.set_fake("pidof", out="411\n")
    res = router.forced("dns-dhcp-check 0", role="read", timeout=30)
    assert res.rc == 0, (res.rc, res.err)
    assert "nslookup example.net 127.0.0.1" in router.calls()
