"""Edge cases of the router program's probes that no other test covers.

Every fake answer here is built from a shape already pinned in this folder.
The source of each shape is named next to it:

  UBUS_SERVICE   test_probes_match.py:13 (ubus call service list)
  NETSTAT_ROWS   test_probes_match.py:72 and :80 (tcp and tcp6 rows)
  NETSTAT_HEAD   test_callmap.py:277 (the two header lines, a udp row)
  NFT_SET        test_probes_match.py:203 (set listing, multi-line elements)
  IFSTATUS_BOTH  test_probes.py:403 (device and l3_device)
  IFSTATUS_UP    test_probes.py:354 (up and proto)
  IPV6RA         test_probes.py:456 (the ra list)
  NTPD_ARGV      test_probes_match.py:394 (ntpd argv, one pid)

A killed tool is faked by exit code 143 or 137: the program only looks at
the exit code (probe_killed), so that is what the real watchdog leaves
behind. One test below waits for the real watchdog.
"""

import pytest

UBUS_SERVICE = ('{"dropbear":{"instances":'
                '{"cfg1":{"running":true},"cfg2":{"running":false}}}}\n')
NETSTAT_ROWS = ("tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 220/dropbear\n"
                "tcp6 0 0 :::22 :::* LISTEN 220/dropbear\n")
NETSTAT_HEAD = ("Active Internet connections (servers and established)\n"
                "Proto Recv-Q Send-Q Local Address           Foreign Address         "
                "State       PID/Program name\n"
                "udp        0      0 0.0.0.0:67              0.0.0.0:*"
                "                           411/dnsmasq\n")
NFT_SET = ("set nw_block {\n\ttype ipv4_addr\n"
           "\telements = { 192.0.2.1,\n"
           "\t\t\t198.51.100.7, 203.0.113.9 }\n}\n")
IFSTATUS_BOTH = '{"device":"br-lan","l3_device":"eth0"}\n'
IFSTATUS_UP = '{"up":true,"proto":"dhcp"}\n'
IPV6RA = '{"ra":["eth1"]}\n'
NTPD_ARGV = b"ntpd\x00-l\x00-I\x00br-lan\x00-p\x00time.cloudflare.com\x00"


def ans(res, name, reason=None):
    """True when the program's whole answer is the ok line, or the fail line
    with this reason, and nothing went to stderr."""
    if reason is None:
        return (res.rc, res.out, res.err) == (0, f"probe {name} ok\n", "")
    return (res.rc, res.out, res.err) == (1, f"probe {name} fail {reason}\n", "")


# ---- a tool killed by the watchdog (137 or 143) is reason timeout ------------


def _kill(*stages):
    """Setup that gives each (tool, out) stage its output, and kills the last."""
    def setup(router, rc):
        for tool, out in stages[:-1]:
            router.set_fake(tool, out=out)
        router.set_fake(stages[-1][0], rc=rc)
    return setup


TIMEOUTS = [
    ("ping", ["ping", "192.0.2.1"], _kill(("ping", None))),
    ("resolve", ["resolve", "openwrt.org"], _kill(("nslookup", None))),
    ("service-ubus", ["service-running", "dropbear", "any"], _kill(("ubus", None))),
    ("service-jsonfilter", ["service-running", "dropbear", "any"],
     _kill(("ubus", UBUS_SERVICE), ("jsonfilter", None))),
    ("uci-equals", ["uci-equals", "network.lan.proto", "static"], _kill(("uci", None))),
    ("uci-unset", ["uci-unset", "network.lan.proto"], _kill(("uci", None))),
    ("listen", ["listen", "tcp", "any", "22", "any", "present"], _kill(("netstat", None))),
    ("nft-rule", ["nft-rule", "inet", "fw4", "ruleset", "absent", "x"],
     _kill(("nft", None))),
    ("nft-rule-order", ["nft-rule-order", "inet", "fw4", "c", "a", "b"],
     _kill(("nft", None))),
    ("nft-rule-near", ["nft-rule-near", "inet", "fw4", "ruleset", "a", "3", "b"],
     _kill(("nft", None))),
    ("nft-set-has", ["nft-set-has", "inet", "fw4", "nw_block", "192.0.2.1", "absent"],
     _kill(("nft", None))),
    ("conf-has", ["conf-has", "dnsmasq", "line", "absent", "x"], _kill(("pidof", None))),
    ("proc-args-pidof", ["proc-args", "ntpd", "-l"], _kill(("pidof", None))),
    ("iface-field-ifstatus", ["iface-field", "lan", "up", "true"],
     _kill(("ifstatus", None))),
    ("iface-field-jsonfilter", ["iface-field", "lan", "up", "true"],
     _kill(("ifstatus", IFSTATUS_UP), ("jsonfilter", None))),
    ("iface-absent", ["iface-absent", "wan6"], _kill(("ifstatus", None))),
    ("sysctl-ifstatus", ["sysctl-equals", "ipv4/conf/@dev:lab/forwarding", "2"],
     _kill(("ifstatus", None))),
    ("sysctl-jsonfilter", ["sysctl-equals", "ipv4/conf/@dev:lab/forwarding", "2"],
     _kill(("ifstatus", IFSTATUS_BOTH), ("jsonfilter", None))),
    ("ra-ifstatus", ["ra-absent", "wan"], _kill(("ifstatus", None))),
    ("ra-jsonfilter", ["ra-absent", "wan"],
     _kill(("ifstatus", IFSTATUS_BOTH), ("jsonfilter", None))),
    ("ra-ubus", ["ra-absent", "wan"], _kill(("ifstatus", IFSTATUS_BOTH), ("ubus", None))),
    ("log-has", ["log-has", "absent", "x"], _kill(("logread", None))),
]


@pytest.mark.parametrize("rc", [137, 143])
@pytest.mark.parametrize("cid,fields,setup", TIMEOUTS, ids=[t[0] for t in TIMEOUTS])
def test_a_killed_tool_is_timeout_never_an_answer(router, cid, fields, setup, rc):
    setup(router, rc)
    res = router.probe(*fields)
    assert ans(res, fields[0], "timeout"), (res.rc, res.out, res.err)


def test_proc_args_dev_element_killed_ifstatus_is_timeout_even_when_negated(router):
    router.set_fake("pidof", out="111\n")
    router.write("proc/111/cmdline", NTPD_ARGV)
    router.set_fake("ifstatus", rc=143)
    for spec in ("-I @dev:lab", "!-I @dev:lab"):
        res = router.probe("proc-args", "ntpd", spec)
        assert ans(res, "proc-args", "timeout"), (spec, res.out)


def test_proc_args_dev_element_ifstatus_error_stays_error_when_negated(router):
    router.set_fake("pidof", out="111\n")
    router.write("proc/111/cmdline", NTPD_ARGV)
    router.set_fake("ifstatus", rc=2)
    for spec in ("-I @dev:lab", "!-I @dev:lab"):
        res = router.probe("proc-args", "ntpd", spec)
        assert ans(res, "proc-args", "error"), (spec, res.out)


def test_the_real_watchdog_turns_a_hung_listing_into_timeout(router):
    # netstat sleeps past the 5 s bound; the watchdog kills it (design 4.4)
    router.set_fake("netstat", sleep=30)
    res = router.probe("listen", "tcp", "any", "22", "any", "absent", timeout=25)
    assert ans(res, "listen", "timeout"), (res.out, res.err)


# ---- a tool that is not installed --------------------------------------------

# (id, fields, tool to remove, reason). ping and resolve take the exit as the
# answer, so a missing tool is "fail" there; pidof exit != 0 is "no-process".
MISSING = [
    ("ping", ["ping", "192.0.2.1"], "ping", "fail"),
    ("resolve", ["resolve", "openwrt.org"], "nslookup", "fail"),
    ("service-ubus", ["service-running", "dropbear", "any"], "ubus", "error"),
    ("service-jsonfilter", ["service-running", "dropbear", "any"], "jsonfilter", "error"),
    ("uci-equals", ["uci-equals", "network.lan.proto", "static"], "uci", "error"),
    ("uci-unset", ["uci-unset", "network.lan.proto"], "uci", "error"),
    ("listen", ["listen", "tcp", "any", "22", "any", "absent"], "netstat", "error"),
    ("nft-rule", ["nft-rule", "inet", "fw4", "ruleset", "absent", "x"], "nft", "error"),
    ("nft-set-has", ["nft-set-has", "inet", "fw4", "s", "192.0.2.1", "absent"],
     "nft", "error"),
    ("log-has", ["log-has", "absent", "x"], "logread", "error"),
    ("iface-field", ["iface-field", "lan", "up", "true"], "ifstatus", "error"),
    ("iface-absent", ["iface-absent", "wan6"], "ifstatus", "error"),
    ("ra-absent", ["ra-absent", "wan"], "ifstatus", "error"),
    ("sysctl", ["sysctl-equals", "ipv4/conf/@dev:lab/forwarding", "2"], "ifstatus",
     "error"),
    ("proc-args", ["proc-args", "ntpd", "-l"], "pidof", "no-process"),
]


@pytest.mark.parametrize("cid,fields,tool,reason", MISSING, ids=[m[0] for m in MISSING])
def test_a_missing_tool_never_confirms_an_absence(router, cid, fields, tool, reason):
    (router.root / "bin" / tool).unlink()
    if tool == "jsonfilter":
        router.set_fake("ubus", out=UBUS_SERVICE)
    res = router.probe(*fields)
    assert ans(res, fields[0], reason), (res.rc, res.out, res.err)


def test_iface_absent_with_an_ifstatus_that_cannot_run_is_error(router):
    """The shell answers 126 for a file without the execute bit. That says
    nothing about the interface, unlike a plain exit of ifstatus itself
    (test_probes_match.py, FAILING_DATA row iface-absent-exit)."""
    # bin/ifstatus is a symlink to the fake every test shares: replace it, a
    # chmod would follow the link and break the others
    (router.root / "bin" / "ifstatus").unlink()
    router.write("bin/ifstatus", "#!/usr/bin/busybox sh\nexit 0\n", mode=0o644)
    res = router.probe("iface-absent", "wan6")
    assert ans(res, "iface-absent", "error"), (res.rc, res.out, res.err)


def test_conf_has_without_pidof_reads_the_var_etc_files(router):
    """A missing pidof is not an error for conf-has: the probe reads every
    dnsmasq conf in /var/etc instead, as it does when no dnsmasq runs
    (test_probes_match.py, test_conf_has_without_pid_reads_every_var_etc_file).
    The line asked about is in the file, so "absent" fails and "present" holds."""
    (router.root / "bin" / "pidof").unlink()
    router.write("var/etc/dnsmasq.conf.a", "x\n")
    res = router.probe("conf-has", "dnsmasq", "line", "absent", "x")
    assert (res.rc, res.out) == (1, "probe conf-has fail count=1\n")
    res = router.probe("conf-has", "dnsmasq", "line", "present", "x")
    assert (res.rc, res.out) == (0, "probe conf-has ok\n")


# ---- empty output (exit 0, nothing printed) ----------------------------------


def test_uci_equals_empty_value_is_mismatch(router):
    router.set_fake("uci", out="", rc=0)
    res = router.probe("uci-equals", "network.lan.proto", "static")
    assert ans(res, "uci-equals", "mismatch")


def test_listen_empty_netstat_counts_zero(router):
    router.set_fake("netstat", out="", rc=0)
    res = router.probe("listen", "tcp", "any", "22", "any", "present")
    assert ans(res, "listen", "count=0")
    assert ans(router.probe("listen", "tcp", "any", "22", "any", "absent"), "listen")


def test_listen_header_lines_are_not_rows(router):
    router.set_fake("netstat", out=NETSTAT_HEAD)
    assert ans(router.probe("listen", "udp", "wildcard", "67", "dnsmasq", "eq:1"), "listen")
    assert ans(router.probe("listen", "udp", "any", "67", "any", "eq:1"), "listen")
    res = router.probe("listen", "tcp", "any", "67", "any", "present")
    assert ans(res, "listen", "count=0")


def test_listen_tcp_probe_counts_tcp6_rows_but_not_udp(router):
    router.set_fake("netstat", out=NETSTAT_ROWS + NETSTAT_HEAD)
    res = router.probe("listen", "tcp", "wildcard", "22", "dropbear", "eq:2")
    assert ans(res, "listen")
    res = router.probe("listen", "tcp", "any", "67", "any", "present")
    assert ans(res, "listen", "count=0")


def test_nft_rule_empty_listing(router):
    router.set_fake("nft", out="", rc=0)
    assert ans(router.probe("nft-rule", "inet", "fw4", "ruleset", "present", "x"),
               "nft-rule", "count=0")
    assert ans(router.probe("nft-rule", "inet", "fw4", "ruleset", "absent", "x"),
               "nft-rule")
    assert ans(router.probe("nft-rule", "inet", "fw4", "ruleset", "min:1", "x"),
               "nft-rule", "count=0")


def test_nft_rule_only_a_negated_text_counts_lines_without_it(router):
    router.set_fake("nft", out="tcp dport 2222 accept\nudp dport 53 accept\n")
    assert ans(router.probe("nft-rule", "inet", "fw4", "ruleset", "eq:1", "!2222"),
               "nft-rule")
    assert ans(router.probe("nft-rule", "inet", "fw4", "ruleset", "eq:0", "!accept"),
               "nft-rule")


def test_nft_rule_order_empty_listing_and_missing_texts(router):
    router.set_fake("nft", out="", rc=0)
    res = router.probe("nft-rule-order", "inet", "fw4", "c", "a", "b")
    assert ans(res, "nft-rule-order", "absent")
    router.set_fake("nft", out="jump a\n")
    res = router.probe("nft-rule-order", "inet", "fw4", "c", "a", "b")
    assert ans(res, "nft-rule-order", "absent")


def test_nft_rule_order_both_texts_on_one_line_is_not_before(router):
    router.set_fake("nft", out="jump a b\n")
    res = router.probe("nft-rule-order", "inet", "fw4", "c", "a", "b")
    assert ans(res, "nft-rule-order", "order")


def test_nft_rule_near_empty_listing(router):
    router.set_fake("nft", out="", rc=0)
    res = router.probe("nft-rule-near", "inet", "fw4", "ruleset", "a", "3", "b")
    assert ans(res, "nft-rule-near", "not-near")


def test_nft_set_has_set_without_an_elements_line(router):
    # the pinned listing with its elements block removed: an empty set
    router.set_fake("nft", out="set nw_block {\n\ttype ipv4_addr\n}\n")
    for state, reason in (("present", "absent"), ("only", "mismatch")):
        res = router.probe("nft-set-has", "inet", "fw4", "nw_block", "192.0.2.1", state)
        assert ans(res, "nft-set-has", reason), state
    res = router.probe("nft-set-has", "inet", "fw4", "nw_block", "192.0.2.1", "absent")
    assert ans(res, "nft-set-has")


def test_nft_set_has_empty_output_is_an_empty_set(router):
    router.set_fake("nft", out="", rc=0)
    res = router.probe("nft-set-has", "inet", "fw4", "nw_block", "192.0.2.1", "present")
    assert ans(res, "nft-set-has", "absent")


def test_nft_set_has_empty_braces_hold_no_element(router):
    router.set_fake("nft", out="set s {\n\telements = { }\n}\n")
    res = router.probe("nft-set-has", "inet", "fw4", "s", "192.0.2.1", "only")
    assert ans(res, "nft-set-has", "mismatch")


def test_nft_set_has_compares_a_whole_element(router):
    router.set_fake("nft", out=NFT_SET)
    for elem in ("192.0.2", "192.0.2.10", "1.7"):
        res = router.probe("nft-set-has", "inet", "fw4", "nw_block", elem, "present")
        assert ans(res, "nft-set-has", "absent"), elem
    # three elements: "only" fails even for a member
    res = router.probe("nft-set-has", "inet", "fw4", "nw_block", "203.0.113.9", "only")
    assert ans(res, "nft-set-has", "mismatch")


def test_log_has_empty_log(router):
    router.set_fake("logread", out="", rc=0)
    assert ans(router.probe("log-has", "present", "x"), "log-has", "count=0")
    assert ans(router.probe("log-has", "absent", "x"), "log-has")
    assert ans(router.probe("log-has", "eq:0", "x"), "log-has")


def test_log_has_last_line_without_newline_counts(router):
    router.set_fake("logread", out="dnsmasq[1]: a\ndnsmasq[1]: b")
    assert ans(router.probe("log-has", "eq:2", "dnsmasq["), "log-has")


def test_iface_field_missing_field_is_mismatch(router):
    router.set_fake("ifstatus", out=IFSTATUS_UP)
    res = router.probe("iface-field", "lan", "l3_device", "eth0")
    assert ans(res, "iface-field", "mismatch")


def test_iface_field_compares_the_whole_value(router):
    router.set_fake("ifstatus", out=IFSTATUS_UP)
    for text in ("dhc", "dhcpv6", "DHCP"):
        res = router.probe("iface-field", "lan", "proto", text)
        assert ans(res, "iface-field", "mismatch"), text
    assert ans(router.probe("iface-field", "lan", "proto", "dhcp"), "iface-field")


def test_sysctl_device_key_absent_from_ifstatus_is_error(router):
    # the pinned shape without its device key: nothing names the sysctl dir
    router.set_fake("ifstatus", out='{"l3_device":"eth0"}\n')
    res = router.probe("sysctl-equals", "ipv4/conf/@dev:lab/forwarding", "2")
    assert ans(res, "sysctl-equals", "error")


def test_sysctl_empty_file_is_mismatch(router):
    router.write("proc/sys/net/ipv4/ip_forward", b"")
    res = router.probe("sysctl-equals", "ipv4/ip_forward", "1")
    assert ans(res, "sysctl-equals", "mismatch")


def test_ra_absent_ifstatus_names_no_device_is_error(router):
    # neither l3_device nor device: there is nothing to look up
    router.set_fake("ifstatus", out=IFSTATUS_UP)
    res = router.probe("ra-absent", "wan")
    assert ans(res, "ra-absent", "error")


def test_ra_absent_matches_the_whole_device_name(router):
    router.set_fake("ifstatus", out='{"l3_device":"eth1"}\n')
    router.set_fake("ubus", out='{"ra":["eth10","eth11"]}\n')
    assert ans(router.probe("ra-absent", "wan"), "ra-absent")
    router.set_fake("ubus", out=IPV6RA)
    assert ans(router.probe("ra-absent", "wan"), "ra-absent", "present")


# ---- root-password-class -------------------------------------------------------


def test_root_password_class_no_shadow_file_is_error(router):
    res = router.probe("root-password-class", "HASH")
    assert ans(res, "root-password-class", "error")


def test_root_password_class_empty_shadow_is_noroot(router):
    router.write("etc/shadow", b"")
    assert ans(router.probe("root-password-class", "NOROOT"), "root-password-class")
    res = router.probe("root-password-class", "LOCKED")
    assert ans(res, "root-password-class", "class=NOROOT")


def test_root_password_class_two_root_lines_is_multiroot_whatever_the_first_says(router):
    router.write("etc/shadow", "root:!:19000:0:99999:7:::\nroot::19000:0:99999:7:::\n")
    assert ans(router.probe("root-password-class", "MULTIROOT"), "root-password-class")
    res = router.probe("root-password-class", "LOCKED")
    assert ans(res, "root-password-class", "class=MULTIROOT")


def test_root_password_class_name_is_whole_field_not_prefix(router):
    router.write("etc/shadow", "rootkit:$1$abc:19000:0:99999:7:::\n")
    assert ans(router.probe("root-password-class", "NOROOT"), "root-password-class")


# ---- proc-args: vanished pids, odd argv, the ! and ~ specs ----------------------


@pytest.fixture
def ntpd(router):
    router.set_fake("pidof", out="111\n")
    router.write("proc/111/cmdline", NTPD_ARGV)
    return router


def test_proc_args_vanished_pid_is_skipped_the_next_one_decides(router):
    router.set_fake("pidof", out="111 222\n")
    router.write("proc/222/cmdline", NTPD_ARGV)  # 111 has no cmdline at all
    assert ans(router.probe("proc-args", "ntpd", "-I br-lan"), "proc-args")


def test_proc_args_every_pid_vanished_is_mismatch_not_no_process(router):
    router.set_fake("pidof", out="111 222\n")
    res = router.probe("proc-args", "ntpd", "-l")
    assert ans(res, "proc-args", "mismatch")
    # a negated spec must not pass on a pid nobody could read
    res = router.probe("proc-args", "ntpd", "!-q")
    assert ans(res, "proc-args", "mismatch")


def test_proc_args_pid_that_is_not_a_number_is_skipped(router):
    router.set_fake("pidof", out="x12 111\n")
    router.write("proc/111/cmdline", NTPD_ARGV)
    assert ans(router.probe("proc-args", "ntpd", "-l"), "proc-args")


def test_proc_args_pidof_exit_zero_with_no_output_is_no_process(router):
    router.set_fake("pidof", out="", rc=0)
    res = router.probe("proc-args", "ntpd", "-l")
    assert ans(res, "proc-args", "no-process")


def test_proc_args_tilde_spans_no_element_boundary(ntpd):
    # elements are one per line, so "-l -I" is two elements, never one text
    assert ans(ntpd.probe("proc-args", "ntpd", "-l -I"), "proc-args")
    assert ans(ntpd.probe("proc-args", "ntpd", "~-l -I"), "proc-args", "mismatch")
    assert ans(ntpd.probe("proc-args", "ntpd", "~-l"), "proc-args")


def test_proc_args_tilde_matches_inside_an_element_and_argv0(ntpd):
    assert ans(ntpd.probe("proc-args", "ntpd", "~lare.com"), "proc-args")
    assert ans(ntpd.probe("proc-args", "ntpd", "~ntp"), "proc-args")


def test_proc_args_tilde_text_is_fixed_not_a_pattern(ntpd):
    for text in ("~time.cloud.are.com", "~.*", "~cloud*", "~[a-z]ntpd", "~^ntpd$"):
        res = ntpd.probe("proc-args", "ntpd", text)
        assert ans(res, "proc-args", "mismatch"), text


def test_proc_args_element_spec_needs_the_whole_element(ntpd):
    for spec in ("-l -I br", "-I br-lan2", "ntp", "-p time.cloudflare"):
        res = ntpd.probe("proc-args", "ntpd", spec)
        assert ans(res, "proc-args", "mismatch"), spec


def test_proc_args_negated_element_run_and_negated_tilde(ntpd):
    assert ans(ntpd.probe("proc-args", "ntpd", "!-l -p"), "proc-args")
    res = ntpd.probe("proc-args", "ntpd", "!-l -I")
    assert ans(res, "proc-args", "mismatch")
    assert ans(ntpd.probe("proc-args", "ntpd", "!~openwrt"), "proc-args")


def test_proc_args_every_spec_must_hold_on_the_same_pid(router):
    router.set_fake("pidof", out="111 222\n")
    router.write("proc/111/cmdline", b"ntpd\x00-l\x00")
    router.write("proc/222/cmdline", b"ntpd\x00-q\x00")
    # -l is on one pid and -q on the other: no single pid has both
    res = router.probe("proc-args", "ntpd", "-l", "-q")
    assert ans(res, "proc-args", "mismatch")
    assert ans(router.probe("proc-args", "ntpd", "-l", "!-q"), "proc-args")
    assert ans(router.probe("proc-args", "ntpd", "!-l", "-q"), "proc-args")


def test_proc_args_dev_element_that_is_not_an_iface_name_is_error(ntpd):
    ntpd.set_fake("ifstatus", out='{"device":"bad!dev"}\n')
    res = ntpd.probe("proc-args", "ntpd", "-I @dev:lab")
    assert ans(res, "proc-args", "error")


def test_proc_args_dev_element_key_missing_in_ifstatus_is_error(ntpd):
    ntpd.set_fake("ifstatus", out='{"l3_device":"eth0"}\n')
    res = ntpd.probe("proc-args", "ntpd", "-I @dev:lab")
    assert ans(res, "proc-args", "error")


def test_proc_args_l3dev_element(ntpd):
    ntpd.write("proc/111/cmdline", b"ntpd\x00-I\x00eth0\x00")
    ntpd.set_fake("ifstatus", out=IFSTATUS_BOTH)
    assert ans(ntpd.probe("proc-args", "ntpd", "-I @l3dev:lab"), "proc-args")
    assert ans(ntpd.probe("proc-args", "ntpd", "-I @dev:lab"), "proc-args", "mismatch")


# ---- conf-has: which files are read ---------------------------------------------


def _dnsmasq(router, cmdline, conf_name="dnsmasq.conf.dhcp", text="no-resolv\n"):
    router.set_fake("pidof", out="123\n")
    router.write("proc/123/cmdline", cmdline)
    if conf_name:
        router.write(f"var/etc/{conf_name}", text)


def test_conf_has_c_flag_with_no_value_falls_back_to_var_etc(router):
    _dnsmasq(router, b"dnsmasq\x00-C\x00")
    assert ans(router.probe("conf-has", "dnsmasq", "line", "present", "no-resolv"),
               "conf-has")


def test_conf_has_the_c_file_named_by_the_pid_is_missing_is_error(router):
    # the pid names a file that is not there; the /var/etc listing is NOT used
    _dnsmasq(router, b"dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.gone\x00",
             conf_name="dnsmasq.conf.other")
    res = router.probe("conf-has", "dnsmasq", "line", "absent", "no-resolv")
    assert ans(res, "conf-has", "error")


def test_conf_has_vanished_pid_falls_back_to_var_etc(router):
    router.set_fake("pidof", out="123\n")  # no proc/123 at all
    router.write("var/etc/dnsmasq.conf.dhcp", "no-resolv\n")
    assert ans(router.probe("conf-has", "dnsmasq", "line", "present", "no-resolv"),
               "conf-has")


def test_conf_has_two_pids_naming_one_file_count_its_lines_once(router):
    router.set_fake("pidof", out="123 124\n")
    for pid in (123, 124):
        router.write(f"proc/{pid}/cmdline",
                     b"dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.dhcp\x00")
    router.write("var/etc/dnsmasq.conf.dhcp", "no-resolv\n")
    assert ans(router.probe("conf-has", "dnsmasq", "line", "eq:1", "no-resolv"),
               "conf-has")


def test_conf_has_suffix_length_bound(router):
    ok, long = "a" * 64, "a" * 65
    _dnsmasq(router, f"dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.{ok}\x00".encode(),
             conf_name=f"dnsmasq.conf.{ok}")
    assert ans(router.probe("conf-has", "dnsmasq", "line", "present", "no-resolv"),
               "conf-has")
    _dnsmasq(router, f"dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.{long}\x00".encode(),
             conf_name=f"dnsmasq.conf.{long}")
    (router.root / f"var/etc/dnsmasq.conf.{ok}").unlink()
    res = router.probe("conf-has", "dnsmasq", "line", "present", "no-resolv")
    assert ans(res, "conf-has", "error")


def test_conf_has_empty_conf_file_counts_zero(router):
    _dnsmasq(router, b"dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.dhcp\x00", text="")
    assert ans(router.probe("conf-has", "dnsmasq", "line", "present", "no-resolv"),
               "conf-has", "count=0")
    assert ans(router.probe("conf-has", "dnsmasq", "line", "absent", "no-resolv"),
               "conf-has")


# ---- a failing grep or a dead ubus is not "not there" ------------------------
# BusyBox runs its own grep, so a fake on PATH does nothing. Each test copies the
# program and points the one call at $R/bin/grep, which exits with a given code.

GREP_EXITS = [2, 126, 127]


def _failing_grep(router, tmp_path, call, rc):
    router.scratch_program(tmp_path, call, '"$R/bin/grep"' + call[len("grep"):])
    router.write("bin/grep", f"#!/usr/bin/busybox sh\nexit {rc}\n", mode=0o755)


@pytest.mark.parametrize("state", ["present", "absent"])
@pytest.mark.parametrize("rc", GREP_EXITS)
def test_service_running_failing_grep_is_error(router, tmp_path, rc, state):
    router.set_fake("ubus", out=UBUS_SERVICE)
    router.set_fake("jsonfilter", out="true\n")
    _failing_grep(router, tmp_path, "grep -q '^true$' \"$OUT\"", rc)
    res = router.probe("service-running", "dropbear", "any", state)
    assert ans(res, "service-running", "error"), (res.rc, res.out, res.err)


@pytest.mark.parametrize("rc", GREP_EXITS)
def test_ra_absent_failing_grep_is_error(router, tmp_path, rc):
    router.set_fake("ifstatus", out=IFSTATUS_BOTH)
    router.set_fake("ubus", out='{"ra":["eth0"]}\n')
    _failing_grep(router, tmp_path, 'grep -Fq "\\"$dev\\"" "$OUT"', rc)
    res = router.probe("ra-absent", "wan")
    assert ans(res, "ra-absent", "error"), (res.rc, res.out, res.err)


@pytest.mark.parametrize("spec", ["~-l", "!~-l"])
@pytest.mark.parametrize("rc", GREP_EXITS)
def test_proc_args_failing_grep_is_error(router, tmp_path, rc, spec):
    router.set_fake("pidof", out="111\n")
    router.write("proc/111/cmdline", NTPD_ARGV)
    _failing_grep(router, tmp_path, 'grep -Fq -e "$text" "$file"', rc)
    res = router.probe("proc-args", "ntpd", spec)
    assert ans(res, "proc-args", "error"), (res.rc, res.out, res.err)


@pytest.mark.parametrize("rc", [1, 2, 4, 255])
def test_iface_absent_with_ubus_failing_is_error(router, rc):
    router.set_fake("ifstatus", rc=rc)
    router.set_fake("ubus", rc=4)
    res = router.probe("iface-absent", "wan6")
    assert ans(res, "iface-absent", "error"), (res.rc, res.out, res.err)


@pytest.mark.parametrize("rc", [137, 143])
def test_iface_absent_with_a_killed_ubus_is_timeout(router, rc):
    router.set_fake("ifstatus", rc=1)
    router.set_fake("ubus", rc=rc)
    res = router.probe("iface-absent", "wan6")
    assert ans(res, "iface-absent", "timeout"), (res.rc, res.out, res.err)


def test_iface_absent_with_a_hanging_ubus_is_timeout(router):
    router.set_fake("ifstatus", rc=1)
    router.set_fake("ubus", sleep=30)
    res = router.probe("iface-absent", "wan6", timeout=25)
    assert ans(res, "iface-absent", "timeout"), (res.rc, res.out, res.err)


@pytest.mark.parametrize("rc", [1, 2])
def test_iface_absent_with_ubus_answering_is_ok(router, rc):
    router.set_fake("ifstatus", rc=rc)
    res = router.probe("iface-absent", "wan6")
    assert ans(res, "iface-absent"), (res.rc, res.out, res.err)
    assert router.calls() == ["ifstatus wan6", "ubus list network.interface"]
