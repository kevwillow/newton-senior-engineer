"""Tests that pin policy rules the other policy tests left unguarded.

Each test here was written for a hand-made mutant of ``newton_mcp/policy.py``
(a rule deleted, a condition flipped, an exemption widened) that every other
policy test let through.  The mutant table is in reports/policy-rule-mutants.md.
The test names say which rule they guard.  Where a test checks a reason code
and not "something fired", that is on purpose: several of these rules sit
next to a second rule that fires for the same input (path-option on a deleted
option, section-unidentified on an unnamed zone), and a test that only asked
for approval would pass with the rule removed.
"""

from types import SimpleNamespace

import pytest

from newton_mcp.policy import PROD_REASON, classify


def dev(profile="lab"):
    return SimpleNamespace(profile=profile, mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",))


def run(diff, batch="", device=None, **kwargs):
    return classify(device if device is not None else dev(), batch, diff, **kwargs)


def codes(result):
    return [reason.split(":", 1)[0] for reason in result["reasons"]]


def zone(name):
    """Router facts for an existing anonymous zone with a known name."""
    return {("firewall", "@zone[1]"): ("zone", name)}


def rule_facts():
    return {("firewall", "r"): ("rule", None)}


# ---- unknown-package / mgmt-config / exec-config tables ----

KNOWN_PACKAGES = [
    "dhcp", "dropbear", "firewall", "luci", "network", "rpcd", "system",
    "uhttpd", "upnpd", "wireless", "https-dns-proxy", "newton_wanhealth",
]


@pytest.mark.parametrize("package", KNOWN_PACKAGES)
def test_a_known_package_never_gets_the_unknown_package_reason(package):
    assert "unknown-package" not in codes(run(f"{package}.s.o='v'"))


def test_an_unknown_package_gets_the_unknown_package_reason():
    assert "unknown-package" in codes(run("bogus.s.o='v'"))


def test_ucitrack_is_both_exec_config_and_an_unknown_package():
    result = run("ucitrack.@network[0].exec='/etc/init.d/x reload'")
    assert "exec-config" in codes(result)
    assert "unknown-package" in codes(result)


# ---- default device settings ----

def test_a_device_with_no_profile_is_prod():
    result = run("dhcp.s.o='v'", device=SimpleNamespace(mgmt_interface="lan", mgmt_zone="lan"))
    assert result["reasons"] == [PROD_REASON]


def test_a_device_with_no_mgmt_interface_uses_lan():
    result = run("network.lan=interface", device=SimpleNamespace(profile="lab"))
    assert "mgmt-interface" in codes(result)


def test_a_device_with_no_mgmt_zone_uses_lan():
    diff = "firewall.z=zone\nfirewall.z.name='lan'\nfirewall.z.input='REJECT'\nfirewall.z.forward='REJECT'"
    assert "mgmt-zone" in codes(run(diff, device=SimpleNamespace(profile="lab")))


# ---- profile-prod: the writes flag ----

def test_prod_with_a_batch_and_no_diff_requires_approval():
    result = run("", batch="set dhcp.x.y=1", device=dev("prod"))
    assert result == {"requires_approval": True, "risk": "low", "reasons": [PROD_REASON]}


@pytest.mark.parametrize("batch", ["", "\n  \n", "# only a comment\n", "  # indented comment\n\n"])
def test_prod_with_nothing_to_write_needs_no_approval(batch):
    assert run("", batch=batch, device=dev("prod"))["requires_approval"] is False


# ---- wan-zone on an identified zone ----

@pytest.mark.parametrize("value", ["ACCEPT", "accept"])
def test_wan_zone_input_or_forward_accept_fires(value):
    for option in ("input", "forward"):
        result = run(f"firewall.@zone[1].{option}='{value}'", section_facts=zone("wan"))
        assert "wan-zone" in codes(result), (option, value, result["reasons"])


@pytest.mark.parametrize("value", ["DROP", "REJECT", "drop", "reject"])
def test_wan_zone_tightening_is_free(value):
    assert run(f"firewall.@zone[1].input='{value}'", section_facts=zone("wan"))["reasons"] == []


@pytest.mark.parametrize("option", ["output", "log", "log_limit", "mtu_fix", "masq", "masq6"])
def test_wan_zone_exempt_options_are_free(option):
    assert run(f"firewall.@zone[1].{option}='1'", section_facts=zone("wan"))["reasons"] == []


@pytest.mark.parametrize("option", ["network", "extra", "device", "subnet", "family", "masq_src", "masq_dest"])
def test_wan_zone_other_options_fire(option):
    assert "wan-zone" in codes(run(f"firewall.@zone[1].{option}='x'", section_facts=zone("wan")))


def test_deleting_an_exempt_option_on_a_wan_zone_fires():
    result = run("-firewall.@zone[1].log", section_facts=zone("wan"))
    assert any(r.startswith("wan-zone:") and "'log' deleted" in r for r in result["reasons"]), result["reasons"]


def test_a_change_to_the_wan_zone_section_itself_says_so():
    result = run("firewall.@zone[1]=zone", section_facts=zone("wan"))
    assert any(r.startswith("wan-zone:") and "the section itself" in r for r in result["reasons"]), result["reasons"]


# ---- zone name changes and names ----

def test_renaming_an_existing_zone_is_a_mgmt_zone_reason():
    result = run("firewall.@zone[1].name='guest2'", section_facts=zone("guest"))
    assert any(r.startswith("mgmt-zone:") and "name changes" in r for r in result["reasons"]), result["reasons"]


def test_deleting_the_name_option_is_not_a_name_change():
    result = run("-firewall.@zone[1].name", section_facts=zone("guest"))
    assert "mgmt-zone" not in codes(result)


def test_a_deleted_list_name_value_is_not_a_zone_name():
    result = run("firewall.@zone[1].name-='lan'", section_facts=zone("guest"))
    assert "mgmt-zone" not in codes(result)


def test_a_deleted_list_network_value_is_not_a_zone_network():
    result = run("firewall.@zone[1].network-='lan'", section_facts=zone("guest"))
    assert "mgmt-zone" not in codes(result)


def test_a_renamed_section_joins_its_old_group_for_the_zone_judgement():
    # the rename line and the follow-up line name different sections; only the
    # grouping by the old name lets the router fact (zone 'guest') apply.  The
    # seal prints a renamed anonymous section under its new name, so the fact
    # is keyed by 'wan' (policy.py, the renamed-section lookup)
    diff = "@firewall.@zone[0]=wan\nfirewall.wan.input='ACCEPT'"
    result = run(diff, section_facts={("firewall", "wan"): ("zone", "guest")})
    assert "zone-exposure" in codes(result)
    assert not any(r.startswith("section-unidentified:") and "firewall.wan" in r for r in result["reasons"])


def test_a_renamed_rule_keeps_the_rule_judgement_of_its_old_name():
    diff = "@firewall.@rule[0]=r2\nfirewall.r2.src='wan'\nfirewall.r2.target='DROP'"
    result = run(diff, section_facts={("firewall", "r2"): ("rule", None)})
    assert not any("r2" in r and r.startswith("section-unidentified:") for r in result["reasons"])


# ---- unidentified zone fail-safe ----

def test_unidentified_zone_forward_change_is_a_mgmt_zone_reason():
    assert "mgmt-zone" in codes(run("firewall.@zone[1].forward='DROP'"))


@pytest.mark.parametrize("option", ["log", "masq", "output"])
def test_unidentified_zone_with_accept_on_a_non_policy_option_is_not_wan_zone(option):
    assert "wan-zone" not in codes(run(f"firewall.@zone[1].{option}='ACCEPT'"))


def test_unidentified_zone_deleting_input_is_not_a_wan_zone_accept():
    assert "wan-zone" not in codes(run("-firewall.@zone[1].input"))


# ---- zone-exposure on an identified zone ----

def test_deleting_input_on_an_identified_zone_is_zone_exposure():
    assert "zone-exposure" in codes(run("-firewall.@zone[1].input", section_facts=zone("guest")))


@pytest.mark.parametrize("option", ["device", "subnet", "family", "extra", "extra_src", "extra_dest"])
def test_deleting_a_capture_option_is_zone_exposure(option):
    # changed after look 15: without its subnet a zone takes in more, and without its device that device follows the
    # defaults (both measured with the real fw4)
    assert "zone-exposure" in codes(run(f"-firewall.@zone[1].{option}", section_facts=zone("guest")))


@pytest.mark.parametrize("option", ["device", "subnet", "family", "extra", "extra_src", "extra_dest"])
def test_setting_a_capture_option_is_zone_exposure(option):
    assert "zone-exposure" in codes(run(f"firewall.@zone[1].{option}='x'", section_facts=zone("guest")))


# ---- forwarding ----

def test_forwarding_with_only_src_in_the_diff_fails_safe_on_the_unknown_dest():
    assert "forwarding-mgmt" in codes(run("firewall.@forwarding[0].src='guest'"))


def test_forwarding_with_an_unknown_src_is_wan_forwarding():
    assert "wan-forwarding" in codes(run("firewall.@forwarding[0].dest='guest'"))


# ---- rule ----

@pytest.mark.parametrize("diff", [
    "-firewall.r\nfirewall.r.src='wan'\nfirewall.r.target='DROP'",
    "^firewall.r=1\nfirewall.r.src='wan'\nfirewall.r.target='DROP'",
    "firewall.r.enabled='0'\nfirewall.r.src='wan'\nfirewall.r.target='DROP'",
])
def test_a_wan_rule_that_is_deleted_reordered_or_disabled_fires_even_with_a_drop_target(diff):
    assert "wan-rule" in codes(run(diff, section_facts=rule_facts()))


@pytest.mark.parametrize("line", ["firewall.r.enabled='1'", "firewall.r.enabled-='0'"])
def test_a_wan_drop_rule_that_stays_enabled_is_free_of_wan_rule(line):
    diff = f"{line}\nfirewall.r.src='wan'\nfirewall.r.target='DROP'"
    assert "wan-rule" not in codes(run(diff, section_facts=rule_facts()))


def test_deleting_the_src_of_a_rule_fails_safe():
    assert "wan-rule" in codes(run("-firewall.r.src", section_facts=rule_facts()))


# ---- defaults ----

def test_defaults_accept_deleted_with_the_value_shown_is_not_defaults_accept():
    assert "defaults-accept" not in codes(run("firewall.@defaults[0].input-='ACCEPT'"))


def test_defaults_accept_only_counts_input_and_forward():
    assert run("firewall.@defaults[0].output='ACCEPT'")["reasons"] == []


# ---- exec-option / upnp-on ----

def test_exec_option_names_belong_to_their_own_config():
    assert run("system.@system[0].dhcpscript='x'")["reasons"] == []
    assert run("dhcp.@dnsmasq[0].log_file='x'")["reasons"] == []


def test_upnp_option_deleted_with_the_value_shown_is_not_upnp_on():
    assert "upnp-on" not in codes(run("upnpd.config.enabled-='1'"))


def test_upnp_option_renamed_into_place_has_an_unknown_value_so_it_fires():
    assert "upnp-on" in codes(run("@upnpd.config.foo=enabled"))


# ---- path-option exemptions ----

@pytest.mark.parametrize("token", ["zz/24", "etc/24", "1/week", "10.0.0.0/24/etc/passwd", "10.0.0.0/8x", "//x"])
def test_path_option_exemption_shapes_that_look_close_but_are_paths_fire(token):
    assert "path-option" in codes(run(f"dhcp.x.y='{token}'")), token


@pytest.mark.parametrize("token", [
    "10.0.0.0/24", "fe80::/10", "2001:db8::1/128", "https://example.net/x", "http://example.net/x",
    "10/second", "10/minute", "10/hour", "10/day",
])
def test_path_option_exempt_shapes_are_free(token):
    assert run(f"dhcp.x.y='{token}'")["reasons"] == []


def test_path_option_checks_every_blank_separated_token_of_a_set_value():
    assert run("dhcp.s.o='10.0.0.0/24 192.168.0.0/16'")["reasons"] == []
    assert "path-option" in codes(run("dhcp.s.o='10.0.0.0/24 /etc/passwd'"))


def test_path_option_checks_every_blank_separated_token_of_a_deleted_value():
    values = {("dhcp", "s", "o"): "10.0.0.0/24 192.168.0.0/16"}
    assert run("-dhcp.s.o", deleted_values=values)["reasons"] == []
    values = {("dhcp", "s", "o"): "10.0.0.0/24 /etc/passwd"}
    assert "path-option" in codes(run("-dhcp.s.o", deleted_values=values))


@pytest.mark.parametrize("value", [["a b"], ("a", 5), 7, None])
def test_path_option_deleted_value_of_the_wrong_type_fails_safe(value):
    result = run("-dhcp.s.o", deleted_values={("dhcp", "s", "o"): value})
    assert any(r.startswith("path-option:") and "may have held a path" in r for r in result["reasons"]), result["reasons"]


WG_KEY = "yMnKy8zNzs/Q0dLT1NXW19jZ2tvc3d7f4OHi4+Tl5uc="


def test_a_deleted_wireguard_public_key_is_not_a_path():
    values = {("network", "peer", "public_key"): WG_KEY}
    result = run("-network.peer.public_key", deleted_values=values)
    assert not any("held a path" in reason for reason in result["reasons"]), result["reasons"]


def test_a_deleted_key_in_another_option_is_still_a_path():
    values = {("network", "peer", "other"): WG_KEY}
    result = run("-network.peer.other", deleted_values=values)
    assert any("held a path" in reason for reason in result["reasons"]), result["reasons"]


# ---- network sections ----

def test_a_typeless_section_whose_fact_names_the_mgmt_interface_is_mgmt_interface():
    result = run("network.x.proto='static'", section_facts={("network", "x"): (None, "lan")})
    assert "mgmt-interface" in codes(result)


def test_a_new_named_interface_other_than_the_mgmt_one_is_free():
    assert run("network.wan=interface")["reasons"] == []


# ---- ntp-server-open ----

def test_ntp_server_open_belongs_to_the_system_config_only():
    assert run("dhcp.t=timeserver\ndhcp.t.enable_server='1'")["reasons"] == []


def test_ntp_server_open_needs_a_timeserver_section():
    assert run("system.@system[0].enable_server='1'")["reasons"] == []


def test_an_empty_staged_ntp_interface_is_no_interface():
    diff = "system.ntp=timeserver\nsystem.ntp.enable_server='1'\nsystem.ntp.interface=''"
    assert "ntp-server-open" in codes(run(diff))


# ---- index shift (finding F-D) ----

INDEX_SHIFT = "selector next to a structural change"


def shifts(result):
    return [reason for reason in result["reasons"] if INDEX_SHIFT in reason]


@pytest.mark.parametrize("structural", [
    "dhcp.h1=host",                # a new section
    "-dhcp.@host[1]",              # a delete
    "@dhcp.@host[0]=newname",      # a rename
    "^dhcp.@host[0]=1",            # a reorder
])
def test_an_anonymous_selector_next_to_a_structural_change_of_its_type_fails_safe(structural):
    result = run(f"{structural}\ndhcp.@host[2].ip='1.2.3.4'")
    assert shifts(result), result["reasons"]
    assert result["risk"] == "critical"


def test_an_index_shift_alone_requires_approval_and_is_critical():
    result = run("dhcp.h1=host\ndhcp.@host[0].ip='1.2.3.4'")
    assert result["requires_approval"] is True
    assert result["risk"] == "critical"
    assert len(shifts(result)) == 1
    assert codes(result) == ["section-unidentified"]


def test_a_lone_structural_change_is_not_an_index_shift():
    assert not shifts(run("-dhcp.@host[0]"))
    assert not shifts(run("dhcp.h1=host"))


def test_a_lone_selector_is_not_an_index_shift():
    assert not shifts(run("dhcp.@host[0].ip='1.2.3.4'"))
    assert not shifts(run("dhcp.@host[0].ip='1.2.3.4'\ndhcp.@host[1].ip='1.2.3.5'"))


def test_a_named_option_line_next_to_a_structural_change_is_not_an_index_shift():
    # the named section h1 has no selector, so it cannot move under the change
    result = run("-dhcp.@host[0]\ndhcp.h1.ip='x'", section_facts={("dhcp", "h1"): ("host", None)})
    assert not shifts(result)


def test_the_index_shift_does_not_cross_configs():
    assert not shifts(run("dhcp.h1=host\nnetwork.@host[0].ip='1.2.3.4'"))


def test_the_index_shift_does_not_cross_section_types():
    assert not shifts(run("dhcp.h1=host\ndhcp.@dnsmasq[0].port='53'"))


# ---- section rename onto a name the same batch frees ----

COLLISION = "renamed onto"


def collides(result):
    return [reason for reason in result["reasons"] if COLLISION in reason]


def test_a_rename_onto_a_name_the_batch_deletes_fails_safe():
    result = run("@dhcp.a=b\n-dhcp.b")
    assert collides(result)
    assert result["risk"] == "critical"


def test_a_rename_onto_a_name_the_batch_renames_away_fails_safe():
    assert collides(run("@dhcp.a=b\n@dhcp.b=c"))


@pytest.mark.parametrize("diff", [
    "@dhcp.a=b\n-network.b",         # same name, other config
    "@dhcp.a=b\n-dhcp.c",            # other section
    "@dhcp.a=b\n-dhcp.b.ip",         # an option of the section, not the section
    "@dhcp.a=b\n@dhcp.c=d",          # an unrelated rename
    "@dhcp.a=a",                     # a rename onto itself frees nothing
    "dhcp.a=host\n-dhcp.host",       # a new-section line is not a rename
    "@dhcp.s.old=new\n-dhcp.new",    # an option rename is not a section rename
])
def test_a_rename_that_frees_no_name_is_not_a_collision(diff):
    assert not collides(run(diff)), diff


# ---- unparsed lines ----

@pytest.mark.parametrize("line", ["dhcp.a$b.x='1'", "dhcp.s.a-b='1'", "Dhcp.s.o='1'", "nodots", "dhcp.@host[x].o='1'"])
def test_a_line_that_does_not_parse_is_an_unparsed_change(line):
    result = run(line)
    assert "unparsed-change" in codes(result)
    assert result["risk"] == "critical"
