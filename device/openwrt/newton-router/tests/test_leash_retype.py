"""A retyped section is judged by its committed type as well as by its staged one,
and the sealed output says so in a `section-was` line.

Each scenario is a (name, committed_config, ops, expect, was) tuple replayed through
`seal` in two naming modes (`index`, `id`), the way `test_leash_extra.py` does. The
test asserts the program's leash code set EQUALS `expect` (exact), matches the
model's `scn.expected()`, that the `section-was` lines are exactly `was`, and that
the `approval required` / `approval not-required` line follows the rule of design 5.3.

The last four tests cover the type a batch's own `cfg.sec=TYPE` line declares: a
section deleted and recreated, or retyped through a selector that no longer resolves,
has no staged type for the leash to read, so the declared type is judged too.

The tests after them cover the shapes the leash does not try to judge exactly: a
section the batch deletes and recreates, and a section whose type line names it by a
`@TYPE[N]` selector. Neither view of such a section can be trusted to say what it is
now, so it needs approval as an unidentified section; every code that fired for it
before still fires. Two of them pin the output of a plain delete and of an
option-only change to a selector, which this does not move.
"""
import copy
from types import SimpleNamespace

import pytest

from leash_corpus import base_config
from leash_model import Scenario, Sec


def _codes(res):
    return {l.split()[1] for l in res.out.splitlines() if l.startswith("leash ")}


def _section_was(res):
    return [l for l in res.out.splitlines() if l.startswith("section-was ")]


def _approval(res):
    return [l for l in res.out.splitlines() if l.startswith("approval ")]


def _block(res):
    """The sealed plan lines: everything between `profile` and `approval`."""
    return res.out.splitlines()[5:-2]


def _commit(extra_per_cfg=None):
    cfg = copy.deepcopy(base_config())
    if extra_per_cfg:
        for cfg_name, mutate in extra_per_cfg.items():
            mutate(cfg)
    return cfg


def _add_named_bridge_device(cfg):
    cfg["network"].append(
        Sec("device", "br_lan", name="br-lan", type="bridge", ports=["lan1", "lan2"])
    )


def _add_bridge_vlan(cfg):
    cfg["network"].append(Sec("bridge-vlan", "vlan10", device="br-lan", vlan="10"))


def _add_named_mgmt_zone(cfg):
    cfg["firewall"].append(
        Sec("zone", "lanzone", name="lan", network=["lan"], input="ACCEPT",
            output="ACCEPT", forward="ACCEPT")
    )


RETYPES = [
    (
        "mgmt interface retyped",
        lambda: _commit(),
        [("retype", "network", "lan", "foo")],
        {"mgmt-interface"},
        ["section-was network lan interface"],
    ),
    (
        "bridge device retyped",
        lambda: _commit({"network": _add_named_bridge_device}),
        [("retype", "network", "br_lan", "interface")],
        {"bridge-member"},
        ["section-was network br_lan device"],
    ),
    (
        "bridge-vlan retyped",
        lambda: _commit({"network": _add_bridge_vlan}),
        [("retype", "network", "vlan10", "interface")],
        {"bridge-member"},
        ["section-was network vlan10 bridge-vlan"],
    ),
    (
        "mgmt zone retyped",
        lambda: _commit({"firewall": _add_named_mgmt_zone}),
        [("retype", "firewall", "lanzone", "foo")],
        {"mgmt-zone", "firewall-type"},
        ["section-was firewall lanzone zone"],
    ),
]


@pytest.mark.parametrize(
    "name, commit_fn, ops, expect, was",
    RETYPES,
    ids=[e[0] for e in RETYPES],
)
@pytest.mark.parametrize("mode", ["index", "id"])
def test_retype_is_judged_by_the_committed_type(router, name, commit_fn, ops, expect, was, mode):
    router.use_leash_uci()
    scn = Scenario(commit_fn(), ops, profile="lab", mode=mode)
    model = scn.expected()
    assert model == expect, (
        f"{name} [{mode}]: model disagrees with hand expectation; "
        f"hand={sorted(expect)} model={sorted(model)}"
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"{name} [{mode}]: rc={res.rc} err={res.err}"
    got = _codes(res)
    assert got == expect, (
        f"{name} [{mode}]: got={sorted(got)} expect={sorted(expect)}"
    )
    assert _section_was(res) == was, (
        f"{name} [{mode}]: section-was={_section_was(res)} want={was}"
    )
    want_approval = "approval required" if expect else "approval not-required"
    assert _approval(res) == [want_approval], (
        f"{name} [{mode}]: approval={_approval(res)} want=[{want_approval}]"
    )


def test_unchanged_type_keeps_the_base_output(router):
    """A section whose type does not change: no `section-was` line, and the
    sealed lines are the ones the program printed before this change."""
    router.use_leash_uci()
    scn = Scenario(base_config(), [("set", "network", "lan", "ipaddr", "192.168.9.1")])
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, "")
    assert _section_was(res) == [], _section_was(res)
    assert _block(res) == [
        "section network lan interface -",
        "leash mgmt-interface network.lan",
    ], _block(res)


def test_new_section_has_no_section_was_line(router):
    """A brand-new section has no committed type: nothing to say it was."""
    router.use_leash_uci()
    scn = Scenario(base_config(), [
        ("newsec", "network", Sec("interface", None, proto="static"), "newnet"),
    ])
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, "")
    assert _section_was(res) == [], _section_was(res)
    assert _codes(res) == scn.expected() == set(), _codes(res)
    assert _approval(res) == ["approval not-required"]


def test_deleted_section_has_no_section_was_line(router):
    """A deleted section has no staged type: nothing to say it was."""
    router.use_leash_uci()
    scn = Scenario(base_config(), [("delsec", "network", "guest")])
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, "")
    assert _section_was(res) == [], _section_was(res)
    assert _codes(res) == scn.expected() == set(), _codes(res)
    assert _approval(res) == ["approval not-required"]


def _raw(changes, staged=None, committed=None, full_firewall=None, profile="lab", zones=None):
    """A hand-built uci answer set in place of a Scenario, the way
    `test_leash_format.py` builds one: the simulator cannot name a committed
    section by an anonymous selector it does not print."""
    z = {"mgmt-interface": "lan", "mgmt-zone": "lan", "wan-zone": ["wan"]}
    z.update(zones or {})
    built = dict(
        changes=changes, staged=staged or {}, committed=committed or {},
        full_firewall=full_firewall or [],
    )
    return SimpleNamespace(profile=profile, zones=z, build=lambda: built)


@pytest.mark.parametrize("mode", ["index", "id"])
def test_delete_then_recreate_is_judged_by_the_declared_type(router, mode):
    """`-network.guest` then `network.guest=device` over a committed `interface`:
    the group is deleted, so no staged view of it reaches the leash; the type the
    batch's own line declares is judged, and the committed type is reported. A
    section deleted and recreated in one batch is also unidentified (fails closed)."""
    router.use_leash_uci()
    scn = Scenario(base_config(), [
        ("delsec", "network", "guest"),
        ("newsec", "network", Sec("device", None), "guest"),
    ], profile="lab", mode=mode)
    model = scn.expected()
    assert model == {"bridge-member"}, (
        f"[{mode}]: model disagrees with hand expectation; "
        f"hand=['bridge-member'] model={sorted(model)}"
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"[{mode}]: rc={res.rc} err={res.err}"
    assert _block(res) == [
        "section network guest interface -",
        "section-was network guest interface",
        "leash bridge-member network.guest",
        "leash section-unidentified network.guest",
    ], _block(res)
    assert _codes(res) == {"bridge-member", "section-unidentified"}, sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_anonymous_retype_is_judged_by_the_declared_type(router):
    """`network.@interface[0]=device` over a sole committed interface `lan`: the
    staged `uci show network.@interface[0]` no longer resolves after the type
    change, so the staged type never reaches the leash and the declared type is
    what tells it the section is now a device. A type line through a selector is
    also unidentified (fails closed)."""
    router.use_leash_uci()
    scn = _raw(
        ["network.@interface[0]=device"],
        committed={"network.@interface[0]": [
            "network.lan=interface",
            "network.lan.proto='static'",
            "network.lan.ipaddr='192.168.1.1'",
            "network.lan.device='br-lan'",
        ]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    got = _codes(res)
    assert got == {"bridge-member", "mgmt-interface", "section-unidentified"}, sorted(got)
    assert _approval(res) == ["approval required"], _approval(res)


@pytest.mark.parametrize("mode", ["index", "id"])
def test_delete_then_recreate_of_a_zone_keeps_the_zone_codes(router, mode):
    """`-firewall.lanzone` then `firewall.lanzone=rule` over a committed zone
    named lan: the declared type is judged as well, and the codes of the zone it
    was still fire, and the recreate is unidentified as well (fails closed)."""
    router.use_leash_uci()
    scn = Scenario(_commit({"firewall": _add_named_mgmt_zone}), [
        ("delsec", "firewall", "lanzone"),
        ("newsec", "firewall", Sec("rule", None), "lanzone"),
    ], profile="lab", mode=mode)
    model = scn.expected()
    assert model == {"mgmt-zone"}, (
        f"[{mode}]: model disagrees with hand expectation; "
        f"hand=['mgmt-zone'] model={sorted(model)}"
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"[{mode}]: rc={res.rc} err={res.err}"
    assert _block(res) == [
        "section firewall lanzone zone lan",
        "section-was firewall lanzone zone",
        "leash mgmt-zone firewall.lanzone",
        "leash section-unidentified firewall.lanzone",
    ], _block(res)
    assert _codes(res) == {"mgmt-zone", "section-unidentified"}, sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


@pytest.mark.parametrize("mode", ["index", "id"])
def test_plain_new_section_declared_type_is_judged_once(router, mode):
    """`network.newdev=device` with nothing committed: the staged view already
    shows the declared type, so it is judged once and nothing says it was."""
    router.use_leash_uci()
    scn = Scenario(base_config(), [
        ("newsec", "network", Sec("device", None), "newdev"),
    ], profile="lab", mode=mode)
    model = scn.expected()
    assert model == {"bridge-member"}, (
        f"[{mode}]: model disagrees with hand expectation; "
        f"hand=['bridge-member'] model={sorted(model)}"
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"[{mode}]: rc={res.rc} err={res.err}"
    assert _block(res) == [
        "section network newdev device -",
        "leash bridge-member network.newdev",
    ], _block(res)
    assert _section_was(res) == [], _section_was(res)
    assert _approval(res) == ["approval required"], _approval(res)


ZONE_SCRATCH_COMMITTED = {
    "firewall.scratch": [
        "firewall.scratch=zone",
        "firewall.scratch.name='guest'",
    ],
}

SOLE_INTERFACE_COMMITTED = {
    "network.@interface[0]": [
        "network.lan=interface",
        "network.lan.proto='static'",
        "network.lan.ipaddr='192.168.1.1'",
        "network.lan.device='br-lan'",
    ],
}


def test_deleted_then_recreated_zone_needs_approval_as_unidentified(router):
    """`-firewall.scratch` then `firewall.scratch=rule` with `src='wan'` and
    `target='ACCEPT'` over a committed zone named guest: neither view of the
    section can be trusted to say what it is now, so the section needs approval
    as an unidentified one."""
    router.use_leash_uci()
    scn = _raw(
        [
            "-firewall.scratch",
            "firewall.scratch=rule",
            "firewall.scratch.src='wan'",
            "firewall.scratch.target='ACCEPT'",
        ],
        staged={"firewall.scratch": [
            "firewall.scratch=rule",
            "firewall.scratch.src='wan'",
            "firewall.scratch.target='ACCEPT'",
        ]},
        committed=ZONE_SCRATCH_COMMITTED,
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "section-unidentified" in _codes(res), sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_deleted_then_recreated_system_section_needs_approval_as_unidentified(router):
    """`-system.scratch` then `system.scratch=timeserver` with
    `enable_server='1'` over a committed `system` section: the section the batch
    recreates is not judged exactly, so it needs approval as an unidentified
    one."""
    router.use_leash_uci()
    scn = _raw(
        [
            "-system.scratch",
            "system.scratch=timeserver",
            "system.scratch.enable_server='1'",
        ],
        staged={"system.scratch": [
            "system.scratch=timeserver",
            "system.scratch.enable_server='1'",
        ]},
        committed={"system.scratch": [
            "system.scratch=system",
        ]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "section-unidentified" in _codes(res), sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_deleted_then_recreated_redirect_keeps_wan_redirect(router):
    """`-firewall.r`, `firewall.r=redirect`, `firewall.r.src='lan'` over a
    committed redirect with no `src`: the code the committed view and the
    batch's own values give still fires, and the unidentified section is added
    to it."""
    router.use_leash_uci()
    scn = _raw(
        [
            "-firewall.r",
            "firewall.r=redirect",
            "firewall.r.src='lan'",
        ],
        staged={"firewall.r": [
            "firewall.r=redirect",
            "firewall.r.src='lan'",
        ]},
        committed={"firewall.r": [
            "firewall.r=redirect",
            "firewall.r.target='DNAT'",
        ]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "leash wan-redirect firewall.r" in res.out.splitlines(), res.out
    assert "section-unidentified" in _codes(res), sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_deleted_then_recreated_defaults_keeps_defaults_accept(router):
    """`-firewall.d`, `firewall.d=defaults`, `firewall.d.input='ACCEPT'`,
    `firewall.d.input='DROP'` over a committed defaults with `input='DROP'`: the
    code the batch's own values give still fires, and the unidentified section
    is added to it."""
    router.use_leash_uci()
    scn = _raw(
        [
            "-firewall.d",
            "firewall.d=defaults",
            "firewall.d.input='ACCEPT'",
            "firewall.d.input='DROP'",
        ],
        staged={"firewall.d": [
            "firewall.d=defaults",
            "firewall.d.input='DROP'",
        ]},
        committed={"firewall.d": [
            "firewall.d=defaults",
            "firewall.d.input='DROP'",
        ]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "leash defaults-accept firewall.d" in res.out.splitlines(), res.out
    assert "section-unidentified" in _codes(res), sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_selector_type_line_needs_approval_as_unidentified(router):
    """`network.@interface[0]=device` over a sole committed interface `lan` with
    the staged view empty: the type line names its section by a selector, so the
    section is not judged exactly and needs approval as an unidentified one; the
    codes of the interface it was still fire and the type it had is reported."""
    router.use_leash_uci()
    scn = _raw(
        ["network.@interface[0]=device"],
        committed=SOLE_INTERFACE_COMMITTED,
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    got = _codes(res)
    assert "section-unidentified" in got, sorted(got)
    assert "mgmt-interface" in got, sorted(got)
    assert _section_was(res) == ["section-was network lan interface"], _section_was(res)
    assert _approval(res) == ["approval required"], _approval(res)


def test_plain_delete_of_a_named_section_keeps_the_base_output(router):
    """A named section the batch only deletes: nothing recreates it, so the
    sealed lines are the ones the program printed before this change."""
    router.use_leash_uci()
    scn = _raw(["-firewall.scratch"], committed=ZONE_SCRATCH_COMMITTED)
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert _block(res) == [
        "section firewall scratch zone guest",
    ], _block(res)
    assert _codes(res) == set(), sorted(_codes(res))
    assert _approval(res) == ["approval not-required"], _approval(res)


def test_option_only_change_to_a_selector_keeps_the_base_output(router):
    """`network.@interface[0].mtu='1400'` with no other structural line: an
    option line is not a type line, so the sealed lines are the ones the program
    printed before this change."""
    router.use_leash_uci()
    scn = _raw(
        ["network.@interface[0].mtu='1400'"],
        committed=SOLE_INTERFACE_COMMITTED,
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert _block(res) == [
        "section network lan interface -",
        "leash mgmt-interface network.lan",
    ], _block(res)
    assert _approval(res) == ["approval required"], _approval(res)


RENAMED_AWAY_CASES = [
    (
        "firewall",
        ["@firewall.z=old", "firewall.z=rule", "firewall.z.src='wan'", "firewall.z.target='ACCEPT'"],
        {"firewall.old": ["firewall.old=zone", "firewall.old.name='guest'"]},
        {"firewall.z": ["firewall.z=zone", "firewall.z.name='guest'"]},
    ),
    (
        "network",
        ["@network.r=old", "network.r=route", "network.r.interface='lan'", "network.r.target='10.0.0.0/8'"],
        {"network.old": ["network.old=interface", "network.old.proto='static'"]},
        {"network.r": ["network.r=interface", "network.r.proto='static'"]},
    ),
    (
        "system",
        ["@system.n=old", "system.n=timeserver", "system.n.enable_server='1'"],
        {"system.old": ["system.old=system"]},
        {"system.n": ["system.n=system"]},
    ),
]


@pytest.mark.parametrize("cfg,changes,staged,committed", RENAMED_AWAY_CASES, ids=[c[0] for c in RENAMED_AWAY_CASES])
def test_new_section_under_a_renamed_away_name_needs_approval(router, cfg, changes, staged, committed):
    """A section renamed away, then a new section made under its old name by a
    type line: the staged lines under the old name are dropped (they belong to
    the rename), so neither view shows the new section's options. It is not
    judged exactly and needs approval as an unidentified section."""
    router.use_leash_uci()
    scn = _raw(changes, staged=staged, committed=committed)
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "section-unidentified" in _codes(res), sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_a_rename_alone_keeps_the_base_output(router):
    """A rename with no type line: nothing is recreated, so no section is
    marked unidentified by the rename."""
    router.use_leash_uci()
    scn = _raw(
        ["@firewall.z=old"],
        staged={"firewall.old": ["firewall.old=zone", "firewall.old.name='guest'"]},
        committed={"firewall.z": ["firewall.z=zone", "firewall.z.name='guest'"]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "section-unidentified" not in _codes(res), sorted(_codes(res))


def test_a_new_section_renamed_onto_a_renamed_away_name_needs_approval(router):
    """`z` renamed away, a new timeserver made as `new`, then `new` renamed onto
    `z`: the staged lines under `z` are dropped with the first rename, so the new
    timeserver is in no view. A batch that renames a section and also declares a
    section type in the same config is not judged exactly: the sections it renames
    or types need approval as unidentified ones."""
    router.use_leash_uci()
    scn = _raw(
        [
            "@system.z=old",
            "system.new=timeserver",
            "system.new.enable_server='1'",
            "@system.new=z",
        ],
        staged={
            "system.old": ["system.old=system"],
            "system.z": ["system.z=timeserver", "system.z.enable_server='1'"],
        },
        committed={"system.z": ["system.z=system"]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "section-unidentified" in _codes(res), sorted(_codes(res))
    assert _approval(res) == ["approval required"], _approval(res)


def test_a_rename_and_a_type_line_in_other_configs_stay_apart(router):
    """A rename in firewall and a new section in dhcp: the rule is per config, so
    the rename alone marks nothing unidentified."""
    router.use_leash_uci()
    scn = _raw(
        ["@firewall.z=old", "dhcp.laptop=host", "dhcp.laptop.ip='192.168.50.10'"],
        staged={
            "firewall.old": ["firewall.old=zone", "firewall.old.name='guest'"],
            "dhcp.laptop": ["dhcp.laptop=host", "dhcp.laptop.ip='192.168.50.10'"],
        },
        committed={"firewall.z": ["firewall.z=zone", "firewall.z.name='guest'"]},
    )
    res = router.sealed_scenario(scn)
    assert (res.rc, res.err) == (0, ""), f"rc={res.rc} err={res.err}"
    assert "section-unidentified" not in _codes(res), sorted(_codes(res))
