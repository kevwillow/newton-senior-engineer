"""The replay of a plan's diff on the router's network config."""

import random

import pytest

from newton_mcp import network_replay as nr
from newton_mcp.openwrt import undo

SHOW = """network.loopback=interface
network.loopback.ipaddr='127.0.0.1'
network.lan=interface
network.lan.ipaddr='192.168.1.1/24' '10.1.0.1/24'
network.lan.gateway='192.168.1.254'
network.@route[0]=route
network.@route[0].target='10.9.0.0/24'
network.@route[1]=route
network.@route[1].target='10.8.0.0/24'
network.side=route
network.side.target='10.7.0.0'
network.side.netmask='255.255.0.0'
"""


def run(*lines, by_id=lambda name: None):
    diff = "\n".join(lines) + "\n"
    return {
        t.label: t for t in nr.replay(nr.network_changes(diff), nr.parse_show(SHOW), by_id)
    }


def refused(*lines, **kw):
    with pytest.raises(nr.ReplayError):
        run(*lines, **kw)


def test_a_set_keeps_the_state_before_it():
    side = run("network.side.target='10.6.0.0'")["side"]
    assert side.before.options == {"target": "10.7.0.0", "netmask": "255.255.0.0"}
    assert side.after.options == {"target": "10.6.0.0", "netmask": "255.255.0.0"}


def test_a_deleted_option_is_gone():
    assert run("-network.side.netmask")["side"].after.options == {"target": "10.7.0.0"}


def test_a_section_made_again_starts_empty():
    touched = nr.replay(
        nr.network_changes("-network.side\nnetwork.side=route\nnetwork.side.target='10.5.0.0/24'\n"),
        nr.parse_show(SHOW), lambda name: None)
    assert [(t.label, t.after and t.after.options) for t in touched] == [
        ("side", None), ("side", {"target": "10.5.0.0/24"})]


def test_a_list_add_keeps_what_is_there():
    lan = run("+network.lan.ipaddr='10.2.0.1/24'")["lan"]
    assert lan.after.options["ipaddr"] == ["192.168.1.1/24", "10.1.0.1/24", "10.2.0.1/24"]
    # a plain option becomes the first item of the list
    side = run("+network.side.target='10.2.0.0'")["side"]
    assert side.after.options["target"] == ["10.7.0.0", "10.2.0.0"]


def test_a_list_delete_takes_one_item():
    lan = run("-network.lan.ipaddr='10.1.0.1/24'")["lan"]
    assert lan.after.options["ipaddr"] == ["192.168.1.1/24"]


def test_a_list_delete_of_a_lone_value_is_refused_where_keeping_it_could_hide_a_route():
    """`uci show` prints a list of one like a plain option, and uci treats the two differently."""
    refused("-network.side.netmask='255.255.0.0'")
    refused("-network.side.target='10.7.0.0'")
    # another value takes nothing from either kind
    assert run("-network.side.netmask='255.0.0.0'")["side"].after.options["netmask"] == "255.255.0.0"
    # an address that may be there still counts: that can only refuse more
    loop = run("-network.loopback.ipaddr='127.0.0.1'")["loopback"]
    assert loop.after.options == {"ipaddr": "127.0.0.1"}


def test_a_renamed_option_moves_its_value():
    side = run("@network.side.target='ip6addr'")["side"]
    assert side.after.options == {"ip6addr": "10.7.0.0", "netmask": "255.255.0.0"}
    # renamed away from the check: the old name is gone
    side = run("@network.side.netmask='note'")["side"]
    assert side.after.options == {"target": "10.7.0.0"}


def test_a_value_that_was_not_kept_cannot_be_renamed_into_place():
    refused("@network.lan.gateway='netmask'")
    # nor over a value that is there: the replay must not keep the old one
    refused("@network.lan.gateway='ipaddr'")


def test_a_number_counts_the_named_sections_too():
    assert run("network.@route[2].netmask='255.0.0.0'")["@route[2]"].before.options["target"] == "10.7.0.0"


@pytest.mark.parametrize("line", [
    "network.@route[9]=route",
    "network.@route[9].target='10.0.0.0/8'",
    "network.ghost.target='10.0.0.0/8'",
])
def test_a_line_on_a_section_that_is_not_there_is_refused(line):
    refused(line)


def test_a_line_with_no_value_is_refused():
    refused("+network.side.target")


@pytest.mark.parametrize("text", [
    "network.lan=interface\nnetwork.lan.note='a\nnetwork.lan.ipaddr=10.0.0.1'\n",
    "garbage\n",
])
def test_a_config_that_cannot_be_read_line_by_line_is_refused(text):
    with pytest.raises(nr.ReplayError):
        nr.parse_show(text)


# ---- which options the plan named (names only, never a value) -----------------


def test_every_option_the_plan_named_is_listed_kept_or_not():
    side = run("network.side.target='10.6.0.0'", "network.side.note='x'", "-network.side.netmask",
               "+network.side.extra='y'")["side"]
    assert side.named == {"target", "note", "netmask", "extra"}


def test_a_renamed_option_lists_both_names():
    assert run("@network.side.netmask='note'")["side"].named == {"netmask", "note"}


def test_a_section_restated_with_its_own_type_names_nothing():
    assert run("network.side='route'")["side"].named == set()


def test_a_renamed_or_retyped_section_is_marked():
    """Neither `@` nor `=` can be a uci option name."""
    assert run("@network.side='other'")["side"].named == {"@"}
    assert run("@network.side='other'", "@network.other='side'")["side"].named == {"@"}
    assert run("network.side='rule'")["side"].named == {"="}
    assert run("network.side='rule'", "network.side='route'")["side"].named == {"="}


def test_a_reordered_section_is_marked():
    """A `^` is no uci option name, so it cannot be mistaken for one."""
    assert run("^network.side=0")["side"].named == {"^"}


def test_a_section_made_again_lists_only_what_was_named_since():
    touched = nr.replay(
        nr.network_changes("network.side.note='x'\n-network.side\nnetwork.side=route\n"
                           "network.side.target='10.5.0.0/24'\n"),
        nr.parse_show(SHOW), lambda name: None)
    assert [(t.before is None, t.named) for t in touched] == [(False, {"note"}), (True, {"target"})]


# ---- whether one section is all the plan touches ------------------------------


@pytest.mark.parametrize("lines", [
    ["network.side.note='x'", "network.side.target='10.6.0.0'"],
    ["@network.side='other'", "network.other.note='x'"],
])
def test_a_plan_on_one_section_says_so(lines):
    assert [t.alone for t in run(*lines).values()] == [True]


@pytest.mark.parametrize("line", [
    "network.lan.note='x'",
    "-network.lan",
    "network.new=interface",
    "@network.lan='house'",
    "^network.lan=0",
])
def test_a_second_section_touched_in_any_way_is_seen(line):
    assert run("network.side.note='x'", line)["side"].alone is False


def test_a_section_made_and_deleted_again_still_counts_as_touched():
    """It is not in the result, and the plan touched it all the same."""
    touched = run("network.side.note='x'", "network.tmp=interface", "-network.tmp")
    assert list(touched) == ["side"]
    assert touched["side"].alone is False


def test_a_touched_section_built_without_the_facts_says_unknown():
    touched = nr.Touched("home", None, None)
    assert touched.named is None and touched.alone is None


def test_a_keepalive_is_kept_for_the_route_check():
    touched = nr.replay(
        nr.network_changes("network.lan.persistent_keepalive='25'\n"), nr.parse_show(SHOW), lambda name: None)
    assert touched[0].after.options["persistent_keepalive"] == "25"


# ---- the replay against a second implementation (openwrt/undo.py apply_batch) --

PAIR_TYPES = ("interface", "route", "route6", "wireguard_wg0")
PAIR_NAMES = ("lan", "wg0", "side", "home")
PAIR_OPTIONS = sorted(nr.KEPT) + ["gateway"]
PAIR_VALUES = ("198.51.100.0/24", "198.51.100.7", "255.255.255.0", "2001:db8::/32", "192.0.2.1/24", "0", "1")


def _config(rng):
    """``uci show network`` text and the names a line can use on it, anonymous ones numbered as uci does."""
    lines, names, seen = [], [], {}
    listed = []          # (name, option, value) of each list item, what a del_list can take
    free = list(PAIR_NAMES)
    for _ in range(rng.randint(0, 5)):
        kind = rng.choice(PAIR_TYPES)
        number = seen.get(kind, 0)
        seen[kind] = number + 1
        name = free.pop(rng.randrange(len(free))) if free and rng.random() < 0.6 else f"@{kind}[{number}]"
        names.append(name)
        lines.append(f"network.{name}={kind}")
        for option in rng.sample(PAIR_OPTIONS, rng.randint(0, 4)):
            values = [rng.choice(PAIR_VALUES) for _ in range(rng.choice((1, 1, 2, 3)))]
            lines.append(f"network.{name}.{option}=" + " ".join(f"'{v}'" for v in values))
            if len(values) > 1:
                listed += [(name, option, v) for v in values]
    return "".join(line + "\n" for line in lines), names, listed


def _pair(rng, names, listed):
    """One change, as a ``uci changes`` line and as the ``uci batch`` line that does the same."""
    section = "network." + rng.choice([*names, *PAIR_NAMES, "@route[0]", "@route[1]"])
    option = f"{section}.{rng.choice(PAIR_OPTIONS)}"
    value = f"'{rng.choice(PAIR_VALUES)}'"
    kind = rng.choice(PAIR_TYPES)
    if listed and rng.random() < 0.2:
        name, key, item = rng.choice(listed)
        return f"-network.{name}.{key}='{item}'", f"del_list network.{name}.{key}='{item}'"
    return rng.choice((
        (f"{option}={value}", f"set {option}={value}"),
        (f"+{option}={value}", f"add_list {option}={value}"),
        (f"-{option}={value}", f"del_list {option}={value}"),
        (f"-{option}", f"delete {option}"),
        (f"-{section}", f"delete {section}"),
        (f"{section}='{kind}'", f"set {section}='{kind}'"),
    ))


def _kept(options):
    return {k: list(v) if isinstance(v, (list, tuple)) else v for k, v in options.items() if k in nr.KEPT}


def _both(config, pairs):
    """The sections after the lines, from the replay and from apply_batch; None when one of them refuses."""
    committed = nr.parse_show(config)
    start = [
        undo.Section(
            state.type,
            None if name.startswith("@") else name,
            tuple((k, tuple(v) if isinstance(v, list) else v) for k, v in state.options.items()),
        )
        for name, state in committed
    ]
    run = nr._Replay(committed, lambda name: None, any("@" in diff for diff, _ in pairs))
    try:
        for change in nr.network_changes("".join(diff + "\n" for diff, _ in pairs)):
            run.run(change)
        done = undo.apply_batch("network", start, [batch for _, batch in pairs])
    except (nr.ReplayError, undo.UndoError):
        return None
    return (
        [(i.now.type, i.name, _kept(i.now.options)) for i in run.items if i.now is not None],
        [(s.type, s.name, _kept(dict(s.options))) for s in done],
    )


def test_the_replay_leaves_what_the_second_implementation_leaves():
    """The fuzz job does not run on this repo, so a fixed seed runs here."""
    rng = random.Random(1223)
    compared = {}
    cases = 0
    while cases < 2000:
        config, names, listed = _config(rng)
        pairs = [_pair(rng, names, listed) for _ in range(rng.randint(1, 4))]
        both = _both(config, pairs)
        if both is None:
            continue
        cases += 1
        for _, batch in pairs:
            verb = batch.split()[0]
            compared[verb] = compared.get(verb, 0) + 1
        assert both[0] == both[1], (config, pairs)
    # every verb took part, so agreement is not agreement on nothing
    assert set(compared) == {"set", "add_list", "del_list", "delete"} and min(compared.values()) > 100, compared


# ---- what a line may be --------------------------------------------------------


def _asking():
    """A by_id that holds a section under any id, and the ids it was asked for."""
    asked = []

    def by_id(name):
        asked.append(name)
        return nr.State("route", {"target": "10.4.0.0/24"})

    return by_id, asked


def test_a_section_the_config_does_not_list_is_read_by_its_id():
    by_id, asked = _asking()
    touched = run("network.cfg0a1b2c.target='10.5.0.0/24'", by_id=by_id)
    assert touched["cfg0a1b2c"].before.options == {"target": "10.4.0.0/24"}
    assert asked == ["cfg0a1b2c"]


@pytest.mark.parametrize("name", ["cfg0a1b2", "cfg0a1b2c3", "cfg0a1b2cz", "0a1b2c", "sid"])
def test_only_a_whole_uci_id_is_read_by_id(name):
    by_id, asked = _asking()
    refused(f"network.{name}.target='10.5.0.0/24'", by_id=by_id)
    assert asked == []


def test_an_id_is_asked_for_once_so_a_deleted_section_stays_gone():
    by_id, asked = _asking()
    refused("-network.cfg0a1b2c", "network.cfg0a1b2c.target='10.5.0.0/24'", by_id=by_id)
    assert asked == ["cfg0a1b2c"]


def test_a_blank_line_in_the_diff_is_passed_over():
    assert list(run("", "network.side.note='x'", "")) == ["side"]


def test_every_kept_option_is_read_from_the_config():
    show = "network.p=wireguard_wg0\n" + "".join(f"network.p.{option}='v'\n" for option in sorted(nr.KEPT))
    assert nr.parse_show(show) == [("p", nr.State("wireguard_wg0", dict.fromkeys(nr.KEPT, "v")))]


@pytest.mark.parametrize("lines", [
    ["-network.ghost"],               # a delete makes no section
    ["network.side"],                 # a section line with no type
    ["@network.side"],                # a rename with no name
    ["@network.side='a.b'"],          # nor with a name uci does not take
    ["+network.side"],                # a section has no list to add to
    ["^network.side.target='1'"],     # an option has no place to move to
    ["network.@interface[1].disabled='1'", "-network.@interface[1].disabled='1'"],
])
def test_a_line_the_replay_cannot_follow_is_refused(lines):
    refused(*lines)


def test_an_option_the_check_does_not_need_is_never_held():
    side = run("network.side.metric='x'", "+network.side.note='y'")["side"]
    assert side.after.options == {"target": "10.7.0.0", "netmask": "255.255.0.0"}


@pytest.mark.parametrize("value", ["'ip6addr'", "''ip6addr''"])
def test_a_new_option_name_is_read_without_its_quotes(value):
    side = run(f"@network.side.target={value}")["side"]
    assert side.named == {"target", "ip6addr"}
    assert side.after.options["ip6addr"] == "10.7.0.0"


def test_a_new_section_name_is_read_without_its_quotes():
    touched = run("@network.side=''other''", "network.other.note='x'")
    assert list(touched) == ["side"]


@pytest.mark.parametrize("given, name", [
    (None, ""), ("", ""), ("'", "'"), ("''", ""), ("'lan'", "lan"), ("'lan", "'lan"), ("lan'", "lan'"),
])
def test_bare_takes_only_a_pair_of_quotes(given, name):
    assert nr.bare(given) == name


@pytest.mark.parametrize("value", ["a  b\tc", ["a b", "c"], ("a b", "c")])
def test_words_reads_a_text_a_list_and_a_tuple(value):
    assert nr.words({"o": value}, "o") == ["a", "b", "c"]


# ---- which of several ----------------------------------------------------------


def test_a_number_over_nine_means_that_section():
    show = "".join(f"network.@route[{n}]=route\nnetwork.@route[{n}].target='10.{n}.0.0/16'\n" for n in range(12))
    [touched] = nr.replay(nr.network_changes("network.@route[11].note='x'\n"), nr.parse_show(show), lambda name: None)
    assert touched.before.options == {"target": "10.11.0.0/16"}


def test_a_rename_onto_an_option_that_is_there_is_not_followed():
    """uci then holds ``target`` twice (measured, 74f6277a): no one value stands for it."""
    refused("network.side.ip6addr='fd00::/64'", "@network.side.ip6addr='target'")


def test_a_renamed_list_keeps_every_item():
    lan = run("@network.lan.ipaddr='ip6addr'")["lan"]
    assert lan.after.options == {"ip6addr": ["192.168.1.1/24", "10.1.0.1/24"]}


def test_a_renamed_section_keeps_what_was_named_before():
    assert run("network.side.note='x'", "@network.side='other'")["side"].named == {"note", "@"}


def test_a_list_delete_takes_every_equal_item():
    lan = run("+network.lan.ipaddr='10.1.0.1/24'", "-network.lan.ipaddr='10.1.0.1/24'")["lan"]
    assert lan.after.options["ipaddr"] == ["192.168.1.1/24"]


@pytest.mark.parametrize("line", [
    "firewall.cfg0a1b2c.target='x'",
    "networks.side.target='10.0.0.0/8'",       # a config whose name starts with network
])
def test_a_line_of_another_config_does_not_end_the_diff_or_join_it(line):
    touched = run(line, "network.side.note='x'")
    assert list(touched) == ["side"]
    assert touched["side"].after.options["target"] == "10.7.0.0"


def test_a_name_that_starts_like_a_section_is_another_section():
    refused("network.side2.note='x'")


def test_an_option_that_starts_like_a_kept_one_is_not_kept():
    assert run("network.side.target_old='x'")["side"].after.options == {"target": "10.7.0.0", "netmask": "255.255.0.0"}
    assert run("@network.side.netmask='target_old'")["side"].after.options == {"target": "10.7.0.0"}


def test_a_reorder_of_one_type_stops_the_numbers_of_every_type():
    refused("^network.lan=0", "network.@route[0].note='x'")
