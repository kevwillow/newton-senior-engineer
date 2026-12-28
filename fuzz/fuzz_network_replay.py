#!/usr/bin/python3
"""Fuzz target: the replay of a plan's diff (newton_mcp.network_replay).

A config text goes to parse_show, a diff text to network_changes, and the lines
are replayed.  It checks five things:

- the replay does not crash: only ReplayError may come out;
- a section the diff does not touch stays as it was;
- the state before the plan stays what parse_show (or the router, asked by id)
  gave;
- replay() gives the same answer as the lines run one by one;
- the sections that come out are the ones a second implementation gives,
  openwrt/undo.py apply_batch, for the same lines written as a uci batch.

The last check is the only one that looks at what a touched section ends up
with.  It compares only when both implementations give a result, and only the
options the replay keeps.  Renames, reorders, cfg ids, sections read by id and
lines with no plain value are left out: the tests in mcp/tests cover those.
The fourth check runs the same code on both sides, and the fifth takes the diff
lines from the replay's own parser, so a clean run is no proof that the replay
is correct.

Random text almost never makes a diff, so most lines are built from templates
over a few names, and some are raw text.
"""

import copy
import sys

import atheris

with atheris.instrument_imports():
    from newton_mcp import network_replay as nr
    from newton_mcp import policy
    from newton_mcp.openwrt import undo

NAMES = ["lan", "wg0", "side", "home", "cfg0a1b2c", "cfg123456",
         "@route[0]", "@route[1]", "@route[2]", "@interface[0]", "@wireguard_wg0[0]"]
TYPES = ["interface", "route", "route6", "wireguard_wg0"]
OPTIONS = sorted(nr.KEPT) + ["gateway", "public_key", "note"]
VALUES = ["198.51.100.0/24", "198.51.100.7", "203.0.113.0", "255.255.255.0", "2001:db8::/32",
          "192.0.2.1/24 192.0.2.2/24", "0", "1", "", "route", "target", "side", "@route[0]"]


def text(fdp: atheris.FuzzedDataProvider) -> str:
    return fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 80))


def value(fdp: atheris.FuzzedDataProvider) -> str:
    return text(fdp) if fdp.ConsumeIntInRange(0, 7) == 7 else fdp.PickValueInList(VALUES)


def config_text(fdp: atheris.FuzzedDataProvider) -> str:
    """Mostly ``uci show network``: sections with their options, some lines raw."""
    lines = []
    for _ in range(fdp.ConsumeIntInRange(0, 6)):
        name = fdp.PickValueInList(NAMES)
        lines.append(f"network.{name}={fdp.PickValueInList(TYPES)}")
        for _ in range(fdp.ConsumeIntInRange(0, 4)):
            option = fdp.PickValueInList(OPTIONS)
            values = " ".join(f"'{value(fdp)}'" for _ in range(fdp.ConsumeIntInRange(1, 3)))
            lines.append(f"network.{name}.{option}={values}")
        if fdp.ConsumeIntInRange(0, 15) == 15:
            lines.append(text(fdp))
    return "".join(line + "\n" for line in lines)


def diff_line(fdp: atheris.FuzzedDataProvider) -> str:
    kind = fdp.ConsumeIntInRange(0, 11)
    section = "network." + fdp.PickValueInList(NAMES)
    option = f"{section}.{fdp.PickValueInList(OPTIONS)}"
    if kind == 0:
        return f"{section}='{fdp.PickValueInList(TYPES)}'"
    if kind == 1:
        return f"{option}='{value(fdp)}'"
    if kind == 2:
        return f"+{option}='{value(fdp)}'"
    if kind == 3:
        return f"-{option}='{value(fdp)}'"
    if kind == 4:
        return f"-{section}"
    if kind == 5:
        return f"-{option}"
    if kind == 6:
        return f"@{section}='{fdp.PickValueInList(NAMES + [value(fdp)])}'"
    if kind == 7:
        return f"@{option}='{fdp.PickValueInList(OPTIONS)}'"
    if kind == 8:
        return f"^{section}='{fdp.ConsumeIntInRange(0, 9)}'"
    if kind == 9:
        # lines no router prints whole: a value that is missing or masked, a mark in the wrong place
        head = fdp.PickValueInList(["", "-", "+", "@", "^"])
        tail = fdp.PickValueInList(["", "=", "=*****", "='*****'"])
        return head + fdp.PickValueInList([section, option]) + tail
    return text(fdp)


def check(run, pristine, given) -> None:
    for at, item in enumerate(run.items):
        if item.label is None and item.now != item.before:
            raise AssertionError("a section no line worked on has changed")
        if at < len(pristine):
            expected = pristine[at]
        else:
            expected = None if item.before is None else given[id(item.before)][1]
        if item.before != expected:
            raise AssertionError("the state before the plan has changed")


def batch_line(change) -> str | None:
    """The ``uci batch`` line that does what a diff line says, or None when the check leaves it out."""
    if change.op not in ("", "+", "-") or change.section.startswith("cfg"):
        return None
    path = f"network.{change.section}" + ("" if change.option is None else f".{change.option}")
    if change.value is None:
        return f"delete {path}" if change.op == "-" else None
    if "'" in change.value or (change.option is None and change.op != ""):
        return None
    verb = {"": "set", "+": "add_list", "-": "del_list"}[change.op]
    return f"{verb} {path}='{change.value}'"


def kept(options) -> dict:
    return {k: list(v) if isinstance(v, (list, tuple)) else v for k, v in options.items() if k in nr.KEPT}


def compare(config: str, changes) -> None:
    """The sections the lines leave, against what apply_batch leaves."""
    batch = [batch_line(change) for change in changes]
    if None in batch:
        return
    committed = nr.parse_show(config)
    start = [
        undo.Section(
            state.type,
            None if policy.ANON_SECTION_RE.fullmatch(name) else name,
            tuple((k, tuple(v) if isinstance(v, list) else v) for k, v in state.options.items()),
        )
        for name, state in committed
    ]
    run = nr._Replay(committed, lambda name: None,
                     any(policy.ANON_SECTION_RE.fullmatch(c.section) for c in changes))
    try:
        for change in changes:
            run.run(change)
        done = undo.apply_batch("network", start, batch)
    except (nr.ReplayError, undo.UndoError):
        return
    ours = [(i.now.type, i.name, kept(i.now.options)) for i in run.items if i.now is not None]
    theirs = [(s.type, s.name, kept(dict(s.options))) for s in done]
    if ours != theirs:
        raise AssertionError("the replay and apply_batch leave different sections")


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    config = config_text(fdp)
    diff = "".join(diff_line(fdp) + "\n" for _ in range(fdp.ConsumeIntInRange(0, 12)))
    changes = nr.network_changes(diff)
    try:
        committed = nr.parse_show(config)
    except nr.ReplayError:
        return
    # before the checks below: they take more of the data and may stop early
    compare(config, changes)

    held: dict = {}      # id the router was asked for -> the state it holds, or None
    given: dict = {}     # id() of each state handed out -> (that state, a copy of it)

    def by_id(name):
        if name not in held:
            held[name] = None
            if fdp.ConsumeBool():
                held[name] = nr.State(fdp.PickValueInList(TYPES), {
                    fdp.PickValueInList(sorted(nr.KEPT)): value(fdp) if fdp.ConsumeBool() else [value(fdp)]
                })
        state = copy.deepcopy(held[name])
        if state is not None:
            given[id(state)] = (state, copy.deepcopy(state))
        return state

    pristine = [state for _, state in copy.deepcopy(committed)]
    numbered = any(policy.ANON_SECTION_RE.fullmatch(c.section) for c in changes)
    run = nr._Replay(committed, by_id, numbered)
    refused = False
    for change in changes:
        try:
            run.run(change)
        except nr.ReplayError:
            refused = True
        check(run, pristine, given)
        if refused:
            break

    try:
        touched = nr.replay(changes, nr.parse_show(config), by_id)
    except nr.ReplayError:
        if not refused:
            raise AssertionError("replay() refused lines that run one by one") from None
        return
    if refused:
        raise AssertionError("replay() followed a line that is refused on its own")
    expected = [(i.label, i.before, i.now) for i in run.items
                if i.label is not None and (i.before is not None or i.now is not None)]
    if [(t.label, t.before, t.after) for t in touched] != expected:
        raise AssertionError("replay() does not give the sections the lines worked on")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
