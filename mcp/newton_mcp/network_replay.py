"""The network config as a plan leaves it: the router's own diff, replayed on the router's own config.

``uci changes`` lists what a plan did, line by line.  Judging those lines one
by one goes wrong as soon as two of them work on the same section: a section
deleted and made again, a name that moves in a rename, an ``@type[n]`` number
that shifts.  So the lines are run in order on ``uci show network``, the way
uci runs them, and the caller judges the sections that come out.

Only the options a route check needs are kept, so no key is held here.
Whatever the replay cannot follow raises ``ReplayError`` and the plan is
refused; nothing is guessed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from . import blast, policy

KEPT = frozenset({
    "target", "netmask", "ipaddr", "ip6addr", "allowed_ips", "route_allowed_ips", "disabled",
    "persistent_keepalive",
})
Value = str | list[str]

# the id uci gives an unnamed section; `uci show CONFIG` prints @type[n] for
# the same section, `uci show CONFIG.ID` prints the id
_ID_RE = re.compile(r"cfg[0-9a-f]{6}")


class ReplayError(Exception):
    """The diff does something the replay cannot follow."""


@dataclass
class State:
    """What one section holds: its type and the kept options."""

    type: str
    options: dict[str, Value] = field(default_factory=dict)


@dataclass
class Touched:
    """One section the plan touches.  ``before`` or ``after`` is None when it is not there.

    ``named`` holds the names of the options the diff names on it, never a
    value, ``^`` when the diff reorders it, ``@`` when it renames it and ``=``
    when it gives a section that was there another type.  ``alone`` is True when the
    diff touches no other section of the config, not even one it makes and
    deletes again.  None means not known, for both.
    """

    label: str
    before: State | None
    after: State | None
    named: frozenset[str] | None = None
    alone: bool | None = None


@dataclass
class _Item:
    name: str | None             # None for an unnamed section
    before: State | None
    now: State | None
    label: str | None = None     # the name the diff used first; None while untouched
    named: set[str] = field(default_factory=set)


def parse_show(text: str) -> list[tuple[str, State]]:
    """``uci show network`` as (name, state) pairs in the order of the file."""
    try:
        sections = blast.parse_uci_show(text, "network", keep=KEPT)
    except ValueError:
        raise ReplayError from None
    return [
        (name, State(section.type, dict(section.options)))
        for name, section in sections.items()
    ]


def network_changes(diff: str) -> list[policy.Change]:
    """The parsed lines of the ``network`` config in a diff, in order."""
    found = []
    for line in diff.splitlines():
        change = policy.parse_diff_line(line)
        if change is not None and change.parsed and change.config == "network":
            found.append(change)
    return found


def bare(text: str | None) -> str:
    """A name without the quotes uci may print around it."""
    text = text or ""
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1]
    return text


def _copy(state: State | None) -> State | None:
    if state is None:
        return None
    return State(state.type, {k: list(v) if isinstance(v, list) else v for k, v in state.options.items()})


class _Replay:
    def __init__(
        self,
        committed: Sequence[tuple[str, State]],
        by_id: Callable[[str], State | None],
        numbered: bool,
    ) -> None:
        self.items = [
            _Item(None if policy.ANON_SECTION_RE.fullmatch(name) else name, state, _copy(state))
            for name, state in committed
        ]
        self.by_id = by_id
        self.numbered = numbered     # the diff has an @type[n] name
        self.asked: set[str] = set()
        self.reordered = False

    def find(self, name: str) -> _Item | None:
        """The section a name means at this line of the diff."""
        live = [item for item in self.items if item.now is not None]
        number = policy.ANON_SECTION_RE.fullmatch(name)
        if number:
            if self.reordered:
                raise ReplayError
            same = [item for item in live if item.now is not None and item.now.type == number.group(1)]
            at = int(number.group(2))
            return same[at] if at < len(same) else None
        for item in live:
            if item.name == name:
                return item
        if _ID_RE.fullmatch(name) and name not in self.asked:
            self.asked.add(name)
            state = self.by_id(name)
            if state is not None:
                if self.numbered:
                    # the same section may also be named by its number
                    raise ReplayError
                item = _Item(name, state, _copy(state))
                self.items.append(item)
                return item
        return None

    def run(self, change: policy.Change) -> None:
        item = self.find(change.section)
        if change.option is None and change.op == "" and item is None:
            if policy.ANON_SECTION_RE.fullmatch(change.section):
                raise ReplayError
            item = _Item(change.section, None, State(""))
            self.items.append(item)
        if item is None or item.now is None:
            raise ReplayError
        if item.label is None:
            item.label = change.section
        if change.option is None:
            self._section(change, item, item.now)
        else:
            item.named.add(change.option)
            if change.op == "@":
                item.named.add(bare(change.value))
            _option(change, change.option, item.now.options)

    def _section(self, change: policy.Change, item: _Item, now: State) -> None:
        if change.op == "":
            if change.value is None or not policy.SECTION_TYPE_RE.fullmatch(change.value):
                # the masker hid the type
                raise ReplayError
            if item.before is not None and now.type != change.value:
                item.named.add("=")  # no uci option can be named this
            now.type = change.value
        elif change.op == "-":
            item.now = None
        elif change.op == "@":
            name = bare(change.value)
            if not policy.SECTION_NAME_RE.fullmatch(name) or self.find(name) is not None:
                raise ReplayError
            item.name = name
            item.named.add("@")      # nor this
        elif change.op == "^":
            self.reordered = True
            item.named.add("^")      # no uci option can be named this
        else:
            raise ReplayError


def _option(change: policy.Change, option: str, options: dict[str, Value]) -> None:
    if change.op == "@":
        name = bare(change.value)
        if name != option and name in options:
            # uci then holds the name twice: a set or a delete takes the first
            # copy, and the last one wins when the file is read again
            raise ReplayError
        value = options.pop(option, None)
        if name in KEPT:
            if value is None:
                # the value moves with the name, and it was not kept
                raise ReplayError
            options[name] = value
        return
    if option not in KEPT:
        return
    if change.op == "-" and change.value is None:
        options.pop(option, None)
        return
    if change.value is None:
        raise ReplayError
    held = options.get(option)
    if change.op == "":
        options[option] = change.value
    elif change.op == "+":
        items = held if isinstance(held, list) else [] if held is None else [held]
        options[option] = [*items, change.value]
    elif change.op == "-":
        # del_list takes whole items that are equal, and leaves a plain option alone.
        # `uci show` prints a list of one like a plain option, so a lone value may
        # or may not go: keep it where that can only refuse more
        if held == change.value and option in ("target", "netmask", "disabled"):
            raise ReplayError
        if isinstance(held, list):
            left = [value for value in held if value != change.value]
            if left:
                options[option] = left
            else:
                del options[option]
    else:
        raise ReplayError


def replay(
    changes: Sequence[policy.Change],
    committed: Sequence[tuple[str, State]],
    by_id: Callable[[str], State | None],
) -> list[Touched]:
    """The sections the changes touch, before and after them.

    ``by_id`` reads one section the router lists by its ``cfgXXXXXX`` id: its
    state, or None when the router does not hold it.
    """
    run = _Replay(
        committed, by_id, any(policy.ANON_SECTION_RE.fullmatch(c.section) for c in changes)
    )
    for change in changes:
        run.run(change)
    labelled = [(item.label, item) for item in run.items if item.label is not None]
    return [
        Touched(label, item.before, item.now, frozenset(item.named), len(labelled) == 1)
        for label, item in labelled
        if item.before is not None or item.now is not None
    ]


def words(options: Mapping[str, object], option: str) -> list[str]:
    """The words of an option, a list or a blank-separated text."""
    value = options.get(option)
    items = value if isinstance(value, (list, tuple)) else [value]
    return [word for item in items if isinstance(item, str) for word in item.split()]
