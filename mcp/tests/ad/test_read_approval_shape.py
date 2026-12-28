"""The shape of an approval file that the recipe flow reads (1.6.2).

``recipe_apply._read_approval`` returns any JSON object it can decode.  It
does not look at the keys, the depth or the size of the file.  The checks
after it read named keys only (``recipe_id``, ``device``, ``nbf``, ``exp``,
``steps`` and, in every entry of ``steps``, ``plan_id``, ``token`` and
``digest``).  These tests prove, through the public functions the tools
call (``apply_recipe``, ``recipe_status``, ``abort_recipe``), that no
approval file of a strange shape changes what the run decides:

- an extra key, however deep, is never read, so the run is the same run;
- a named key that holds the wrong thing is refused with the words of a
  mismatch, and nothing is sent;
- a file that cannot be decoded is "not approved", and nothing is sent;
- a huge file is read once and decides nothing.

The depth at which the JSON decoder gives up follows the stack of the
machine on Python 3.14, so no test here relies on the real decoder to
raise.  The path of a decoder that gives up is forced with a stand-in for
``json.loads``; the real decoder is run on a deep file too, and the test
accepts both of its answers, because both are safe.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

import pytest

# The lab, the fake sender and the recipe builders live with the write tests.
_WRITE_TESTS = str(Path(__file__).resolve().parent / "write")
if _WRITE_TESTS not in sys.path:
    sys.path.insert(0, _WRITE_TESTS)

import harness  # noqa: E402
from test_recipe_apply import (  # type: ignore[import-not-found]  # noqa: E402
    Fake,
    FakeClock,
    RECIPE_ID,
    _apply_recipe,
    _approval,
    _devices,
    _lab,
    _now,
    _record,
)

from newton_mcp.ad.write import recipe_apply, store  # noqa: E402
from newton_mcp.ad.write.errors import WriteError  # noqa: E402

#: How deep the deep values are.  Past the limit of the decoder on 3.12.
DEPTH = 5000

#: The stand-in for a deep value in the text of a file.
MARK = "@@DEEP@@"

NOT_APPROVED = recipe_apply.NOT_APPROVED
MISMATCH = recipe_apply.APPROVAL_MISMATCH


@pytest.fixture(autouse=True)
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state directory of the test."""
    root = tmp_path / "state"
    monkeypatch.setenv("NEWTON_STATE_DIR", str(root))
    return root


def _deep(depth: int = DEPTH, *, kind: str = "dict") -> str:
    """The text of a value nested ``depth`` levels deep."""
    if kind == "list":
        return "[" * depth + "1" + "]" * depth
    return '{"a":' * depth + "1" + "}" * depth


class Setup:
    """One lab, one record and one approval, written to the disk.

    ``mutate`` edits the approval as a Python object before it is
    written; ``deep`` is the text that replaces every ``MARK`` string in
    the file, so a value that is too deep for ``json.dumps`` can still be
    written.  ``raw`` is the exact content of the approval file.
    """

    def __init__(
        self,
        mutate: Callable[[dict[str, Any]], None] | None = None,
        deep: str | None = None,
        raw: bytes | None = None,
    ) -> None:
        self.lab = _lab()
        self.devices = _devices(self.lab)
        self.record = _record(self.lab, self.devices)
        self.approval = _approval(self.record)
        if mutate is not None:
            mutate(self.approval)
        self.fake = Fake(self.lab)
        self.clock = FakeClock()
        store.write_json(store.recipe_path(RECIPE_ID), dict(self.record))
        path = store.recipe_approval_path(RECIPE_ID)
        path.parent.mkdir(parents=True, exist_ok=True)
        if raw is not None:
            path.write_bytes(raw)
        else:
            text = json.dumps(self.approval)
            if deep is not None:
                text = text.replace(json.dumps(MARK), deep)
            path.write_text(text, encoding="utf-8")

    def apply(self) -> dict[str, Any]:
        return _apply_recipe(
            harness.DOMAIN,
            RECIPE_ID,
            send=self.fake,
            devices=self.devices,
            clock=self.clock,
            sleep=self.clock.sleep,
            now=_now(),
        )

    def status(self) -> dict[str, Any]:
        return recipe_apply.recipe_status(
            harness.DOMAIN, RECIPE_ID, send=Fake(self.lab), devices=self.devices
        )

    def abort(self, fake: Fake) -> dict[str, Any]:
        return recipe_apply.abort_recipe(
            harness.DOMAIN, RECIPE_ID, send=fake, devices=self.devices
        )


def _states(result: dict[str, Any]) -> list[str]:
    return [one["state"] for one in result["steps"]]


def _run_both(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, **kwargs: Any
) -> tuple[Setup, dict[str, Any], Setup]:
    """Run the plain approval, then build the strange one in a state
    directory of its own.  The strange one is not run yet."""
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "plain"))
    plain = Setup()
    expected = plain.apply()
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "strange"))
    return plain, expected, Setup(**kwargs)


def _assert_same_run(plain: Setup, expected: dict[str, Any], strange: Setup) -> None:
    """The strange approval makes the plain run, request for request."""
    result = strange.apply()
    assert result["result"] == expected["result"] == "ok"
    assert result["outcome"] == expected["outcome"] == "confirmed"
    assert _states(result) == _states(expected)
    assert strange.fake.modes() == plain.fake.modes()
    # the approval is gone after the run, whatever it held
    assert not store.recipe_approval_path(RECIPE_ID).exists()


def _assert_nothing_sent(setup: Setup, words: str) -> None:
    with pytest.raises(WriteError) as caught:
        setup.apply()
    assert str(caught.value).startswith(words)
    assert setup.fake.sent == []
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    assert not store.recipe_receipt_path(RECIPE_ID).exists()


def _giving_up_decoder(monkeypatch: pytest.MonkeyPatch) -> None:
    """A JSON decoder that gives up on the deep file with RecursionError,
    as the real one does on 3.12.  Every other file decodes as usual."""
    real = json.loads

    def loads(text: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(text, str) and '{"a":{"a":{"a":' in text:
            raise RecursionError("forced")
        return real(text, *args, **kwargs)

    monkeypatch.setattr(store.json, "loads", loads)


# ---- (a) an extra key, however deep -------------------------------------


@pytest.mark.parametrize("kind", ["dict", "list"])
@pytest.mark.parametrize("depth", [50, 200])
def test_a_deep_extra_key_that_decodes_is_never_read(
    kind: str, depth: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The decoder copes with this depth on every Python: the run is the
    plain run, because the extra key is never read."""
    plain, expected, strange = _run_both(
        monkeypatch,
        tmp_path,
        mutate=lambda a: a.update(extra=MARK),
        deep=_deep(depth, kind=kind),
    )
    _assert_same_run(plain, expected, strange)


def test_a_five_thousand_deep_extra_key_never_changes_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The real decoder either decodes the file (then the run is the plain
    run, because the extra key is never read) or gives up (then the recipe
    is not approved and nothing is sent).  Nothing else may happen."""
    plain, expected, strange = _run_both(
        monkeypatch,
        tmp_path,
        mutate=lambda a: a.update(extra=MARK),
        deep=_deep(),
    )
    try:
        result = strange.apply()
    except WriteError as exc:
        assert str(exc).startswith(NOT_APPROVED)
        assert strange.fake.sent == []
        return
    assert result["outcome"] == expected["outcome"] == "confirmed"
    assert strange.fake.modes() == plain.fake.modes()


def test_a_decoder_that_gives_up_means_not_approved_and_nothing_is_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The path of a decoder that raises RecursionError, forced: the run
    is refused, nothing is sent or written, and the file stays for the
    owner."""
    setup = Setup(mutate=lambda a: a.update(extra=MARK), deep=_deep())
    _giving_up_decoder(monkeypatch)
    _assert_nothing_sent(setup, NOT_APPROVED)
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_a_deep_extra_key_in_a_step_entry_is_never_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The extra key is inside an entry of ``steps`` this time."""
    plain, expected, strange = _run_both(
        monkeypatch,
        tmp_path,
        mutate=lambda a: a["steps"][1].update(extra=MARK),
        deep=_deep(200),
    )
    _assert_same_run(plain, expected, strange)


def test_status_and_abort_with_a_deep_extra_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The status reads an approved recipe, and the abort cancels it,
    sends nothing and deletes the approval.  When the real decoder gives
    up on the file, both say mismatch.  Neither crashes."""
    setup = Setup(mutate=lambda a: a.update(extra=MARK), deep=_deep())
    try:
        status = setup.status()
    except WriteError as exc:
        assert str(exc) == MISMATCH
        return
    assert status["phase"] == "approved"
    assert _states(status) == ["not_sent"] * 4
    abort_fake = Fake(setup.lab)
    result = setup.abort(abort_fake)
    assert result["result"] == "ok"
    assert abort_fake.requests("apply") == []
    assert abort_fake.requests("confirm") == []
    assert not store.recipe_approval_path(RECIPE_ID).exists()


def test_status_and_abort_with_a_decoder_that_gives_up_say_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An approval that cannot be read is a mismatch, never an absent
    approval: the record is not checked against nothing."""
    setup = Setup(mutate=lambda a: a.update(extra=MARK), deep=_deep())
    _giving_up_decoder(monkeypatch)
    with pytest.raises(WriteError) as caught:
        setup.status()
    assert str(caught.value) == MISMATCH
    abort_fake = Fake(setup.lab)
    with pytest.raises(WriteError) as caught:
        setup.abort(abort_fake)
    assert str(caught.value) == MISMATCH
    assert abort_fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()


# ---- (b) an extra top-level key -----------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"approved_by": "someone else"},
        {"steps_extra": [1, 2, 3]},
        {"token": "00" * 32, "digest": "00" * 32},
        {"exp2": 1, "nbf2": 1},
        {"v": 99, "recipe": {"name": "other"}},
        {"": ""},
        {"__proto__": {"exp": 1}},
        {"steps​": []},
    ],
)
def test_an_extra_top_level_key_changes_nothing(
    extra: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A key the run does not name is never read, so it can neither widen
    nor narrow what the approval grants."""
    plain, expected, strange = _run_both(
        monkeypatch, tmp_path, mutate=lambda a: a.update(extra)
    )
    _assert_same_run(plain, expected, strange)


def test_the_extra_keys_never_reach_the_receipts_or_the_result() -> None:
    """What an approval file carries beyond its named keys is not copied
    into the result of the run or into its receipts."""
    setup = Setup(mutate=lambda a: a.update(extra="needle-xyzzy"))
    result = setup.apply()
    assert "needle-xyzzy" not in json.dumps(result)
    receipt = store.recipe_receipt_path(RECIPE_ID).read_text(encoding="utf-8")
    assert "needle-xyzzy" not in receipt


# ---- (c) a named key that holds a deep structure ------------------------


def _set_top(key: str) -> Callable[[dict[str, Any]], None]:
    return lambda a: a.__setitem__(key, MARK)


def _set_entry(key: str) -> Callable[[dict[str, Any]], None]:
    return lambda a: a["steps"][2].__setitem__(key, MARK)


@pytest.mark.parametrize("kind", ["dict", "list"])
@pytest.mark.parametrize("depth", [3, 200, DEPTH])
@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_set_top("recipe_id"), id="recipe_id"),
        pytest.param(_set_top("device"), id="device"),
        pytest.param(_set_top("nbf"), id="nbf"),
        pytest.param(_set_top("exp"), id="exp"),
        pytest.param(_set_top("steps"), id="steps"),
        pytest.param(_set_entry("plan_id"), id="entry-plan_id"),
        pytest.param(_set_entry("token"), id="entry-token"),
        pytest.param(_set_entry("digest"), id="entry-digest"),
        pytest.param(lambda a: a.__setitem__("steps", [MARK] * 4), id="steps-all"),
    ],
)
def test_a_named_key_holding_a_deep_structure_is_refused_and_nothing_is_sent(
    mutate: Callable[[dict[str, Any]], None], depth: int, kind: str
) -> None:
    """A deep value where a string, an int or a list belongs is refused
    with the words of a mismatch (or of an unreadable file when the
    decoder gives up): never a crash, never a send."""
    setup = Setup(mutate=mutate, deep=_deep(depth, kind=kind))
    with pytest.raises(WriteError) as caught:
        setup.apply()
    assert str(caught.value) in {NOT_APPROVED, MISMATCH}
    assert setup.fake.sent == []
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    assert not store.recipe_receipt_path(RECIPE_ID).exists()
    # a refusal before the run leaves the approval for the owner to read
    assert store.recipe_approval_path(RECIPE_ID).exists()


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_set_top("recipe_id"), id="recipe_id"),
        pytest.param(_set_top("steps"), id="steps"),
        pytest.param(_set_entry("token"), id="entry-token"),
    ],
)
def test_status_and_abort_refuse_a_deep_named_key_too(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    """The status and the abort check the record against the approval:
    a damaged approval is a mismatch for them as well."""
    setup = Setup(mutate=mutate, deep=_deep(200))
    with pytest.raises(WriteError) as caught:
        setup.status()
    assert str(caught.value) == MISMATCH
    abort_fake = Fake(setup.lab)
    with pytest.raises(WriteError) as caught:
        setup.abort(abort_fake)
    assert str(caught.value) == MISMATCH
    assert abort_fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda a: a.__setitem__("exp", True), id="exp-true"),
        pytest.param(lambda a: a.__setitem__("nbf", False), id="nbf-false"),
        pytest.param(lambda a: a.__setitem__("exp", 1800000999.5), id="exp-float"),
        pytest.param(lambda a: a.__setitem__("nbf", None), id="nbf-null"),
        pytest.param(lambda a: a.__setitem__("exp", "1800000999"), id="exp-str"),
        pytest.param(lambda a: a.__setitem__("steps", {}), id="steps-dict"),
        pytest.param(lambda a: a.__setitem__("steps", a["steps"][:3]), id="steps-short"),
        pytest.param(
            lambda a: a.__setitem__("steps", a["steps"] + [a["steps"][0]]),
            id="steps-long",
        ),
        pytest.param(lambda a: a["steps"][0].__setitem__("token", 7), id="token-int"),
        pytest.param(
            lambda a: a["steps"][0].__setitem__("digest", None), id="digest-null"
        ),
        pytest.param(lambda a: a["steps"].__setitem__(1, "x"), id="entry-str"),
        pytest.param(lambda a: a.__setitem__("recipe_id", ["x"]), id="recipe_id-list"),
    ],
)
def test_a_named_key_of_the_wrong_type_is_a_mismatch(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    """The small cases of the same rule: the type of every named key is
    checked before it is used."""
    _assert_nothing_sent(Setup(mutate=mutate), MISMATCH)


@pytest.mark.parametrize(
    "key, number",
    [
        ("exp", "NaN"),
        ("exp", "Infinity"),
        ("exp", "-Infinity"),
        ("nbf", "NaN"),
        ("nbf", "Infinity"),
        ("nbf", "-Infinity"),
        # an int far beyond a float passes the type check; the bound of the
        # window refuses it before the arithmetic of the run meets it
        ("exp", "-1" + "0" * 400),
        ("nbf", "1" + "0" * 400),
        ("exp", "1" + "0" * 400),
        ("nbf", "-1" + "0" * 400),
    ],
)
def test_a_number_python_decodes_but_no_clock_has_never_sends(
    key: str, number: str
) -> None:
    """The decoder accepts NaN, Infinity and integers far beyond a float.
    Floats are refused by the type check.  A huge int is refused by the
    bound of the approval window, on either side of zero, before anything
    is sent or written."""
    setup = Setup(mutate=_set_top(key), deep=number)
    with pytest.raises(WriteError):
        setup.apply()
    assert setup.fake.sent == []
    assert not store.recipe_pending_path(RECIPE_ID).exists()
    assert store.recipe_approval_path(RECIPE_ID).exists()


def _set_window(nbf: int, exp: int) -> Callable[[dict[str, Any]], None]:
    return lambda a: a.update(nbf=nbf, exp=exp)


#: Windows of ints that ``newton-approve ad-recipe`` never writes and that
#: the contract of a signed request refuses.
BAD_WINDOWS = [
    pytest.param(_set_window(harness.NBF, 10**400), id="exp-huge"),
    pytest.param(_set_window(-(10**400), harness.EXP), id="nbf-huge-negative"),
    # the longest int the decoder accepts
    pytest.param(_set_window(harness.NBF, 10**4299), id="exp-4300-digits"),
    pytest.param(_set_window(-1, harness.EXP), id="nbf-negative"),
    pytest.param(_set_window(999_999_999, harness.EXP), id="nbf-nine-digits"),
    pytest.param(_set_window(harness.NBF, 10_000_000_000), id="exp-eleven-digits"),
    pytest.param(_set_window(harness.NBF, harness.NBF + 1801), id="too-wide"),
    pytest.param(_set_window(harness.NBF, harness.NBF), id="not-forward"),
]


@pytest.mark.parametrize("mutate", BAD_WINDOWS)
def test_a_window_no_approval_has_is_not_approved(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    """The run is refused before it starts, with the words that tell the
    owner to approve the recipe, and the file stays for the owner."""
    setup = Setup(mutate=mutate)
    _assert_nothing_sent(setup, NOT_APPROVED)
    assert store.recipe_approval_path(RECIPE_ID).exists()


@pytest.mark.parametrize("mutate", BAD_WINDOWS)
def test_status_and_abort_refuse_a_window_no_approval_has(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    """The status and the abort share the check of the approval."""
    setup = Setup(mutate=mutate)
    with pytest.raises(WriteError) as caught:
        setup.status()
    assert str(caught.value) == NOT_APPROVED
    abort_fake = Fake(setup.lab)
    with pytest.raises(WriteError) as caught:
        setup.abort(abort_fake)
    assert str(caught.value) == NOT_APPROVED
    assert abort_fake.sent == []
    assert store.recipe_approval_path(RECIPE_ID).exists()


def test_an_old_approval_can_still_be_read_and_aborted() -> None:
    """The bound is not measured against the clock: an approval that ran
    out long ago must not block the abort of its recipe."""
    setup = Setup(mutate=_set_window(1_000_000_000, 1_000_001_800))
    assert setup.status()["phase"] == "approved"
    assert setup.abort(Fake(setup.lab))["result"] == "ok"
    assert not store.recipe_approval_path(RECIPE_ID).exists()


def test_a_digit_run_past_the_int_limit_is_an_unreadable_file() -> None:
    """Python refuses an int of more than 4300 digits when it decodes: the
    file is unreadable, so the recipe is not approved."""
    setup = Setup(mutate=_set_top("exp"), deep="9" * 5000)
    _assert_nothing_sent(setup, NOT_APPROVED)


# ---- (d) a huge file, and files that are not an approval ----------------


def test_a_huge_approval_file_is_read_once_and_decides_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Eight megabytes in one extra key: the run is the plain run, and
    it does not take long."""
    plain, expected, strange = _run_both(
        monkeypatch,
        tmp_path,
        mutate=lambda a: a.update(extra=MARK),
        deep=json.dumps("x" * (8 * 1024 * 1024)),
    )
    started = time.monotonic()
    _assert_same_run(plain, expected, strange)
    assert time.monotonic() - started < 60


def test_a_huge_file_with_many_keys_is_read_once_and_decides_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Two hundred thousand small extra keys: still the plain run."""
    many = "{" + ",".join(f'"k{i}":{i}' for i in range(200_000)) + "}"
    plain, expected, strange = _run_both(
        monkeypatch, tmp_path, mutate=lambda a: a.update(extra=MARK), deep=many
    )
    _assert_same_run(plain, expected, strange)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x00" * 1024,
        b"\xff\xfe not utf-8",
        b"[]",
        b"null",
        b"7",
        b'"text"',
        b'{"exp":',
        b"{" * 100,
        b'{"a":1}{"b":2}',
    ],
)
def test_a_file_that_is_not_an_approval_is_not_approved(raw: bytes) -> None:
    """A file that does not decode, or decodes to something that is not an
    object, is "not approved": nothing is sent."""
    setup = Setup(raw=raw)
    _assert_nothing_sent(setup, NOT_APPROVED)


def test_a_directory_at_the_name_of_the_approval_is_not_approved() -> None:
    """A directory where the file belongs is read as an error of the disk,
    so it is not approved.  (A FIFO would block a read, but only the owner
    of the 0700 state directory can put one there, so it is not tested.)"""
    setup = Setup()
    path = store.recipe_approval_path(RECIPE_ID)
    path.unlink()
    path.mkdir()
    _assert_nothing_sent(setup, NOT_APPROVED)
