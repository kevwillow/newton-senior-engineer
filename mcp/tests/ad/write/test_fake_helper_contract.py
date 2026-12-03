"""The fake AD write helper and the real Samba helper answer one table the same.

The whole AD write flow is tested against ``fake_helper.FakeHelper``, the
Python re-implementation of the write helper of one DC, in memory.  The
real helper of a Samba DC is ``newton-ad-samba-write``, and it runs on the
samba bindings that ``fake_samba_write`` fakes, the way
``test_samba_write_helper.py`` drives it.

This file sends one table of write requests to both helpers and checks
that they answer the same code, and the same state where an answer holds
one.  The answers are compared on every field of the contract's answer
(section 6), and the differences that are known and accepted are in
``ALLOWED``: each one names the case it belongs to, the field, the two
values and the reason the difference is accepted.  A difference that is
not in the list fails the test, and the report of the work names it.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import fake_helper
import fake_samba_write
import pytest

from newton_mcp.ad.write import request as core_request


#: The root of the MCP package.
MCP_ROOT = Path(__file__).resolve().parents[3]

#: The real helper of a Samba domain controller.
HELPER_PATH = MCP_ROOT / "newton_mcp" / "ad" / "collector" / "newton-ad-samba-write"

#: The key of the lab: 32 bytes of 0x11 (section 4).
KEY_HEX = "11" * 32

#: The name of the device that stands for the domain.
DEVICE = "lab-samba"

#: The approval window of the lab.
NBF = 1800000000
EXP = 1800000600

#: The login the helper takes its request over.
LOGIN = "newton-ops-ssh"

#: The transaction ids of the table.
TX_APPLY = "a1" * 16
TX_BAD_TOKEN = "a2" * 16
TX_EXPIRED = "a3" * 16
TX_NOT_PDC = "a4" * 16
TX_CONFLICT = "a5" * 16
TX_SECOND = "a6" * 16
TX_UNKNOWN = "a7" * 16
TX_DEVICE = "a8" * 16
TX_RULE = "b1" * 16
TX_PRIVILEGED = "b2" * 16
TX_WRITE_ACCOUNT = "b3" * 16
TX_UNLOCK = "b4" * 16
TX_NO_SECRET = "b5" * 16
TX_SECRET = "b6" * 16

#: The fields of the answer of the contract (section 6).
ANSWER_KEYS = (
    "code",
    "state",
    "live",
    "ids",
    "outcome",
    "facts",
    "restored",
    "conflicts",
    "undo_at",
    "created",
)

#: The differences that are known and accepted.
#:
#: The key is the name of the case and the field of the answer; the value
#: is the value of the fake, the value of the real helper and the reason
#: the difference is accepted.  A difference that is not in this list is
#: a finding of the work and fails the test, and an entry that the table
#: no longer needs fails it too: the list holds what the table proves.
ALLOWED: dict[tuple[str, str], tuple[Any, Any, str]] = {
    ("an apply whose before-image does not carry the bit", "code"): (
        "ok",
        "denied",
        "the fake has no rule of the verb: the real helper refuses a bit the"
        " account does not carry",
    ),
    ("an apply whose before-image does not carry the bit", "live"): (
        {"uac": 514},
        None,
        "the fake wrote the account, the real helper refused before it wrote",
    ),
    ("an apply whose before-image does not carry the bit", "undo_at"): (
        1800000600,
        None,
        "the fake armed an undo for a write the real helper refused",
    ),
    ("an apply of a privileged account", "code"): (
        "ok",
        "privileged",
        "the fake has no rule for a privileged target: the real helper refuses"
        " it (section 5)",
    ),
    ("an apply of a privileged account", "live"): (
        {"uac": 4194306},
        None,
        "the fake wrote the privileged account, the real helper refused before"
        " it wrote",
    ),
    ("an apply of a privileged account", "undo_at"): (
        1800000600,
        None,
        "the fake armed an undo for a write the real helper refused",
    ),
    ("an apply on the write account", "code"): (
        "ok",
        "denied",
        "the fake has no rule for the write account: the real helper refuses it"
        " as a target",
    ),
    ("an apply on the write account", "live"): (
        {"uac": 514},
        None,
        "the fake wrote the write account, the real helper refused before it"
        " wrote",
    ),
    ("an apply on the write account", "undo_at"): (
        1800000600,
        None,
        "the fake armed an undo for a write the real helper refused",
    ),
    ("the status of the unlock", "state"): (
        "armed",
        "confirmed",
        "the fake arms an undo for an unlock, the real helper arms none and"
        " confirms the unlock at once",
    ),
    ("the abort of the unlock", "code"): (
        "ok",
        "conflict",
        "the fake undoes an unlock, the real helper has no undo for one and"
        " refuses the abort",
    ),
    ("the abort of the unlock", "restored"): (
        True,
        None,
        "the fake put the lockout back, the real helper refused before it undid",
    ),
    ("the abort of the unlock", "conflicts"): (
        [],
        None,
        "the fake answers the fields of an undo, the real helper refused before"
        " it undid",
    ),
    ("a user-create without a secret", "code"): (
        "ok",
        "schema",
        "the fake has no rule for the secret of a user-create: the real helper"
        " refuses a user-create that carries none",
    ),
    ("a user-create without a secret", "live"): (
        {"object": "present"},
        None,
        "the fake made the account, the real helper refused before it wrote",
    ),
    ("a user-create without a secret", "undo_at"): (
        1800000600,
        None,
        "the fake armed an undo for a write the real helper refused",
    ),
    ("a user-create without a secret", "created"): (
        "a326e874-ffd1-36a3-1916-e11e2513a9de",
        None,
        "the fake made the account, the real helper refused before it wrote",
    ),
    ("a user-create with a secret", "created"): (
        "bcc5a1ff-b80e-ad88-2ef7-1938c96f683b",
        "237e2190-30d2-78ab-a125-c2f3764c6acc",
        "the fake derives the guid of the new account from its name, the"
        " directory of the DC gives it one of its own",
    ),
}


def load_helper() -> Any:
    """Load the real helper as a module, the way its own tests do."""
    loader = importlib.machinery.SourceFileLoader(
        "newton_ad_samba_write", str(HELPER_PATH)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    # the helper has no extension: the loader must not leave a byte code
    # file beside it
    written = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = written
    return module


def dump(payload: Any) -> bytes:
    """The bytes of one JSON document."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def apply_request(
    txid: str,
    target: Mapping[str, Any],
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    verb: str = "uac-clear",
    risk: str = "MED",
    window: int = 600,
    nbf: int = NBF,
    exp: int = EXP,
    token: str | None = None,
    the_secret: str | None = None,
    device: str = DEVICE,
) -> dict[str, Any]:
    """One apply request, with the token the key of the lab mints."""
    payload: dict[str, Any] = {
        "v": 1,
        "mode": "apply",
        "device": device,
        "txid": txid,
        "verb": verb,
        "target": dict(target),
        "before": dict(before),
        "after": dict(after),
        "window": window,
        "risk": risk,
        "nbf": nbf,
        "exp": exp,
    }
    if the_secret is not None:
        payload["secret"] = the_secret
    payload["token"] = (
        token
        if token is not None
        else core_request.token(KEY_HEX, core_request.digest(payload), nbf, exp)
    )
    return payload


def mode_request(mode: str, txid: str, *, device: str = DEVICE) -> dict[str, Any]:
    """One request of the confirm, abort or status mode."""
    return {"v": 1, "mode": mode, "device": device, "txid": txid}


def read_request(
    verb: str, target: Mapping[str, Any], *, device: str = DEVICE
) -> dict[str, Any]:
    """One read request."""
    return {
        "v": 1,
        "mode": "read",
        "device": device,
        "verb": verb,
        "target": dict(target),
    }


@dataclass(frozen=True)
class Case:
    """One row of the table: a request and the answer the contract owes."""

    name: str
    request: dict[str, Any]
    code: str
    state: str | None = None
    pdc: bool = True


def table() -> list[Case]:
    """The table of the requests, in the order they are sent.

    The rows build on each other: the apply of the first row writes the
    value the later rows read, the confirm of the eighth row confirms the
    first one, and the abort of the tenth row puts the change of the
    seventh row back.  The last rows are the ones the contract refuses
    for a rule of the live object: the fake helper has no rule for them,
    and the difference is the finding of the work.
    """
    alice = {
        "guid": fake_samba_write.ALICE_GUID,
        "sid": fake_samba_write.ALICE_SID,
        "sam": "alice",
    }
    alice_clear = {**alice, "bit": 4194304}
    bob = {
        "guid": fake_samba_write.BOB_GUID,
        "sid": fake_samba_write.BOB_SID,
        "sam": "bob",
    }
    carol = {
        "guid": fake_samba_write.CAROL_GUID,
        "sid": fake_samba_write.CAROL_SID,
        "sam": "carol",
        "bit": 4194304,
    }
    admin = {
        "guid": fake_samba_write.ADMIN_GUID,
        "sid": fake_samba_write.ADMIN_SID,
        "sam": "admin2",
    }
    ops = {
        "guid": fake_samba_write.OPS_GUID,
        "sid": fake_samba_write.OPS_SID,
        "sam": "newton-ops",
    }
    parent = {
        "parent_guid": fake_samba_write.DOMAIN_USERS_GUID,
        "sam": "newton-user",
    }
    clear = {"uac": 4194816}
    return [
        Case(
            "an apply of a normal account",
            apply_request(TX_APPLY, alice_clear, clear, {"uac": 512}),
            "ok",
        ),
        Case(
            "an apply with a token the key did not mint",
            apply_request(
                TX_BAD_TOKEN, alice_clear, clear, {"uac": 512}, token="0" * 64
            ),
            "bad_token",
        ),
        Case(
            "an apply whose approval is over",
            apply_request(
                TX_EXPIRED,
                alice_clear,
                clear,
                {"uac": 512},
                nbf=NBF - 600,
                exp=NBF - 100,
            ),
            "expired",
        ),
        Case(
            "an apply of a txid the DC holds already",
            apply_request(TX_APPLY, alice_clear, clear, {"uac": 512}),
            "replay",
        ),
        Case(
            "an apply on a DC that is not the pdc",
            apply_request(TX_NOT_PDC, alice_clear, clear, {"uac": 512}),
            "not_pdc",
            pdc=False,
        ),
        Case(
            "an apply whose before-image is not the live value",
            apply_request(TX_CONFLICT, alice_clear, clear, {"uac": 512}),
            "conflict",
        ),
        Case(
            "an apply of a second account",
            apply_request(
                TX_SECOND, bob, {"uac": 512}, {"uac": 514}, verb="disable"
            ),
            "ok",
        ),
        Case(
            "the confirm of the first apply",
            mode_request("confirm", TX_APPLY),
            "ok",
        ),
        Case(
            "the confirm of a txid the DC does not hold",
            mode_request("confirm", TX_UNKNOWN),
            "not_found",
        ),
        Case(
            "the abort of the second apply",
            mode_request("abort", TX_SECOND),
            "ok",
        ),
        Case(
            "the abort of a confirmed apply",
            mode_request("abort", TX_APPLY),
            "conflict",
        ),
        Case(
            "the status of a txid the DC holds",
            mode_request("status", TX_APPLY),
            "ok",
            state="confirmed",
        ),
        Case(
            "the status of a txid the DC does not hold",
            mode_request("status", TX_UNKNOWN),
            "not_found",
        ),
        Case(
            "the read of an account",
            read_request("uac-clear", {"sam": "alice"}),
            "ok",
        ),
        Case(
            "a request that does not fit the contract",
            {"v": 1, "mode": "apply", "device": DEVICE},
            "schema",
        ),
        Case(
            "a request that names another device",
            apply_request(
                TX_DEVICE, alice_clear, clear, {"uac": 512}, device="lab-other"
            ),
            "schema",
        ),
        Case(
            "an apply whose before-image does not carry the bit",
            apply_request(TX_RULE, carol, {"uac": 514}, {"uac": 514}),
            "denied",
        ),
        Case(
            "an apply of a privileged account",
            apply_request(
                TX_PRIVILEGED,
                admin,
                {"uac": 4194304},
                {"uac": 4194306},
                verb="disable",
                risk="HIGH",
            ),
            "privileged",
        ),
        Case(
            "an apply on the write account",
            apply_request(
                TX_WRITE_ACCOUNT, ops, {"uac": 512}, {"uac": 514}, verb="disable"
            ),
            "denied",
        ),
        Case(
            "an unlock",
            apply_request(
                TX_UNLOCK,
                alice,
                {"lockout": 1000},
                {"lockout": 0},
                verb="unlock",
                risk="LOW",
                window=120,
            ),
            "ok",
        ),
        Case(
            "the status of the unlock",
            mode_request("status", TX_UNLOCK),
            "ok",
            state="confirmed",
        ),
        Case(
            "the abort of the unlock",
            mode_request("abort", TX_UNLOCK),
            "conflict",
        ),
        Case(
            "a user-create without a secret",
            apply_request(
                TX_NO_SECRET,
                parent,
                {"object": "absent"},
                {"object": "present"},
                verb="user-create",
            ),
            "schema",
        ),
        Case(
            "a user-create with a secret",
            apply_request(
                TX_SECRET,
                {**parent, "sam": "newton-user-2"},
                {"object": "absent"},
                {"object": "present"},
                verb="user-create",
                the_secret="correct-horse-battery-1",
            ),
            "ok",
        ),
    ]


class Pair:
    """The fake helper of one DC and the real helper of the same DC.

    The fake helper holds the directory of the DC in memory and the real
    helper reads the same objects through the samba bindings that
    ``fake_samba_write`` fakes.  The second fake helper is the same DC
    without the role of the PDC: it shares the directory, so it reads the
    live values the first one left behind.
    """

    def __init__(
        self,
        helper: Any,
        fake: Any,
        pdc: fake_helper.FakeHelper,
        other: fake_helper.FakeHelper,
    ) -> None:
        self.helper = helper
        self.fake = fake
        self.pdc = pdc
        self.other = other

    def run(self, case: Case) -> tuple[dict[str, Any], dict[str, Any]]:
        """Send one request to both helpers and answer both."""
        target = self.pdc if case.pdc else self.other
        if not case.pdc:
            self.fake.set_attribute(
                fake_samba_write.DOMAIN_DN,
                "fSMORoleOwner",
                "CN=NTDS Settings,CN=OTHER,DC=x",
            )
        try:
            raw = dump(case.request)
            fake_answer = target.handle(raw)
            real_answer = self.helper.handle([], raw, {"SUDO_USER": LOGIN})
        finally:
            if not case.pdc:
                self.fake.set_attribute(
                    fake_samba_write.DOMAIN_DN,
                    "fSMORoleOwner",
                    fake_samba_write.NTDS_SETTINGS_DN,
                )
        return fake_answer, real_answer


def mirror_directory(pdc: fake_helper.FakeHelper) -> None:
    """The objects of the Samba fake, in the directory of the fake helper.

    The two helpers must read the same directory: the same accounts, with
    the same names, the same identifiers and the same live values.
    """
    pdc.add(
        fake_samba_write.ALICE_GUID,
        fake_samba_write.ALICE_SID,
        "alice",
        uac=4194816,
        etypes=0,
        lockout=1000,
        admin_count=0,
        dc_account=False,
        privileged=False,
        object_class=["user", "person"],
    )
    pdc.add(
        fake_samba_write.BOB_GUID,
        fake_samba_write.BOB_SID,
        "bob",
        uac=512,
        etypes=0,
        lockout=0,
        admin_count=0,
        dc_account=False,
        privileged=False,
        object_class=["user", "person"],
    )
    pdc.add(
        fake_samba_write.CAROL_GUID,
        fake_samba_write.CAROL_SID,
        "carol",
        uac=514,
        etypes=0,
        lockout=0,
        admin_count=0,
        dc_account=False,
        privileged=False,
        object_class=["user", "person"],
    )
    pdc.add(
        fake_samba_write.ADMIN_GUID,
        fake_samba_write.ADMIN_SID,
        "admin2",
        uac=4194304,
        etypes=0,
        lockout=0,
        admin_count=1,
        dc_account=False,
        privileged=True,
        object_class=["user", "person"],
    )
    pdc.add(
        fake_samba_write.OPS_GUID,
        fake_samba_write.OPS_SID,
        "newton-ops",
        uac=512,
        etypes=0,
        lockout=0,
        admin_count=0,
        dc_account=False,
        privileged=False,
        object_class=["user", "person"],
    )
    pdc.add(
        fake_samba_write.DOMAIN_USERS_GUID,
        fake_samba_write.DOMAIN_USERS_SID,
        "domainusers",
        uac=512,
        etypes=0,
        lockout=0,
        admin_count=0,
        dc_account=False,
        privileged=False,
        object_class=["group"],
        kind="group",
    )


@pytest.fixture
def pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Pair:
    """One DC of the lab: the fake helper and the real helper side by side."""
    helper = load_helper()
    root = tmp_path / "dc"
    sbin = root / "usr" / "local" / "sbin"
    config = root / "etc" / "newton-ad"
    tx = root / "var" / "lib" / "newton-ad" / "tx"
    run_dir = root / "run" / "newton-ad"
    for path in (sbin, config, tx):
        path.mkdir(parents=True, exist_ok=True)
    (root / "run").mkdir(parents=True, exist_ok=True)
    # the directories of the install must not be writable by their group
    # or by the others, whatever the umask of the test is
    for path in (
        sbin,
        sbin.parent,
        sbin.parent.parent,
        sbin.parent.parent.parent,
        config,
        config.parent,
        tx,
        tx.parent,
        tx.parent.parent,
        tx.parent.parent.parent,
        tx.parent.parent.parent.parent,
        root,
        root / "run",
    ):
        path.chmod(0o755)

    # the installed copy of the helper
    shutil.copyfile(HELPER_PATH, sbin / "newton-ad-samba-write")
    (sbin / "newton-ad-samba-write").chmod(0o755)

    # the files of section 8
    key = config / "approval.key"
    key.write_text(KEY_HEX + "\n", encoding="utf-8")
    key.chmod(0o600)
    device = config / "device.txt"
    device.write_text(DEVICE + "\n", encoding="utf-8")
    device.chmod(0o644)
    # the identity of the write account is the keytab of the DC
    keytab = config / "ops.keytab"
    keytab.write_bytes(b"\x00\x05the keytab of the dc\x00")
    keytab.chmod(0o600)

    monkeypatch.setattr(helper, "SBIN_DIR", str(sbin))
    monkeypatch.setattr(helper, "CONFIG_DIR", str(config))
    monkeypatch.setattr(helper, "TX_DIR", str(tx))
    monkeypatch.setattr(helper, "RUN_DIR", str(run_dir))
    monkeypatch.setattr(helper, "INSTALL_ROOT", str(root))
    monkeypatch.setattr(helper, "INSTALL_OWNER_UID", os.getuid())
    monkeypatch.setattr(helper, "current_time", lambda: float(NBF))

    log = tmp_path / "calls.log"
    fake = fake_samba_write.Fake(log)
    for name, module in fake.modules().items():
        monkeypatch.setitem(sys.modules, name, module)

    bin_dir = tmp_path / "bin"
    fake_samba_write.install_commands(bin_dir)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("NEWTON_FAKE_LOG", str(log))

    objects: dict[str, dict[str, Any]] = {}
    pdc = fake_helper.FakeHelper(
        DEVICE,
        configured=DEVICE,
        pdc=True,
        key_hex=KEY_HEX,
        objects=objects,
        now=NBF,
    )
    mirror_directory(pdc)
    other = fake_helper.FakeHelper(
        DEVICE,
        configured=DEVICE,
        pdc=False,
        key_hex=KEY_HEX,
        objects=objects,
        now=NBF,
    )
    return Pair(helper, fake, pdc, other)


def differences_of(
    fake_answer: Mapping[str, Any], real_answer: Mapping[str, Any]
) -> list[tuple[str, Any, Any]]:
    """The fields on which the two answers differ.

    A field that only one of the two answers holds is a difference too:
    the value of the other one is None.
    """
    found: list[tuple[str, Any, Any]] = []
    for key in ANSWER_KEYS:
        if key not in fake_answer and key not in real_answer:
            continue
        if fake_answer.get(key) != real_answer.get(key):
            found.append((key, fake_answer.get(key), real_answer.get(key)))
    return found


def run_table(pair: Pair) -> list[dict[str, Any]]:
    """Run the table and answer what both helpers said, case by case."""
    rows: list[dict[str, Any]] = []
    for case in table():
        fake_answer, real_answer = pair.run(case)
        rows.append(
            {
                "name": case.name,
                "code": case.code,
                "state": case.state,
                "fake": fake_answer,
                "real": real_answer,
                "differences": differences_of(fake_answer, real_answer),
            }
        )
    return rows


def test_the_fake_helper_and_the_real_helper_answer_the_same_table(pair: Pair) -> None:
    """One table of write requests, sent to both helpers, with the same answers.

    The table holds more than twelve requests: an apply that goes, a bad
    token, an expired approval, a replay, a DC that is not the PDC, a
    before-image that does not match, a confirm, a confirm of an unknown
    txid, an abort, an abort of a confirmed transaction, a status that is
    found, a status that is not, a read, the two requests the contract
    refuses before anything is written, and the requests the contract
    refuses for a rule of the live object.
    """
    rows = run_table(pair)

    assert len(rows) >= 12
    for row in rows:
        name = str(row["name"])
        fake_answer = row["fake"]
        real_answer = row["real"]
        assert real_answer.get("code") == row["code"], name
        allowed_code = ALLOWED.get((name, "code"))
        expected_fake = allowed_code[0] if allowed_code is not None else row["code"]
        assert fake_answer.get("code") == expected_fake, name
        if row["state"] is not None:
            assert real_answer.get("state") == row["state"], name
            allowed_state = ALLOWED.get((name, "state"))
            expected_state = (
                allowed_state[0] if allowed_state is not None else row["state"]
            )
            assert fake_answer.get("state") == expected_state, name
        for key, fake_value, real_value in row["differences"]:
            allowed = ALLOWED.get((name, key))
            assert allowed is not None, (
                f"{name}: {key} differs ({fake_value!r} and {real_value!r})"
            )
            assert allowed[0] == fake_value, name
            assert allowed[1] == real_value, name


def test_the_table_answers_the_code_the_contract_owes(pair: Pair) -> None:
    """The real helper answers the code of the contract on every row.

    The fake helper may answer another code on a row the allow-list
    names: the difference is a finding of the work, and the list holds
    it.  The real helper never may.
    """
    rows = run_table(pair)

    for row in rows:
        assert row["real"].get("code") == row["code"], str(row["name"])
        assert row["real"].get("v") == 1, str(row["name"])
        assert isinstance(row["fake"].get("code"), str), str(row["name"])
        assert row["fake"].get("v") == 1, str(row["name"])


def test_every_case_of_the_table_reaches_both_helpers(pair: Pair) -> None:
    """Neither helper is left out of the table, and both answer every row.

    A row that only one helper answered would make the difference list of
    the work empty without the table having run through both.
    """
    rows = run_table(pair)

    assert len(rows) == len(table())
    for row in rows:
        assert isinstance(row["fake"].get("code"), str), str(row["name"])
        assert isinstance(row["real"].get("code"), str), str(row["name"])


def test_the_allow_list_holds_no_entry_the_table_no_longer_needs(pair: Pair) -> None:
    """Every entry of the allow-list is a difference the table still finds.

    An entry the table no longer needs is a stale one: the fake helper
    was fixed and the list was not, and the list must say so.
    """
    rows = run_table(pair)

    found = {
        (str(row["name"]), key)
        for row in rows
        for key, _fake, _real in row["differences"]
    }
    assert set(ALLOWED) == found


def test_the_allow_list_names_every_difference_it_accepts() -> None:
    """Every entry of the allow-list says why the difference is accepted."""
    for (name, key), (fake_value, real_value, reason) in ALLOWED.items():
        assert name, key
        assert reason.strip(), (name, key)
        assert fake_value is not None or real_value is not None, (name, key)
