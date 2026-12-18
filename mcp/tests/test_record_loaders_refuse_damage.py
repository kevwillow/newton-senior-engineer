"""A damaged or hostile state file is refused with a named reason, never a traceback.

Covers the readers of stored records: grant, lockout, plan, owner plan and
run records, owner backup, scan request, AD write records, recipe and rules
files and the inventory.  Every value is synthetic and no device is contacted.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import newton_mcp.approve as approve
from newton_mcp import approval_proof, grants, net_rules, recipes, scans
from newton_mcp.ad import recipes as ad_recipes
from newton_mcp.ad.write import store as ad_store
from newton_mcp.inventory import NewtonError
from newton_mcp.openwrt import owner_backup, owner_records
from newton_mcp.plan import compute_plan_hash
from newton_mcp.service.lifecycle import LifecycleMixin
import newton_mcp.server as server

DEVICE = "lab"
SID = "0123456789abcdef0123456789abcdef"
K_HEX = "ab" * 32
# A list on purpose: where it decodes (Python 3.14, large stack) it must not be a dict.
DEEP_JSON = b"[" * 100000 + b"]" * 100000
DEEP_TOML = b"a = " + b"[" * 100000 + b"]" * 100000
HUGE_INT = "1" + "0" * 400


def _state(sub: str) -> Path:
    directory = approve.state_dir() / sub
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(approve.state_dir(), 0o700)
    os.chmod(directory, 0o700)
    return directory


def _grant_text(until: str) -> str:
    return (
        '{"classes":["dns"],"granted_at":1,"until":' + until + ','
        f'"granted_by_plan":"{SID}","k":"{K_HEX}"}}'
    )


@pytest.mark.parametrize("until", ["NaN", "Infinity", "-Infinity", HUGE_INT])
def test_a_grant_with_a_deadline_that_is_not_a_finite_number_is_removed(until):
    path = _state("grants") / f"{DEVICE}.json"
    path.write_text(_grant_text(until), encoding="utf-8")
    assert grants.load_live_grant(DEVICE, now=4_000_000_000) is None
    assert not path.exists()


@pytest.mark.parametrize(
    "granted_at, until",
    [(1, 1e20), (1e20, 1e20), (1, 1 + 8 * 3600 + 2), (100, 99), (3e11, 3e11 + 3600), (-7200, -3600)],
    ids=["huge-until", "huge-both", "longer-than-a-grant", "ends-before-start", "shifted-huge", "before-1970"],
)
def test_a_grant_whose_deadline_no_grant_can_have_is_removed(granted_at, until):
    path = _state("grants") / f"{DEVICE}.json"
    text = _grant_text(repr(float(until))).replace('"granted_at":1', f'"granted_at":{float(granted_at)!r}')
    path.write_text(text, encoding="utf-8")
    assert grants.grant_summary(DEVICE, now=0) is None
    assert not path.exists()


def test_a_grant_of_the_longest_length_is_kept():
    path = _state("grants") / f"{DEVICE}.json"
    path.write_text(_grant_text(repr(1.0 + 8 * 3600)), encoding="utf-8")
    assert grants.grant_summary(DEVICE, now=0) is not None


@pytest.mark.parametrize("now", [10000.3, 2147483647.0000007])
def test_an_eight_hour_grant_that_crosses_a_float_binade_is_kept(now):
    """until = granted_at + 28800 may round one ULP up; the grant stays."""
    grants.open_grant(DEVICE, ["dns"], hours=8, k_hex=K_HEX, plan_id=SID, now=now)
    assert grants.grant_summary(DEVICE, now=now) is not None


def test_a_grant_with_a_deadline_that_is_not_a_finite_number_in_granted_at():
    path = _state("grants") / f"{DEVICE}.json"
    path.write_text(_grant_text("9e99").replace('"granted_at":1', '"granted_at":NaN'))
    assert grants.load_live_grant(DEVICE, now=1) is None
    assert not path.exists()


@pytest.mark.parametrize("until", ["NaN", "Infinity", HUGE_INT])
def test_a_lockout_with_a_deadline_that_is_not_finite_still_locks(until):
    path = _state("lockout") / f"{DEVICE}.json"
    path.write_text('{"misses":0,"locks":1,"until":' + until + "}")
    remaining, replaced = approval_proof.lock_state(DEVICE, now=1000.0)
    assert remaining == approval_proof.LOCK_BASE_S and replaced is True
    record = json.loads(path.read_text())
    assert math.isfinite(record["until"])


@pytest.mark.parametrize("until", ["NaN", "Infinity", HUGE_INT])
def test_a_failure_over_a_lockout_that_is_not_finite_still_locks(until):
    path = _state("lockout") / f"{DEVICE}.json"
    path.write_text('{"misses":0,"locks":1,"until":' + until + "}")
    assert approval_proof.record_failure(DEVICE, now=1000.0) == approval_proof.LOCK_BASE_S


def test_a_lockout_count_that_is_absurdly_large_does_not_hang_the_lock():
    path = _state("lockout") / f"{DEVICE}.json"
    path.write_text('{"misses":2,"locks":' + HUGE_INT + ',"until":0}')
    assert approval_proof.record_failure(DEVICE, now=1000.0) == approval_proof.LOCK_BASE_S
    path.write_text('{"misses":2,"locks":900000,"until":0}')
    assert approval_proof.record_failure(DEVICE, now=1000.0) == approval_proof.LOCK_MAX_S


@pytest.mark.parametrize(
    "payload", [DEEP_JSON, b"1" * 6000, b"\xff\xfe"], ids=["deep", "bigint", "utf8"]
)
def test_a_damaged_lockout_file_locks_and_a_damaged_totp_reads_as_none(payload):
    (_state("lockout") / f"{DEVICE}.json").write_bytes(payload)
    assert approval_proof.lock_state(DEVICE, now=1000.0)[0] == approval_proof.LOCK_BASE_S
    (_state("keys") / f"{DEVICE}.json").write_bytes(payload)
    assert approval_proof.load_totp(DEVICE) is None


@pytest.mark.parametrize("payload", [DEEP_JSON, b"1" * 6000], ids=["deep", "bigint"])
def test_a_damaged_grant_file_is_removed(payload):
    path = _state("grants") / f"{DEVICE}.json"
    path.write_bytes(payload)
    assert grants.load_live_grant(DEVICE, now=1) is None
    assert not path.exists()


@pytest.mark.parametrize(
    "payload", [DEEP_JSON, b"1" * 6000, b"\xff\xfe", b"[]"], ids=["deep", "bigint", "utf8", "list"]
)
def test_approve_load_plan_refuses_a_damaged_plan(payload):
    (_state("plans") / f"{SID}.json").write_bytes(payload)
    with pytest.raises(ValueError, match="plan record not found or invalid"):
        approve._load_plan(SID)


def _apply(state: Path) -> None:
    device = SimpleNamespace(
        platform="openwrt", access="installed", host="192.0.2.1", lab=False, profile="prod"
    )
    fake = SimpleNamespace(state=state, device_for=lambda tool, name: device)
    LifecycleMixin.apply(fake, DEVICE, SID)


@pytest.mark.parametrize("payload", [b"[]", b"null", b"5", b'"x"'], ids=["list", "null", "int", "str"])
def test_apply_refuses_a_plan_file_that_is_not_a_plan_object(payload):
    (_state("plans") / f"{SID}.json").write_bytes(payload)
    with pytest.raises(NewtonError, match="plan record was modified or is invalid; plan again"):
        _apply(approve.state_dir())


@pytest.mark.parametrize(
    "payload", [DEEP_JSON, b"1" * 6000, b'{"a":"\xff\xfe"}'], ids=["deep", "bigint", "utf8"]
)
def test_apply_answers_no_plan_record_for_a_plan_file_it_cannot_read(payload):
    (_state("plans") / f"{SID}.json").write_bytes(payload)
    answer = "no plan record for this device and session"
    if payload is DEEP_JSON:
        # Python 3.14 decodes DEEP_JSON when the stack is large enough (its
        # limit follows the real stack), and the shape check refuses it.
        answer += "|plan record was modified or is invalid; plan again"
    with pytest.raises(NewtonError, match=answer):
        _apply(approve.state_dir())


@pytest.mark.parametrize("recipe", ["x", ["a"], 5])
def test_apply_refuses_a_plan_whose_recipe_is_not_an_object(recipe):
    vector = Path(__file__).parent / "fixtures" / "plan_hash_vector.json"
    record = json.loads(vector.read_text())["record"]
    record.update(session_id=SID, host="192.0.2.1", device=DEVICE, recipe=recipe)
    record["plan_hash"] = compute_plan_hash(record)
    (_state("plans") / f"{SID}.json").write_text(json.dumps(record))
    with pytest.raises(NewtonError, match="plan record was modified or is invalid; plan again"):
        _apply(approve.state_dir())


def test_a_deeply_nested_recipe_file_is_a_recipe_error():
    with pytest.raises(recipes.RecipeError, match="not valid TOML"):
        recipes._parse("deep", DEEP_TOML)
    with pytest.raises(ad_recipes.RecipeError, match="not a valid table"):
        ad_recipes._parse("deep", DEEP_TOML)


def test_a_deeply_nested_rules_file_is_refused(tmp_path):
    path = tmp_path / "rules.toml"
    path.write_bytes(DEEP_TOML)
    path.chmod(0o600)
    with pytest.raises(net_rules.NetRuleError, match="invalid rules file"):
        net_rules.load_rules(path)


def test_a_deeply_nested_inventory_is_refused(tmp_path):
    path = tmp_path / "devices.toml"
    path.write_bytes(DEEP_TOML)
    path.chmod(0o600)
    with pytest.raises(NewtonError, match="invalid inventory"):
        server.load_inventory(path)


@pytest.mark.parametrize("payload", [DEEP_JSON, b"1" * 6000], ids=["deep", "bigint"])
def test_owner_records_read_a_damaged_plan_and_run_record(payload):
    state = approve.state_dir()
    directory = state / owner_records.OWNER_DIR / SID
    directory.mkdir(parents=True, mode=0o700)
    _state("plans")
    owner_records.plan_path(state, SID).write_bytes(payload)
    owner_records.run_path(state, SID).write_bytes(payload)
    with pytest.raises(owner_records.RecordError, match="cannot be read"):
        owner_records.load_record(state, SID)
    assert owner_records.read_run(state, SID) == {}


@pytest.mark.parametrize("payload", [DEEP_JSON, b"1" * 6000], ids=["deep", "bigint"])
def test_a_damaged_owner_backup_manifest_is_a_backup_error(payload):
    state = approve.state_dir()
    directory = owner_backup.backup_dir(state, SID)
    directory.mkdir(parents=True, mode=0o700)
    (directory / owner_backup.MANIFEST_NAME).write_bytes(payload)
    with pytest.raises(owner_backup.BackupError, match="missing"):
        owner_backup.load(state, SID)


@pytest.mark.parametrize("payload", [DEEP_JSON, b"1" * 6000], ids=["deep", "bigint"])
def test_a_damaged_scan_request_is_refused(payload):
    state = approve.state_dir()
    request_id = "ab" * 16
    path = scans.request_path(state, request_id)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(payload)
    answer = "not found or invalid"
    if payload is DEEP_JSON:
        # On 3.14 with a large stack DEEP_JSON decodes; the shape check refuses it.
        answer += "|scan request was modified or is invalid"
    with pytest.raises(scans.ScanError, match=answer):
        scans.load_request(state, request_id)


def test_ad_store_read_json_turns_a_recursion_error_into_a_value_error(tmp_path, monkeypatch):
    """Too deep for the decoder is a ValueError, on any stack: the decoder is
    made to give up here, since on Python 3.14 how deep it goes follows the
    real stack size."""

    def too_deep(*_args, **_kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    path = tmp_path / "plan.json"
    path.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(ad_store.json, "loads", too_deep)
    with pytest.raises(ValueError, match="nested too deep"):
        ad_store.read_json(path)


def test_ad_store_read_json_never_answers_a_record_for_deep_json(tmp_path):
    """The real decoder: a ValueError, or (Python 3.14, large stack) a list."""
    path = tmp_path / "plan.json"
    path.write_bytes(DEEP_JSON)
    try:
        value = ad_store.read_json(path)
    except ValueError:
        return
    assert not isinstance(value, dict)


@pytest.mark.parametrize(
    "reader, where, answer",
    [
        ("_read_record", "recipe_path", "the recipe record is not found or is invalid"),
        ("_read_approval", "recipe_approval_path", "the recipe is not approved"),
    ],
)
@pytest.mark.parametrize("payload", [DEEP_JSON, b"[]"], ids=["deep", "list"])
def test_a_deep_or_list_ad_recipe_file_is_refused(reader, where, answer, payload):
    from newton_mcp.ad.write import recipe_apply
    from newton_mcp.ad.write.errors import WriteError

    recipe_id = "cd" * 16
    path = getattr(ad_store, where)(recipe_id)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # "list" reaches the shape check on every Python; "deep" reaches it only
    # where the decoder takes it (Python 3.14, large stack).
    path.write_bytes(payload)
    with pytest.raises(WriteError, match=answer):
        getattr(recipe_apply, reader)(recipe_id)


def _inventory(tmp_path: Path, field: str, value: str) -> Path:
    good = tmp_path / "pw"
    good.write_text("PLANTED_VALUE\n")
    good.chmod(0o600)
    other = f'rpcd_password_file="{value}"\n' if field == "rpcd_password_file" else ""
    own = value if field == "password_file" else str(good)
    path = tmp_path / "devices.toml"
    path.write_text(
        '[devices.lab]\nplatform="openwrt"\nhost="192.0.2.1"\nuser="root"\n'
        f'access="no-install"\nauth="password"\npassword_file="{own}"\n{other}'
    )
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("field", ["password_file", "rpcd_password_file"])
@pytest.mark.parametrize("value", ["/tmp/a\\u0000b", "~nosuchuser_zz/pw"])
def test_a_password_file_with_a_nul_or_an_unknown_user_is_refused(tmp_path, field, value):
    path = _inventory(tmp_path, field, value)
    with pytest.raises(NewtonError, match=r"device lab: .*password"):
        server.load_inventory(path)


def test_an_inventory_path_with_an_unknown_user_is_refused():
    with pytest.raises(NewtonError, match="home directory"):
        server.load_inventory(Path("~nosuchuser_zz/devices.toml"))


def test_a_recipe_file_with_a_huge_integer_is_a_recipe_error():
    text = b"x = 1" + b"0" * 6000
    with pytest.raises(recipes.RecipeError, match="not valid TOML"):
        recipes._parse("big", text)
    with pytest.raises(ad_recipes.RecipeError, match="not a valid table"):
        ad_recipes._parse("big", text)


def test_an_inventory_path_with_a_nul_is_refused():
    with pytest.raises(NewtonError, match="inventory file not found"):
        server.load_inventory(Path("/tmp/a\x00b"))


def test_a_lockout_count_at_the_integer_text_limit_still_locks_and_saves():
    path = _state("lockout") / f"{DEVICE}.json"
    path.write_text('{"misses":' + "9" * 4300 + ',"locks":' + "9" * 4300 + ',"until":0}')
    assert approval_proof.record_failure(DEVICE, now=1000.0) == approval_proof.LOCK_BASE_S
    assert json.loads(path.read_text())["locks"] == 1
