"""A stored record nested too deep to decode is refused with the loader's own words.

The AD approvals, the receipt writer and the other record readers read files an
agent can write.  Each answers its usual refusal for deeply nested JSON or
TOML and for an integer past the text limit, never a RecursionError.
Every value is synthetic and no device is contacted.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest

import newton_mcp.approve as approve
from newton_mcp import change_receipt
from newton_mcp.approve import ad_build, ad_change, ad_recipe

PLAN_ID = "0123456789abcdef0123456789abcdef"
SID = "fedcba9876543210fedcba9876543210"
DEEP = b"[" * 200000
BIG = b"1" * 6000
PAYLOADS = pytest.mark.parametrize("payload", [DEEP, BIG], ids=["deep", "bigint"])


def _dir(sub: str) -> Path:
    directory = approve.state_dir() / sub
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(approve.state_dir(), 0o700)
    os.chmod(directory, 0o700)
    return directory


@PAYLOADS
def test_the_ad_change_approval_refuses_a_damaged_plan(payload):
    (_dir("ad-plans") / f"{PLAN_ID}.json").write_bytes(payload)
    ok, message = ad_change.approve_ad_change(PLAN_ID)
    assert ok is False and message == "plan record not found or invalid"


@PAYLOADS
def test_the_ad_recipe_approval_refuses_a_damaged_record(payload):
    (_dir("ad-recipes") / f"{PLAN_ID}.json").write_bytes(payload)
    record, message = ad_recipe._recipe_record(PLAN_ID)
    assert record is None and message == ad_recipe.RECIPE_INVALID


@PAYLOADS
def test_the_ad_build_readers_refuse_a_damaged_file(payload):
    directory = _dir("ad-build-plans")
    (directory / f"{PLAN_ID}.json").write_bytes(payload)
    (directory / f"{PLAN_ID}.approval.json").write_bytes(payload)
    run_state = ad_build.build_run_state_path(PLAN_ID)
    run_state.write_bytes(payload)
    with pytest.raises(ad_build.ApprovalRefused, match="plan record not found or invalid"):
        ad_build._load_build_plan(PLAN_ID)
    with pytest.raises(ad_build.ApprovalRefused, match="no approval on record"):
        ad_build._load_build_plan_approval(PLAN_ID)
    with pytest.raises(ad_build.ApprovalRefused, match="has not stopped for approval"):
        ad_build._load_build_run_state(PLAN_ID)


@PAYLOADS
def test_the_receipt_reads_a_damaged_approval_as_no_record(payload, tmp_path):
    approvals = tmp_path / "approvals"
    approvals.mkdir()
    (approvals / f"{SID}.json").write_bytes(payload)
    text = change_receipt._approval_text(tmp_path, {"requires_approval": True}, SID)
    assert isinstance(text, str) and text


def _handler_names(handler: ast.ExceptHandler) -> list[str]:
    if handler.type is None:
        return ["BaseException"]
    nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return [ast.unparse(node).rsplit(".", 1)[-1] for node in nodes]


def test_every_json_and_toml_read_answers_a_deeply_nested_file():
    """A read of a JSON or TOML text that can fail on its words also catches a
    text nested too deep (RecursionError), or catches Exception."""
    root = Path(__file__).resolve().parent.parent / "newton_mcp"
    wide = {"Exception", "BaseException", "RuntimeError", "RecursionError"}
    missing: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            inner = {
                id(call)
                for stmt in node.body
                for sub in ast.walk(stmt)
                if isinstance(sub, ast.Try)
                for part in sub.body
                for call in ast.walk(part)
            }
            reads = [
                call.lineno
                for stmt in node.body
                for call in ast.walk(stmt)
                if isinstance(call, ast.Call)
                and id(call) not in inner
                and ast.unparse(call.func)
                in {"json.loads", "json.load", "tomllib.loads", "tomllib.load"}
            ]
            if not reads:
                continue
            caught = {name for h in node.handlers for name in _handler_names(h)}
            if not caught & wide:
                missing.append(f"{path.relative_to(root.parent)}:{reads[0]}")
    assert missing == []


def test_a_receipt_rebuilt_from_a_deep_plan_record_is_a_value_error(tmp_path):
    plans = tmp_path / "plans"
    plans.mkdir()
    (plans / f"{SID}.json").write_bytes(DEEP)
    with pytest.raises(ValueError):
        change_receipt.regenerate(tmp_path, SID)
