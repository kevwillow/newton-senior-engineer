#!/usr/bin/env python3
"""1.6.6 P5: plan a change through the real Newton server, show what the owner would see, abort it.

The lab runner stages through scripts/owrt-change.sh and never builds a plan record, so it cannot see the
"What depends on this change" block or the recovery card. This helper runs the checkout's own NewtonService
(the code under test) against one lab router: it plans the batch, loads the hash-checked plan record, renders
the approval text the owner's dialog and terminal show (approve.render_plan_text), checks each --expect regex
against it, and aborts the stage, so nothing is applied. It prints one result line; the rendered text goes to
--out (0600) for the record.

The inventory and the state directory are temporary: the owner's own inventory and state are never read.
Usage (from a scenario [[post]], device "local"):
  blast-plan-check.py --device NAME --host 192.168.1.1 --key KEY --known-hosts FILE --batch-file F --explanation-file F
                      --out FILE [--console NOTE] --expect REGEX [--expect REGEX ...]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
def _toml_str(value: str) -> str:
    return json.dumps(value)  # a JSON string is a valid TOML basic string for these ASCII paths


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--device", required=True, help="the router's own name (newton-router checks it)")
    ap.add_argument("--host", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--known-hosts", required=True)
    ap.add_argument("--batch-file", required=True)
    ap.add_argument("--explanation-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--console", default=None)
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--expect", action="append", required=True)
    args = ap.parse_args(argv)

    os.umask(0o077)  # the server refuses a state directory or inventory others can write
    work = Path(tempfile.mkdtemp(prefix="newton-p5-"))
    try:
        return _run(args, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)  # the inventory names the runner key; leave nothing behind


def _run(args: argparse.Namespace, work: Path) -> int:
    inventory = work / "devices.toml"
    lines = [
        f"[devices.{args.device}]",
        'platform = "openwrt"',
        f"host = {_toml_str(args.host)}",
        'user = "root"',
        'auth = "key"',
        f"key_file = {_toml_str(args.key)}",
        f"known_hosts = {_toml_str(args.known_hosts)}",
        'profile = "lab"',
    ]
    if args.console:
        lines.append(f"console = {_toml_str(args.console)}")
    # the server refuses an inventory that others can write: create it 0600
    with os.fdopen(os.open(inventory, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.environ["NEWTON_INVENTORY"] = str(inventory)
    os.environ["NEWTON_STATE_DIR"] = str(work / "state")
    # owrt-change.sh keeps backups and an audit log under ~/.local/state by
    # default: point all three at the work dir so the runner's own stay untouched
    os.environ["XDG_STATE_HOME"] = str(work / "xdg")
    os.environ["OWRT_BACKUP_DIR"] = str(work / "backups")
    os.environ["OWRT_AUDIT_LOG"] = str(work / "audit.log")

    sys.path.insert(0, str(REPO / "mcp"))
    from newton_mcp import approve, server  # noqa: E402 - after the environment above

    batch = Path(args.batch_file).read_text(encoding="utf-8")
    explanation = json.loads(Path(args.explanation_file).read_text(encoding="utf-8"))
    svc = server.NewtonService()
    planned = svc.plan(args.device, batch, args.timeout, explanation=explanation, owner_confirmed_in_chat=True)
    sid = planned.get("session_id")
    if not isinstance(sid, str):
        print(f"blast-check: the plan returned no session: {planned.get('error', sorted(planned))}")
        return 1
    aborted: dict = {}
    try:
        record = approve._load_plan(sid)
        expl, digest = approve.validate_plan_for_approval(record)
        text = approve.render_plan_text(sid, record, expl, digest)
    finally:
        aborted = svc.abort(args.device, sid)
    if aborted.get("exit_code") != 0:
        print(f"blast-check: the abort of {sid} failed ({aborted.get('exit_code')}); abort it by hand")
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    missing = [rx for rx in args.expect if not re.search(rx, text, re.MULTILINE)]
    if missing:
        print(f"blast-check: {len(missing)} of {len(args.expect)} expected lines missing: {missing}")
        return 1
    print(f"blast-check: {len(args.expect)}/{len(args.expect)} expected lines present; aborted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
