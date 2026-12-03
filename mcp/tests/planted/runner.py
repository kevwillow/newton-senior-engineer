#!/usr/bin/env python3
"""Planted-defect runner for the MCP package (part of the repo at tests/planted/).

usage: python3 tests/planted/runner.py <repo root> [--only IDS] [--out FILE]

Each defects_*.py beside this script defines MUTANTS = [(id, description,
path, old, new, [pytest args])] plus the names of the test files.  For each
defect this runner copies the repo into a scratch dir laid out like a
checkout, checks `old` occurs EXACTLY once in the named file (else STALE),
runs the named test on the UNMUTATED copy, replaces `old` and runs the
same test on the mutant.  One row per defect is printed:

    ID  STATUS  baseline  first-failing-test  description

`baseline` says whether the named test passed on the unmutated copy
(`pass`) or did not (`fail`); a defect is KILLED only when it did, because
a test that is already red proves nothing about the mutant.  A defect
whose text is gone from the file is STALE, a defect whose named test does
not pass on the unmutated copy is BROKEN, and the last row counts every
status.

The copy holds the profiles of the repo beside the package, the way a
checkout holds them, so a test that reads ``profiles/`` (the recipe files)
reads them in the scratch copy too.

The full run is slow (seconds per defect); it is intentionally separate from
the normal suite.  The fast staleness check lives in
tests/test_planted_defects_current.py.
"""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

runner = Path(__file__).resolve()
wt = Path(sys.argv[1]).resolve()

only = None
out = None
files = None
args = sys.argv[2:]
while args:
    a = args.pop(0)
    if a == "--only":
        only = set(args.pop(0).split(","))
    elif a == "--out":
        out = args.pop(0)
    elif a == "--files":
        files = args.pop(0).split(",")

if files:
    mfiles = [runner.parent / f for f in files]
else:
    mfiles = sorted(runner.parent.glob("defects_*.py"))

mods = []
for mfile in mfiles:
    spec = importlib.util.spec_from_file_location(mfile.stem, mfile)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mods.append(mod)


def _python() -> str:
    """The interpreter that runs the tests: the venv of the package."""
    for candidate in (wt / "mcp" / ".venv" / "bin" / "python",
                      wt / ".venv" / "bin" / "python"):
        if candidate.exists():
            return str(candidate)
    return sys.executable


def _copy_repo(root: Path) -> Path:
    """A copy of the repo in root, laid out like a checkout.

    The package and the tests sit under ``mcp/`` and the profiles of the
    repo beside them, so a test that reads ``profiles/`` (the recipe
    files) reads the files of the repo the way it reads them in a
    checkout.  The returned path is the directory the tests run in.
    """
    mcp = root / "mcp"
    mcp.mkdir(parents=True)
    ignore = shutil.ignore_patterns("__pycache__")
    shutil.copytree(wt / "mcp" / "newton_mcp", mcp / "newton_mcp", ignore=ignore)
    shutil.copytree(wt / "mcp" / "tests", mcp / "tests", ignore=ignore)
    if (wt / "mcp" / "pyproject.toml").exists():
        shutil.copy(wt / "mcp" / "pyproject.toml", mcp / "pyproject.toml")
    if (wt / "profiles").is_dir():
        shutil.copytree(wt / "profiles", root / "profiles", ignore=ignore)
    return mcp


def _test_args(targs: list[str]) -> list[str]:
    """The pytest arguments of a defect, relative to the scratch dir.

    The tests run in the ``mcp/`` of the scratch dir, so the repo-relative
    test paths lose their "mcp/".
    """
    return [
        Path(arg.split("::")[0]).relative_to("mcp").as_posix()
        + ("::" + arg.split("::")[1] if "::" in arg else "")
        for arg in targs
    ]


def _pytest(
    py: str, cwd: Path, env: dict[str, str], test_args: list[str]
) -> subprocess.CompletedProcess[str]:
    """One pytest run of the named tests in the scratch copy."""
    cmd = [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x",
           "--tb=no", "-rf", *test_args]
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=1800)


def _failing(stdout: str) -> list[str]:
    """The tests pytest reported as failed."""
    return re.findall(r"^FAILED (\S+)", stdout, re.M)


py = _python()
lines = []
counts = {"KILLED": 0, "SURVIVED": 0, "STALE": 0, "BROKEN": 0, "ERROR": 0}


def _say(line: str) -> None:
    """Print one row, keep it, and count its status."""
    print(line, flush=True)
    lines.append(line)
    status = line.split("\t")[1]
    if status in counts:
        counts[status] += 1


tmp = Path(tempfile.mkdtemp(prefix="mcp-mutate.")).resolve()
try:
    for mod in mods:
        for mid, desc, path, old, new, targs in mod.MUTANTS:
            if only and mid not in only:
                continue
            if old == new:
                _say(f"{mid}\tSTALE\t-\t(old == new)\t{desc}")
                continue
            source = wt / path
            if not source.exists():
                _say(f"{mid}\tSTALE\t-\t(the file the defect names is gone)\t{desc}")
                continue
            text = source.read_text()
            if text.count(old) != 1:
                _say(f"{mid}\tSTALE\t-\t(old text occurs {text.count(old)} times)\t{desc}")
                continue
            root = tmp / mid
            root.mkdir(parents=True)
            cwd = _copy_repo(root)
            try:
                target = cwd / Path(path).relative_to("mcp")
            except ValueError:
                _say(f"{mid}\tERROR\t-\t(the defect names a file outside the package)\t{desc}")
                continue
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            test_args = _test_args(targs)
            # The named test must pass on the unmutated copy: a test that
            # is already red proves nothing about the mutant.
            base = _pytest(py, cwd, env, test_args)
            if base.returncode != 0:
                failed = _failing(base.stdout)
                why = failed[0] if failed else f"rc={base.returncode}"
                _say(f"{mid}\tBROKEN\tfail\t{why}\t{desc}")
                continue
            target.write_text(text.replace(old, new))
            r = _pytest(py, cwd, env, test_args)
            failed = _failing(r.stdout)
            if r.returncode == 0:
                _say(f"{mid}\tSURVIVED\tpass\t\t{desc}")
            elif failed:
                _say(f"{mid}\tKILLED\tpass\t{failed[0]}\t{desc}")
            else:
                tail = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
                _say(f"{mid}\tERROR\tpass\trc={r.returncode} {tail}\t{desc}")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

summary = "\t".join(["SUMMARY"] + [f"{k}={v}" for k, v in counts.items()])
print(summary, flush=True)
lines.append(summary)
if out:
    Path(out).write_text("\n".join(lines) + "\n")
