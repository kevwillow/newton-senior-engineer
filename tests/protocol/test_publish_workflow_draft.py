"""The publish workflow's draft step makes a release gh accepts, titled and noted like the old ones.

The step's shell is lifted out of .github/workflows/publish.yml and run for real against a fake
`gh` that records its arguments. The v2.0.0 tag run failed because `--notes-from-tag` cannot go
with `--repo` (and would only have given "Release v2.0.0" and the tag's signature block as notes).
Releases up to v1.6.6 are titled "v1.6.6 (2026-12-13)" and carry that version's CHANGELOG section.
"""

import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github/workflows/publish.yml"
STEP = "- name: Create the draft release with the files and SHA256SUMS"

FAKE_GH = """#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a"; done > "$GH_ARGS"
for a in "$@"; do
  case "$prev" in --notes-file|-F) cp "$a" "$GH_NOTES" ;; esac
  prev="$a"
done
"""


def _draft_step_script() -> str:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == STEP)
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    body = []
    indent = None
    for line in lines[run + 1 :]:
        if line.strip() and indent is None:
            indent = len(line) - len(line.lstrip())
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:] if line.strip() else "")
    return "\n".join(body) + "\n"


def _version() -> str:
    return tomllib.loads((REPO / "mcp/pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def _run_step(tmp_path: Path, changelog: str, tag: str) -> subprocess.CompletedProcess:
    work = tmp_path / "work"
    (work / "dist").mkdir(parents=True)
    (work / "dist/newton_mcp-x.whl").write_bytes(b"wheel")
    (work / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    bundle = tmp_path / "attestation.json"
    bundle.write_text("{}", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "gh").write_text(FAKE_GH, encoding="utf-8")
    (bindir / "gh").chmod(0o755)
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "TAG": tag,
        "BUNDLE": str(bundle),
        "GITHUB_REPOSITORY": "owner/repo",
        "RUNNER_TEMP": str(tmp_path),
        "GH_ARGS": str(tmp_path / "gh-args"),
        "GH_NOTES": str(tmp_path / "gh-notes"),
    }
    return subprocess.run(
        ["bash", "-e", "-c", _draft_step_script()], cwd=work, env=env, capture_output=True, text=True, check=False
    )


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("sha256sum") is None, reason="needs bash and sha256sum")
def test_draft_step_titles_and_notes_the_release_from_the_changelog(tmp_path):
    ver = _version()
    real = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    done = _run_step(tmp_path, real, f"v{ver}")
    assert done.returncode == 0, done.stdout + done.stderr

    args = (tmp_path / "gh-args").read_text(encoding="utf-8").splitlines()
    assert "--notes-from-tag" not in args
    assert args[:3] == ["release", "create", f"v{ver}"]
    assert "--draft" in args and "--verify-tag" in args
    date = re.search(rf"^## \[{re.escape(ver)}\] - (\S+)$", real, re.M).group(1)
    assert args[args.index("--title") + 1] == f"v{ver} ({date})"

    section = real.split(f"## [{ver}] - {date}\n", 1)[1].split("\n## [", 1)[0].strip()
    assert (tmp_path / "gh-notes").read_text(encoding="utf-8").strip() == section
    assert not any(a.endswith("notes.md") for a in args if not a.startswith(str(tmp_path)))


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("sha256sum") is None, reason="needs bash and sha256sum")
def test_draft_step_refuses_a_tag_with_no_changelog_section(tmp_path):
    done = _run_step(tmp_path, "# Changelog\n\n## [1.0.0] - 2026-01-01\n\n- old\n", "v9.9.9")
    assert done.returncode != 0
    assert not (tmp_path / "gh-args").exists()
    assert "9.9.9" in done.stdout + done.stderr
