"""The hello line keeps every field through the real ssh read path.

The router program prints ``approval-key=present`` (or ``missing``) in the
middle of its hello line.  The secret redactor reads ``approval-key`` as a
secret option and replaces the rest of the line, so ``guard-state``,
``caller`` and ``from=`` were lost: the static-route guard refused every
route plan on an installed router (it could not learn the controller's
address) and the blast radius never knew Newton's own connection.  The
tests that pin those features stub ``read_hello`` with raw text, so only
a test through ``_ssh_read`` sees the redaction.
"""
from __future__ import annotations

import functools
import stat
from pathlib import Path

from newton_mcp import route_guard, scans, server
from newton_mcp import ssh_path as _ssh_path

HELLO = (
    "hello {nonce} api=1 version=1.3.8 mode=key prog=aa helper=bb guard=cc init=dd "
    "device=quasar profile=lab approval-key=present guard-state=idle busy=0 caller=newton "
    "role=agent door=ssh tty=0 agent=0 from=192.0.2.5"
)


def _fake_ssh(tmp_path: Path) -> Path:
    """A stand-in for ssh that echoes the hello for the nonce it was sent."""
    script = tmp_path / "fake-transport"
    script.write_text(
        "#!/bin/sh\n"
        'for last; do :; done\n'
        'nonce=${last##* }\n'
        f"printf '%s\\n' \"$(printf '{HELLO}' | sed \"s/{{nonce}}/$nonce/\")\"\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


def test_the_hello_keeps_the_fields_after_approval_key(configured_newton, monkeypatch, tmp_path):
    fake = str(_fake_ssh(tmp_path))
    monkeypatch.setattr(_ssh_path, "resolve_ssh", functools.cache(lambda: fake))
    text = scans.router_text(server.NewtonService().read_hello("quasar"), "hello line")
    assert "approval-key=present guard-state=idle" in text, text
    assert str(route_guard.controller_from_hello(text)) == "192.0.2.5"


def test_other_reads_are_still_redacted(configured_newton, monkeypatch, tmp_path):
    script = tmp_path / "fake-read"
    script.write_text("#!/bin/sh\nprintf \"wireless.default_radio0.key='never-display-this'\\n\"\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(_ssh_path, "resolve_ssh", functools.cache(lambda: str(script)))
    result = server.NewtonService().read("quasar", "uci show wireless")
    assert result["exit_code"] == 0, result
    assert "never-display-this" not in str(result["stdout"]), result
    assert "<redacted:" in result["stdout"]["text"], result


def test_the_hello_stderr_stays_redacted(configured_newton, monkeypatch, tmp_path):
    script = tmp_path / "fake-err"
    script.write_text("#!/bin/sh\nprintf \"wifi key='never-display-this'\\n\" >&2\nexit 1\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(_ssh_path, "resolve_ssh", functools.cache(lambda: str(script)))
    result = server.NewtonService().read_hello("quasar")
    assert "never-display-this" not in str(result["stderr"]), result
    assert "<redacted:" in result["stderr"]["text"], result
