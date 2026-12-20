"""The fixtures of the Active Directory tests.

The tests that run the generated Windows write setup need the printed
script and the stub write helpers of the build.  The two fixtures are
in ``windows_run.py``, and they are here so that every test module of
this directory may ask for them.
"""

from datetime import datetime, timezone

import pytest

from newton_mcp.ad.write import apply as ad_apply
from windows_run import helpers, windows_script  # noqa: F401

#: The clock of the fake DCs (``harness.Lab``, ``fake_helper``): the
#: approvals of these tests are minted for it.
LAB_NOW = 1800000000


@pytest.fixture(autouse=True)
def _host_clock_is_the_lab_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The host-side approval-window check (Phase 3 D2) reads the same clock
    as the fake DCs.  A test of that check passes ``now`` itself."""
    monkeypatch.setattr(
        ad_apply, "_wall_now", lambda: datetime.fromtimestamp(LAB_NOW, timezone.utc)
    )


@pytest.fixture(autouse=True)
def _not_an_ssh_session(monkeypatch: pytest.MonkeyPatch) -> None:
    """The build helper refuses its overrides when SSH_CONNECTION or
    SSH_CLIENT is set, and the tests drive it with overrides.  Run from an
    ssh login, the helper inherited those and 72 tests failed.  A test of
    the refusal sets them itself, in the env it passes."""
    for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)
