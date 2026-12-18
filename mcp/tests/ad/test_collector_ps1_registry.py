"""The registry settings of the Windows collector, run under PowerShell 7.

A registry read that fails is not a value the registry does not hold: the
collector says "error" or "denied" for it, and keeps "unavailable" for a key
or a value that is not there.  On Linux every registry call fails, so this
probe sees only the failure branch; the not-there branch is proven on a
Windows domain controller.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from pwsh_path import PWSH, require_pwsh

AD_DIR = Path(__file__).resolve().parent
PROBE = AD_DIR / "collector_registry_probe.ps1"
COLLECTOR = AD_DIR.parents[1] / "newton_mcp" / "ad" / "collector" / "collector.ps1"


SETTINGS = [
    "Services\\NTDS\\Parameters\\LDAPServerIntegrity",
    "Services\\NTDS\\Parameters\\LdapEnforceChannelBinding",
    "Control\\Lsa\\LmCompatibilityLevel",
    "Control\\Lsa\\NoLMHash",
    "Control\\Lsa\\RestrictAnonymous",
    "Control\\Lsa\\MSV1_0\\RestrictSendingNTLMTraffic",
    "Control\\Lsa\\MSV1_0\\RestrictReceivingNTLMTraffic",
    "Services\\Netlogon\\Parameters\\RestrictNTLMInDomain",
    "Services\\Netlogon\\Parameters\\FullSecureChannelProtection",
    "Services\\Netlogon\\Parameters\\VulnerableChannelAllowList",
]


def _probe() -> dict:
    shell = require_pwsh(PWSH, "the registry probe of the collector")
    finished = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(PROBE), str(COLLECTOR)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert finished.returncode == 0, finished.stderr
    return json.loads(finished.stdout)


def test_a_registry_read_that_fails_is_an_error_not_an_absent_value() -> None:
    section = _probe()["settings"]
    assert section["status"] == "ok"
    keys = [item["key"] for item in section["items"]]
    assert keys == [f"HKLM\\SYSTEM\\CurrentControlSet\\{name}" for name in SETTINGS]
    for item in section["items"]:
        assert item["source"] == "registry"
        assert item["status"] == "error", item
        assert item["value"] == ""


def test_an_access_refusal_is_denied_however_deeply_it_is_wrapped() -> None:
    """Windows PowerShell 5.1 wraps a .NET method's exception in a
    MethodInvocationException: the refusal inside it is still 'denied'."""
    assert _probe()["classify"] == {
        "security": "denied",
        "unauthorized": "denied",
        "wrapped_security": "denied",
        "wrapped_twice": "denied",
        "io": "error",
        "wrapped_io": "error",
    }
