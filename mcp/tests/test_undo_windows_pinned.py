"""Phase 3 U1 (ruled 2026-12-15): OpenWrt and Active Directory each keep their
own undo window, and every layer of one platform agrees on it.

Scope: the two platforms Phase 3 measured.  The vendor adapters (VyOS,
RouterOS, Junos) use their own confirm or scheduled restore and are not
pinned here.

The ranges differ by design (an AD change must replicate between DCs), so
this test does not ask them to match each other.  It pins each platform's
range in every layer that enforces it, so a change to one layer alone fails
here.  Shell and PowerShell layers are read as text: they cannot be
imported.
"""

from __future__ import annotations

import re
from pathlib import Path

from newton_mcp.ad.write import recipe as ad_recipe, request as ad_request
from newton_mcp.openwrt import owner_script, rpcd_txn

REPO = Path(__file__).resolve().parents[2]
MCP = REPO / "mcp" / "newton_mcp"

#: The ruled ranges, in seconds: (lowest, highest).
OPENWRT_INSTALLED = (60, 600)
OPENWRT_NO_INSTALL = (120, 600)
AD_CHANGE = (120, 1800)
AD_UNLOCK = 120
AD_RECIPE = 1200


def _text(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


def test_openwrt_installed_every_layer_takes_60_to_600() -> None:
    low, high = OPENWRT_INSTALLED
    host_check = f"not {low} <= timeout_s <= {high}"
    assert host_check in _text("mcp/newton_mcp/service/plan.py")
    assert host_check in _text("mcp/newton_mcp/service/lifecycle.py")
    router = _text("device/openwrt/newton-router/newton-router")
    is_t = re.search(r"^is_t\(\) \{\n(?:.*\n)*?\}", router, re.MULTILINE)
    assert is_t is not None
    assert f'[ "$1" -ge {low} ] && [ "$1" -le {high} ]' in is_t.group(0)
    assert f"(( T >= {low} && T <= {high} ))" in _text("scripts/owrt-change.sh")
    # the router arms the guard 30 s past the rollback, and the guard must
    # take that longest arm
    assert '"$GUARD" arm "$sid" "$((t + 30))"' in router
    guard = _text("device/openwrt/newton-guard/newton-guard")
    valid_timeout = re.search(r"^valid_timeout\(\) \{\n(?:.*\n)*?\}", guard, re.MULTILINE)
    assert valid_timeout is not None
    guard_max = re.search(r'\[ "\$1" -le ([0-9]+) \]', valid_timeout.group(0))
    assert guard_max is not None and int(guard_max.group(1)) >= high + 30


def test_openwrt_no_install_takes_120_to_600() -> None:
    # one source: noinstall_flow and owner_flow check against these two
    # constants; the rpcd transaction takes the plan's own window and its
    # own bound must take the longest one
    assert (owner_script.WINDOW_MIN_S, owner_script.WINDOW_MAX_S) == OPENWRT_NO_INSTALL
    assert rpcd_txn.MAX_WINDOW_S >= OPENWRT_NO_INSTALL[1]


def test_ad_change_every_layer_takes_120_to_1800() -> None:
    low, high = AD_CHANGE
    assert (ad_request.WINDOW_MIN_S, ad_request.WINDOW_MAX_S) == AD_CHANGE
    assert ad_request.UNLOCK_WINDOW_S == AD_UNLOCK
    ps1 = _text("mcp/newton_mcp/ad/collector/write.ps1")
    assert f"$script:WindowMin = {low}" in ps1
    assert f"$script:WindowMax = {high}" in ps1
    assert f"$script:UnlockWindow = {AD_UNLOCK}" in ps1
    samba = _text("mcp/newton_mcp/ad/collector/newton-ad-samba-write")
    assert f"WINDOW_MIN_S = {low}" in samba
    assert f"WINDOW_MAX_S = {high}" in samba
    assert f"UNLOCK_WINDOW_S = {AD_UNLOCK}" in samba


def test_ad_recipe_runs_in_one_fixed_window_inside_the_ad_range() -> None:
    low, high = AD_CHANGE
    assert ad_recipe.RECIPE_WINDOW_S == AD_RECIPE
    assert low <= AD_RECIPE <= high
