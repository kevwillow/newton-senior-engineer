"""The wifi-settings recipe of the repo: the exact batch it resolves to.

The recipe is read from the repo's own ``profiles/openwrt/recipes`` (no
fixture): it is a file Newton ships, so what it resolves to is pinned
here, line by line.  A recipe that drifts changes what the router is told
to do, so the whole batch and the whole probe list are written out.

The rules these tests hold:

* the file loads, and it is the recipe it says it is;
* one golden test: the exact ``uci_batch``, the exact probes and the
  resolved ``requires_set``, from a full set of synthetic values;
* another security mode changes the encryption line and the encryption
  probe, and nothing else;
* no probe of the recipe names the Wi-Fi key, whatever the security mode,
  and the router's own probe grammar refuses a check that does;
* the golden batch is accepted by the touched check the plan path runs
  on the resolved lines (ADR-010), and its probes pass the router's own
  probe grammar;
* a value its kind refuses is refused by the name of its param, and the
  value itself is never echoed;
* on a router Newton cannot install on the change is not one Newton
  applies itself, the recipe does not refuse that mode on its own, and
  the owner script refuses the batch: a Wi-Fi key never goes into a
  script.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from newton_mcp.openwrt import noinstall_checks
from newton_mcp.openwrt import owner_ops
from newton_mcp import probes
from newton_mcp import recipes as recipes_mod
from newton_mcp.openwrt import touched
from newton_mcp.openwrt.owner_backup import Backup
from newton_mcp.recipes import RecipeError
from newton_mcp.server import Device, NewtonError
from test_recipe_files import SSID
from test_recipe_files import TEST_KEY


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "profiles" / "openwrt" / "manifest.toml"

#: The id of the recipe: the file stem and the ``id`` key are the same.
RECIPE_ID = "wifi-settings"

#: The wifi-iface section the tests change, and the Wi-Fi name they give
#: it.  The key is the synthetic 44-character value the recipe files
#: already use for the guest network: never a real key.
IFACE = "default_radio1"
KEY = TEST_KEY

#: The security modes the recipe allows, and the one the golden batch
#: uses (the recipe's own default).
ENCRYPTIONS = ("sae", "sae-mixed", "psk2")
GOLDEN_ENCRYPTION = "sae-mixed"

#: The values of the recipe: a full set, every param given.
VALUES: dict[str, str] = {
    "iface": IFACE,
    "ssid": SSID,
    "key": KEY,
    "encryption": GOLDEN_ENCRYPTION,
}

#: What the plan path hands the owner when the path the recipe needs is
#: not set on the router.
OWNER_COMMAND = "create the Wi-Fi network in LuCI first"


@pytest.fixture(autouse=True)
def the_real_recipes_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipes dir of this repo, whatever the environment says.

    ``recipes.recipes_dir()`` sits next to the manifest, so the manifest
    of the repo is pointed at: the tests below read the file that ships.
    """
    monkeypatch.setenv("NEWTON_MANIFEST", str(MANIFEST))


def _resolve(values: dict[str, str] | None = None) -> dict:
    """The recipe of the repo, resolved with the values given (the golden
    values when none are given)."""
    recipe = recipes_mod.load_recipe(RECIPE_ID)
    return recipes_mod.resolve(recipe, VALUES if values is None else values)


# ---- the golden batch -------------------------------------------------------


GOLDEN_BATCH = f"""\
set wireless.{IFACE}.ssid='{SSID}'
set wireless.{IFACE}.encryption='{GOLDEN_ENCRYPTION}'
set wireless.{IFACE}.key='{KEY}'
set wireless.{IFACE}.disabled='0'
"""

GOLDEN_PROBES = [
    ["uci-equals", f"wireless.{IFACE}.ssid", SSID],
    ["uci-equals", f"wireless.{IFACE}.encryption", GOLDEN_ENCRYPTION],
    ["uci-equals", f"wireless.{IFACE}.disabled", "0"],
]

#: The path the router must already hold: the radio of the Wi-Fi network.
GOLDEN_REQUIRES_SET = [f"wireless.{IFACE}.device"]


# ---- the file ---------------------------------------------------------------


def test_the_wifi_settings_recipe_loads() -> None:
    """The recipe file of the repo loads: a file that does not load is
    listed with its error and never planned.

    It is the recipe it says it is: one step, three checks, the four
    params the owner fills, and the path the router must already hold
    with the owner's own way to make it exist.
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert recipe["id"] == RECIPE_ID
    assert recipe["platform"] == "openwrt"
    assert recipe["version"] == 1
    assert sorted(recipe["params"]) == ["encryption", "iface", "key", "ssid"]
    assert recipe["params"]["encryption"]["values"] == list(ENCRYPTIONS)
    assert recipe["params"]["encryption"]["default"] == GOLDEN_ENCRYPTION
    assert len(recipe["steps"]) == 1
    assert len(recipe["checks"]) == 3
    assert recipe["requires_set"] == ["wireless.{iface}.device"]
    assert recipe["owner_command"] == OWNER_COMMAND


# ---- the golden batch -------------------------------------------------------


def test_the_golden_batch_of_the_wifi_settings_recipe() -> None:
    """The recipe resolves to the exact batch, the exact probes and the
    exact path the router must already hold.

    The whole text is pinned: a recipe that drifts changes what the
    router is told to do.  The batch sets the name, the security mode and
    the passphrase, and turns the network on.
    """
    resolved = _resolve()

    assert resolved["uci_batch"] == GOLDEN_BATCH
    assert resolved["probes"] == GOLDEN_PROBES
    assert resolved["requires_set"] == GOLDEN_REQUIRES_SET


# ---- the security mode ------------------------------------------------------


@pytest.mark.parametrize("encryption", ("psk2", "sae"))
def test_another_security_mode_changes_only_the_encryption_line_and_probe(
    encryption: str,
) -> None:
    """``psk2`` and ``sae`` change the encryption line and the encryption
    probe, and nothing else: the name, the passphrase, the line that
    turns the network on and the other two probes are the golden ones.
    """
    resolved = _resolve(dict(VALUES, encryption=encryption))

    assert resolved["uci_batch"] == GOLDEN_BATCH.replace(
        f"encryption='{GOLDEN_ENCRYPTION}'", f"encryption='{encryption}'"
    )
    assert resolved["probes"] == [
        [field.replace(GOLDEN_ENCRYPTION, encryption) for field in probe]
        for probe in GOLDEN_PROBES
    ]
    assert resolved["requires_set"] == GOLDEN_REQUIRES_SET
    # exactly one line of the batch moved, and it is the encryption line
    moved = [
        (golden, line)
        for golden, line in zip(
            GOLDEN_BATCH.splitlines(), resolved["uci_batch"].splitlines()
        )
        if golden != line
    ]
    assert moved == [
        (
            f"set wireless.{IFACE}.encryption='{GOLDEN_ENCRYPTION}'",
            f"set wireless.{IFACE}.encryption='{encryption}'",
        )
    ]


# ---- the key never goes into a check ----------------------------------------


@pytest.mark.parametrize("encryption", ENCRYPTIONS)
def test_no_probe_of_the_recipe_names_the_key(encryption: str) -> None:
    """The batch writes the passphrase, and no probe of the recipe names
    it: neither the option nor the value, whatever the security mode.

    A probe record is not masked the way a UCI value is, so a check on
    the key would carry the passphrase; the router's own probe grammar
    refuses such a check with ``secret-option``.
    """
    resolved = _resolve(dict(VALUES, encryption=encryption))

    assert f"set wireless.{IFACE}.key='{KEY}'" in resolved["uci_batch"]
    for probe in resolved["probes"]:
        for field in probe:
            assert KEY not in field
            assert not field.endswith(".key")

    with pytest.raises(NewtonError) as exc:
        probes.validate_probes([["uci-equals", f"wireless.{IFACE}.key", KEY]])
    assert "secret-option" in str(exc.value)


# ---- the plan path's touched check ------------------------------------------


def test_the_golden_batch_passes_the_touched_check() -> None:
    """The plan path derives the touched controls from the RESOLVED lines
    and seals their probes together with the recipe's own probes
    (ADR-010): the derivation accepts the golden batch, the seal does
    not refuse it, and the recipe's probes pass the router's own probe
    grammar."""
    resolved = _resolve()

    entries = touched.derive_touched_entries(resolved["uci_batch"])
    assert isinstance(entries, list)

    sealed, manifest_probes = touched.seal_manifest_ids(
        [], entries, extra_probes=resolved["probes"]
    )
    assert sealed == entries

    # the recipe's own probes are sealed with the manifest's, in the same
    # cap: a plan that does not fit is refused, never trimmed
    assert probes.validate_probes(resolved["probes"]) == resolved["probes"]
    assert len(manifest_probes) + len(resolved["probes"]) <= probes.MAX_PROBE_LINES
    assert (
        touched.sealed_probes_bytes(manifest_probes)
        + touched.sealed_probes_bytes(resolved["probes"])
        <= probes.MAX_PROBES_BYTES
    )


# ---- the values a recipe may take -------------------------------------------


def test_a_key_of_seven_characters_is_refused() -> None:
    """A passphrase shorter than eight characters is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, key="short77"))

    message = str(exc.value)
    assert "key" in message, message
    assert "short77" not in message


def test_a_key_with_a_quote_is_refused() -> None:
    """A passphrase that holds a quote could end the quoting of the batch
    line: it is refused, and the refusal names the param, never the
    value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, key="it's a key"))

    message = str(exc.value)
    assert "key" in message, message
    assert "it's a key" not in message


def test_a_security_mode_the_recipe_does_not_allow_is_refused() -> None:
    """A security mode outside the recipe's own list is refused, and the
    refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, encryption="wep"))

    message = str(exc.value)
    assert "encryption" in message, message
    assert "wep" not in message


def test_a_section_name_with_a_space_is_refused() -> None:
    """A wifi-iface section that is not a UCI section name is refused,
    and the refusal names the param, never the value."""
    with pytest.raises(RecipeError) as exc:
        _resolve(dict(VALUES, iface="my radio"))

    message = str(exc.value)
    assert "iface" in message, message
    assert "my radio" not in message


# ---- the no-install decision ------------------------------------------------


def test_the_no_install_decision_of_a_wifi_change_is_not_auto() -> None:
    """The change is not one Newton applies itself on a router it cannot
    install on: it is neither a DHCP reservation nor a DNS change, so the
    plan says it needs an owner script.
    """
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(batch, risk="low")

    assert auto is False, reason
    assert reason == (
        noinstall_checks.OWNER_SCRIPT_REASON
        + "it holds a change that is not on the list Newton applies by itself"
    )


def test_the_no_install_decision_stays_not_auto_with_the_routers_own_type() -> None:
    """With the type the router holds for the section the answer is the
    same: the Wi-Fi class allows the name and the passphrase only, and
    the encryption and disabled lines are outside it.
    """
    batch = _resolve()["uci_batch"]

    auto, reason = noinstall_checks.auto_apply_decision(
        batch, {("wireless", IFACE): "wifi-iface"}, risk="low"
    )

    assert auto is False, reason
    assert reason == (
        noinstall_checks.OWNER_SCRIPT_REASON
        + "it holds a change that is not on the list Newton applies by itself"
    )


def test_the_owner_script_refuses_the_batch_because_it_carries_the_key() -> None:
    """An owner script is approved byte for byte, so it never carries a
    secret; the batch is refused on the key line, and the refusal never
    echoes the value.

    The same batch without the key line is one an owner script could
    carry, so the refusal is the key's own.
    """
    batch = _resolve()["uci_batch"]
    backup = Backup(
        configs={
            "wireless": {
                IFACE: {
                    ".type": "wifi-iface",
                    ".name": IFACE,
                    "device": "radio1",
                    "ssid": "old-name",
                    "encryption": "psk2",
                    "disabled": "1",
                }
            }
        }
    )
    device = Device(
        name="lab-r1",
        platform="openwrt",
        host="192.0.2.1",
        user="root",
        profile="lab",
        access="no-install",
    )

    with pytest.raises(owner_ops.OwnerScriptError) as exc:
        owner_ops.parse_batch(batch, backup, device)

    message = str(exc.value)
    assert message == owner_ops.SECRET_REFUSAL
    assert KEY not in message

    without_the_key = "".join(
        line + "\n" for line in batch.splitlines() if ".key=" not in line
    )
    ops = owner_ops.parse_batch(without_the_key, backup, device)
    assert [op.option for op in ops] == ["ssid", "encryption", "disabled"]


def test_the_recipe_does_not_refuse_the_no_install_mode_itself() -> None:
    """The recipe carries no ``noinstall`` key: nothing refuses the mode
    before the router is read, and the refusal comes from the batch
    itself (the owner script will not carry a key).
    """
    recipe = recipes_mod.load_recipe(RECIPE_ID)

    assert "noinstall" not in recipe
