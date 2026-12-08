"""The recipe file: one format, one loader, one resolver.

A recipe is a reviewed TOML file next to the manifest, so the recipes dir
is ``<the manifest's dir>/recipes``.  No real recipe file is in the tree
yet: every test here writes a fixture recipe into a tmp dir and points
``NEWTON_MANIFEST`` at it.

The rules these tests hold:

* every param kind accepts the values of its own kind and refuses the
  rest, and a refusal names the PARAM and never the value;
* a kind that takes digits takes plain ASCII digits: the prefix of the
  net4 kind and the digits of the time kind are never a Unicode digit,
  and a value they refuse is a refusal and never a crash;
* the file itself is refused when it carries an unknown key, a
  placeholder no param declares, a param nothing uses, an id that does
  not match the file name, or an id that is not a recipe id at all;
* ``when`` drops a step and its check when its param is not given;
* ``when = "param=value"`` drops a step and its check unless the
  resolved value of that choice param is that value, and the param it
  names is required like any other: no default and no given value is
  refused as missing;
* the substitution is one pass, so a value can never inject another
  placeholder;
* a broken file is listed with its error, never skipped silently;
* the shipped recipe files do not change: they load and resolve byte for
  byte as they did.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

import pytest

from newton_mcp import recipes as recipes_mod
from newton_mcp.recipes import RecipeError


#: The manifest of the repo: the recipes it ships sit next to it.
REPO_MANIFEST = (
    Path(__file__).resolve().parents[2] / "profiles" / "openwrt" / "manifest.toml"
)


# ---- fixtures --------------------------------------------------------------


def recipe_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the recipes dir at a tmp dir and return it."""
    profiles = tmp_path / "profiles" / "openwrt"
    recipes = profiles / "recipes"
    recipes.mkdir(parents=True, exist_ok=True)
    manifest = profiles / "manifest.toml"
    manifest.write_text("", encoding="utf-8")
    monkeypatch.setenv("NEWTON_MANIFEST", str(manifest))
    return recipes


def write_recipe(recipes: Path, name: str, body: str) -> Path:
    path = recipes / f"{name}.toml"
    path.write_text(body, encoding="utf-8")
    return path


def kind_recipe(kind: str, extra: str = "") -> str:
    """A recipe with one param of the given kind and one step using it."""
    return (
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe that exercises one param kind."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        "[params.value]\n"
        f'kind = "{kind}"\n'
        'help = "the value under test"\n'
        f"{extra}"
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.value='{value}'\n"
        '"""\n'
    )


#: The kind, a value of that kind, and the extra keys the kind needs.
KINDS: dict[str, tuple[str, str]] = {
    "ipv4": ("192.168.50.10", ""),
    "cidr4": ("192.168.50.1/24", ""),
    "mac": ("aa:bb:cc:dd:ee:ff", ""),
    "hostname": ("laptop", ""),
    "name": ("laptop", ""),
    "iface": ("br-lan", ""),
    "int": ("8080", "min = 1\nmax = 65535\n"),
    "choice": ("tcp", 'values = ["tcp", "udp"]\n'),
    "wifi_ssid": ("Guest", ""),
    "wifi_key": ("correct horse battery", ""),
    "wg_pubkey": (
        base64.b64encode(bytes(range(32))).decode("ascii"),
        "",
    ),
    "time": ("23:59:59", ""),
    "weekdays": ("mon tue", ""),
    "net4": ("192.168.50.0/24", ""),
}

#: The bad values every kind refuses: a quote, a newline, a value that is
#: far too long, and an empty value.
COMMON_BAD: tuple[str, ...] = ("'", "\n", "a" * 64, "")

#: The kinds that refuse a brace.  The Wi-Fi name and the passphrase are
#: printable ASCII, so a brace is a value of theirs.
BRACE_KINDS: tuple[str, ...] = tuple(
    kind for kind in sorted(KINDS) if kind not in ("wifi_ssid", "wifi_key")
)

#: The bad values only one kind refuses.
KIND_BAD: dict[str, tuple[str, ...]] = {
    "ipv4": ("192.168.050.10", "192.168.50.10/24", "not-an-ip"),
    "cidr4": ("192.168.50.1", "192.168.50.1/31", "192.168.50.1/7"),
    "mac": ("aa:bb:cc:dd:ee", "aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff:00:11"),
    "hostname": ("Lap-top", "-laptop", "laptop-"),
    "name": ("Laptop", "1laptop", "laptop-x"),
    "iface": ("x" * 16, "br lan", "br/lan"),
    "int": ("08080", "8080.5", "-1", "99999", "0"),
    "choice": ("sctp",),
    "wifi_ssid": ("x" * 33, "a'b", "a\\b"),
    "wifi_key": ("short", "x" * 64, "a'b", "a\\b"),
    "wg_pubkey": (
        base64.b64encode(bytes(range(31))).decode("ascii"),
        base64.b64encode(bytes(range(33))).decode("ascii"),
    ),
    "time": ("24:00:00", "23:59:60", "23:60:00", "9:00:00", "23:59"),
    "weekdays": ("mon mon", "Mon", "mon  tue", "monday"),
    "net4": ("0.0.0.0/0", "10.1.0.0/8", "192.168.50.1/24", "/33", "010.0.0.0/8"),
}


# ---- the kinds -------------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_kind_accepts_its_own_value(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every kind takes the values of its own kind."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    good, extra = KINDS[kind]
    write_recipe(recipes, "kind-test", kind_recipe(kind, extra))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": good})

    assert good in resolved["uci_batch"]
    assert "{" not in resolved["uci_batch"]


@pytest.mark.parametrize("kind", sorted(KINDS))
@pytest.mark.parametrize(
    "bad", COMMON_BAD, ids=["quote", "newline", "toolong", "empty"]
)
def test_a_kind_refuses_a_bad_value_by_name(
    kind: str,
    bad: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bad value is refused before anything else happens, the message
    names the param, and the value itself is never echoed."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    _, extra = KINDS[kind]
    write_recipe(recipes, "kind-test", kind_recipe(kind, extra))

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"value": bad})

    message = str(exc.value)
    assert "value" in message, message
    if bad:
        assert bad not in message, message


@pytest.mark.parametrize("kind", BRACE_KINDS)
def test_a_kind_refuses_a_brace(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A brace is a value of the kinds that are not free text: it would
    end the UCI line it is written in."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    _, extra = KINDS[kind]
    write_recipe(recipes, "kind-test", kind_recipe(kind, extra))

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"value": "{"})
    assert "value" in str(exc.value)
    assert "{" not in str(exc.value)


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_kind_refuses_the_values_only_it_refuses(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The values of another kind are refused too."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    _, extra = KINDS[kind]
    write_recipe(recipes, "kind-test", kind_recipe(kind, extra))

    recipe = recipes_mod.load_recipe("kind-test")
    for bad in KIND_BAD[kind]:
        with pytest.raises(RecipeError) as exc:
            recipes_mod.resolve(recipe, {"value": bad})
        message = str(exc.value)
        assert "value" in message, message
        assert bad not in message, message


@pytest.mark.parametrize("kind", sorted(recipes_mod.KINDS))
def test_a_refusal_says_the_value_is_not_once(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refusal of a bad value says "not" once.

    The table of kinds holds the reason of every kind ("not a dotted IPv4
    address"), so the refusal says "the value is not a dotted IPv4 address"
    and never "the value is not not a dotted IPv4 address".
    """
    recipes = recipe_dir(tmp_path, monkeypatch)
    _, extra = KINDS[kind]
    write_recipe(recipes, "kind-test", kind_recipe(kind, extra))

    recipe = recipes_mod.load_recipe("kind-test")
    for bad in KIND_BAD[kind]:
        with pytest.raises(RecipeError) as exc:
            recipes_mod.resolve(recipe, {"value": bad})
        message = str(exc.value)
        assert message.count("the value is not ") == 1, message
        assert "not not" not in message, message


# ---- the new kinds: time, weekdays, net4 ------------------------------------


#: The values each new kind takes, and the values it refuses.
NEW_KINDS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "time": (
        ("00:00:00", "23:59:59", "07:08:09"),
        (
            "24:00:00",
            "23:59:60",
            "23:60:00",
            "00:60:00",
            "9:00:00",
            "23:59",
            "23:59:59.5",
            "00:00:00 ",
            "00:00:0a",
        ),
    ),
    "weekdays": (
        ("mon", "mon tue", "tue mon", "mon tue wed thu fri sat sun"),
        (
            "mon mon",
            "Mon",
            "mon  tue",
            " mon",
            "mon ",
            "mon!",
            "monday",
            "mon,tue",
            "mon mon tue",
        ),
    ),
    "net4": (
        ("10.0.0.0/8", "192.168.1.0/24", "0.0.0.0/1", "10.0.0.1/32"),
        (
            "0.0.0.0/0",
            "10.1.0.0/8",
            "192.168.1.5/24",
            "/33",
            "010.0.0.0/8",
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.256/8",
        ),
    ),
}


@pytest.mark.parametrize("kind", sorted(NEW_KINDS))
def test_a_new_kind_takes_the_values_of_its_kind(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The three kinds of 1.6.3 take the values of their own kind."""
    good, _ = NEW_KINDS[kind]
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe(kind))

    recipe = recipes_mod.load_recipe("kind-test")
    for value in good:
        resolved = recipes_mod.resolve(recipe, {"value": value})

        assert value in resolved["uci_batch"], (kind, value)
        assert "{" not in resolved["uci_batch"], (kind, value)


@pytest.mark.parametrize("kind", sorted(NEW_KINDS))
def test_a_new_kind_refuses_the_values_of_another_kind(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A value of another kind is refused, and the reason never carries
    the value."""
    _, bad = NEW_KINDS[kind]
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe(kind))

    recipe = recipes_mod.load_recipe("kind-test")
    for value in bad:
        with pytest.raises(RecipeError) as exc:
            recipes_mod.resolve(recipe, {"value": value})

        message = str(exc.value)
        assert "value" in message, (kind, value, message)
        assert value not in message, (kind, value, message)


@pytest.mark.parametrize("kind", sorted(NEW_KINDS))
def test_a_new_kind_is_in_the_table_of_kinds(
    kind: str,
) -> None:
    """The new kinds join ``KINDS``, and ``ALL_KINDS`` follows."""
    assert kind in recipes_mod.KINDS, kind
    assert kind in recipes_mod.ALL_KINDS, kind


def test_the_time_kind_keeps_the_text_it_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time kind returns the same text: ``07:08:09`` stays
    ``07:08:09``."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("time"))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": "07:08:09"})

    assert "set dhcp.skill.value='07:08:09'" in resolved["uci_batch"]


def test_the_weekdays_kind_keeps_the_order_it_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The weekdays kind returns the words in the order they were given."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("weekdays"))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": "tue mon fri"})

    assert "set dhcp.skill.value='tue mon fri'" in resolved["uci_batch"]


def test_the_net4_kind_returns_the_canonical_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The net4 kind returns the canonical text of the network."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("net4"))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": "10.0.0.0/8"})

    assert "set dhcp.skill.value='10.0.0.0/8'" in resolved["uci_batch"]


# ---- the ASCII digits of the new kinds ---------------------------------------


def refusal_of(recipe: dict[str, Any], value: str) -> str:
    """The refusal of one value: a ``RecipeError``, never a plain
    ``ValueError``.

    A kind that lets a value through to ``int()`` raises a ``ValueError``
    out of ``resolve``: that is a crash on agent input, not a refusal, so
    the kind has to refuse the value itself.
    """
    with pytest.raises(ValueError) as exc:
        recipes_mod.resolve(recipe, {"value": value})
    assert isinstance(exc.value, RecipeError), type(exc.value)
    return str(exc.value)


#: The net4 values whose prefix is not plain ASCII digits.
NOT_ASCII_PREFIXES: tuple[str, ...] = (
    "1.2.3.0/²",
    "1.2.3.0/٢٤",
    "1.2.0.0/٢٤",
    "10.0.0.0/08",
    "10.0.0.0/ 8",
    "10.0.0.0/+8",
)


@pytest.mark.parametrize(
    "value",
    NOT_ASCII_PREFIXES,
    ids=[
        "superscript",
        "arabic",
        "arabic-no-host-bits",
        "leading-zero",
        "space",
        "plus",
    ],
)
def test_the_net4_kind_refuses_a_prefix_that_is_not_plain_ascii_digits(
    value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The prefix of the net4 kind is plain ASCII digits.

    ``str.isdigit()`` is true for ``²`` and for the Arabic-Indic digits,
    so the check that took them for digits let ``int()`` raise a
    ``ValueError`` out of ``resolve`` for the superscript one, and took
    the Arabic-Indic one for the prefix 24.  A prefix that is not plain
    ASCII digits is refused by the kind, and the reason never carries the
    value.
    """
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("net4"))

    recipe = recipes_mod.load_recipe("kind-test")
    message = refusal_of(recipe, value)

    assert "value" in message, (value, message)
    assert value not in message, (value, message)


def test_the_net4_kind_still_takes_a_plain_ascii_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plain ASCII prefix is still taken: ``10.0.0.0/8`` resolves."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("net4"))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": "10.0.0.0/8"})

    assert "set dhcp.skill.value='10.0.0.0/8'" in resolved["uci_batch"]


#: The time values whose digits are not ASCII.
NOT_ASCII_TIMES: tuple[str, ...] = ("１２:00:00", "١٢:٠٠:٠٠", "²²:00:00")


@pytest.mark.parametrize(
    "value",
    NOT_ASCII_TIMES,
    ids=["full-width", "arabic", "superscript"],
)
def test_the_time_kind_refuses_digits_that_are_not_ascii(
    value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time kind takes ASCII digits only, and refuses the rest."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("time"))

    recipe = recipes_mod.load_recipe("kind-test")
    message = refusal_of(recipe, value)

    assert "value" in message, (value, message)
    assert value not in message, (value, message)


def test_a_new_kind_default_is_checked_by_its_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default of a new kind is checked by that kind: a bad one refuses
    the file, and the default is never echoed."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("net4", 'default = "10.1.0.0/8"\n'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "10.1.0.0/8" not in message, message


def test_a_value_that_is_not_text_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"value": 42})  # type: ignore[dict-item]
    assert "value" in str(exc.value)


def test_an_extra_value_name_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"value": "192.168.50.10", "bogus": "x"})
    assert "bogus" in str(exc.value)


def test_a_missing_required_value_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {})
    assert "value" in str(exc.value)


# ---- the default -----------------------------------------------------------


#: A default that holds a quote, by the kind that must refuse it.
QUOTE_DEFAULTS: dict[str, str] = {
    "name": "a'b",
    "wifi_ssid": "a'b",
    "wifi_key": "pass'word",
}


@pytest.mark.parametrize("kind", sorted(QUOTE_DEFAULTS))
def test_a_default_with_a_quote_refuses_the_file(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default is checked by the kind of its param when the file loads:
    a default that holds a quote refuses the file, and the default is
    never echoed."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    default = QUOTE_DEFAULTS[kind]
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe(kind, KINDS[kind][1] + f'default = "{default}"\n'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "value" in message, message
    assert "'" not in message, message
    assert default not in message, message


def test_a_default_with_a_newline_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default that holds a newline would end the UCI line it is
    written in, so the file is refused."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("name", 'default = "a\\nb"\n'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "value" in message, message
    assert "a\nb" not in message, message


def test_an_int_default_outside_the_range_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An int default outside the min and max refuses the file."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("int", 'min = 1\nmax = 65535\ndefault = "70000"\n'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "value" in message, message
    assert "70000" not in message, message


def test_a_choice_default_outside_the_values_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A choice default that is not one of the values refuses the file."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("choice", 'values = ["tcp", "udp"]\ndefault = "sctp"\n'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "value" in message, message
    assert "sctp" not in message, message


def test_a_good_default_lands_in_the_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default that is a value of its kind loads, and it lands in the
    batch when the value is not given."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4", 'default = "192.168.1.1"\n'),
    )

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {})

    assert "set dhcp.skill.value='192.168.1.1'" in resolved["uci_batch"]


def test_a_default_is_stored_normalised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default is stored the way its kind stores it: a MAC in lower
    case."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("mac", 'default = "AA:BB:CC:DD:EE:FF"\n'),
    )

    recipe = recipes_mod.load_recipe("kind-test")
    assert recipe["params"]["value"]["default"] == "aa:bb:cc:dd:ee:ff"

    resolved = recipes_mod.resolve(recipe, {})
    assert "set dhcp.skill.value='aa:bb:cc:dd:ee:ff'" in resolved["uci_batch"]


# ---- the step text ---------------------------------------------------------


def long_step_recipe(lines: int) -> str:
    """A recipe whose one step holds ``lines`` UCI lines."""
    body = "\n".join(
        f"set guest.network{index}.name='line{index}'" for index in range(lines)
    )
    return (
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with one long step."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one section."\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        f"{body}\n"
        '"""\n'
    )


def test_a_step_of_forty_lines_loads_and_resolves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A guest network is about twenty UCI lines: a step holds them all."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", long_step_recipe(40))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {})

    assert resolved["uci_batch"].count("set guest.network") == 40


def test_a_step_over_the_cap_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step longer than 16384 characters refuses the file."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", long_step_recipe(1000))

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "16384" in message, message
    assert "step 1" in message, message


# ---- the empty value -------------------------------------------------------


def test_an_empty_value_takes_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty value for a param that has a default takes that default:
    a default is never dropped by an empty value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4", 'default = "192.168.1.1"\n'),
    )

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": ""})

    assert "set dhcp.skill.value='192.168.1.1'" in resolved["uci_batch"]


def test_an_empty_value_with_an_empty_default_drops_the_when_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty value for a param whose default is empty stays "not given":
    the step and the check that need it are dropped."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with an optional step."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        "[params.value]\n"
        'kind = "ipv4"\n'
        'help = "the address"\n'
        "\n"
        "[params.net_name]\n"
        'kind = "wifi_ssid"\n'
        'help = "the optional name"\n'
        'default = ""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.addr='{value}'\n"
        '"""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'when = "net_name"\n'
        'text = """\n'
        "set wireless.skill.ssid='{net_name}'\n"
        '"""\n'
        "\n"
        "[[checks]]\n"
        'when = "net_name"\n'
        'probe = ["uci-equals", "wireless.skill.ssid", "{net_name}"]\n',
    )

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(
        recipe, {"value": "192.168.50.10", "net_name": ""}
    )

    assert "wireless.skill.ssid" not in resolved["uci_batch"]
    assert resolved["probes"] == []


def test_a_required_param_given_an_empty_value_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A param with no default has nothing to fall back on: an empty value
    is refused by the name of the param."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {"value": ""})

    message = str(exc.value)
    assert "value" in message, message


# ---- the file itself ------------------------------------------------------


def test_an_unknown_key_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4") + 'extra_key = "surprise"\n',
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "extra_key" in str(exc.value)


def test_an_unknown_param_key_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4").replace(
            'help = "the value under test"\n',
            'help = "the value under test"\nsurprise = 1\n',
        ),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "surprise" in str(exc.value)


def test_an_undeclared_placeholder_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4").replace("{value}", "{value} {nope}"),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "nope" in str(exc.value)


def test_an_unused_param_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4")
        + "\n[params.spare]\n"
        + 'kind = "ipv4"\n'
        + 'help = "nothing uses this"\n',
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "spare" in str(exc.value)


def test_an_id_that_does_not_match_the_file_name_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4").replace('id = "kind-test"', 'id = "other-name"'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "other-name" in str(exc.value)


@pytest.mark.parametrize("bad_id", ["../x", "X", "with space", "up/case", ""])
def test_a_recipe_id_that_is_not_a_recipe_id_is_refused(
    bad_id: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The id is checked before any path is built, so a name that walks
    out of the recipes dir never reaches the disk."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    with pytest.raises(RecipeError):
        recipes_mod.load_recipe(bad_id)


def test_a_recipe_that_is_not_valid_toml_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", "id = \n")

    with pytest.raises(RecipeError):
        recipes_mod.load_recipe("kind-test")


def test_a_platform_other_than_openwrt_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        kind_recipe("ipv4").replace('platform = "openwrt"', 'platform = "ad"'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "openwrt" in str(exc.value)


def test_the_recipe_carries_the_sha256_of_its_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    recipes = recipe_dir(tmp_path, monkeypatch)
    path = write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    recipe = recipes_mod.load_recipe("kind-test")
    assert recipe["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


# ---- the requires_unset key -------------------------------------------------


#: A recipe whose param is named only by a ``requires_unset`` path.
REQUIRES_UNSET_RECIPE = '''id = "unset-test"
title = "Unset test"
summary = "A recipe that names a path the router must not hold."
platform = "openwrt"
version = 1
risk = "LOW: adds one line."
requires_unset = ["dropbear.{name}"]

[params.name]
kind = "name"
help = "the section that must not be on the router"

[[steps]]
kind = "uci"
text = """
set dhcp.skill.value='1'
"""
'''


def _header_recipe(header: str) -> str:
    """The kind recipe with one extra header key."""
    return kind_recipe("ipv4").replace(
        'risk = "LOW: adds one line."\n',
        f'risk = "LOW: adds one line."\n{header}\n',
    )


def test_a_requires_unset_that_is_not_a_list_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``requires_unset`` names the UCI paths that must NOT be on the router:
    a key that is not a list of paths refuses the file."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        _header_recipe('requires_unset = "dropbear.@dropbear[1]"'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "requires_unset" in str(exc.value)


def test_a_requires_unset_that_holds_something_but_a_path_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``requires_unset`` list that holds anything but a UCI path refuses the
    file: every path is checked before anything is planned."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        _header_recipe('requires_unset = ["dropbear.@dropbear[1]", 7]'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")
    assert "requires_unset" in str(exc.value)


def test_a_recipe_without_requires_unset_loads_with_no_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe that does not name ``requires_unset`` loads with an empty list,
    and resolves to an empty list: nothing has to be absent."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", kind_recipe("ipv4"))

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(recipe, {"value": "192.168.50.10"})

    assert recipe["requires_unset"] == [], recipe
    assert resolved["requires_unset"] == [], resolved


def test_a_requires_unset_path_loads_and_resolves_with_its_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``requires_unset`` path loads as the file wrote it and resolves with
    the value of its param; a placeholder there counts as a use of that param,
    so the file is not refused for a param nothing uses."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "unset-test", REQUIRES_UNSET_RECIPE)

    recipe = recipes_mod.load_recipe("unset-test")
    resolved = recipes_mod.resolve(recipe, {"name": "laptop"})

    assert recipe["requires_unset"] == ["dropbear.{name}"], recipe
    assert resolved["requires_unset"] == ["dropbear.laptop"], resolved


# ---- when, and the one-pass substitution -----------------------------------


def test_when_drops_the_step_and_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step (and its check) with a ``when`` is used only when that param
    is given."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with an optional step."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        "[params.value]\n"
        'kind = "ipv4"\n'
        'help = "the address"\n'
        "\n"
        "[params.net_name]\n"
        'kind = "wifi_ssid"\n'
        'help = "the optional name"\n'
        'default = ""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.addr='{value}'\n"
        '"""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'when = "net_name"\n'
        'text = """\n'
        "set wireless.skill.ssid='{net_name}'\n"
        '"""\n'
        "\n"
        "[[checks]]\n"
        'probe = ["uci-equals", "dhcp.skill.addr", "{value}"]\n'
        "\n"
        "[[checks]]\n"
        'when = "net_name"\n'
        'probe = ["uci-equals", "wireless.skill.ssid", "{net_name}"]\n',
    )

    recipe = recipes_mod.load_recipe("kind-test")
    without = recipes_mod.resolve(recipe, {"value": "192.168.50.10"})
    assert "wireless.skill.ssid" not in without["uci_batch"]
    assert len(without["probes"]) == 1

    with_name = recipes_mod.resolve(
        recipe, {"value": "192.168.50.10", "net_name": "newton-test"}
    )
    assert "wireless.skill.ssid='newton-test'" in with_name["uci_batch"]
    assert len(with_name["probes"]) == 2


def test_an_empty_value_for_an_optional_param_is_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty value is "not given", like the empty default: the step
    that needs the param is dropped, and nothing is refused."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with an optional step."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        "[params.value]\n"
        'kind = "ipv4"\n'
        'help = "the address"\n'
        "\n"
        "[params.net_name]\n"
        'kind = "wifi_ssid"\n'
        'help = "the optional name"\n'
        'default = ""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.addr='{value}'\n"
        '"""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'when = "net_name"\n'
        'text = """\n'
        "set wireless.skill.ssid='{net_name}'\n"
        '"""\n',
    )

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(
        recipe, {"value": "192.168.50.10", "net_name": ""}
    )

    assert "wireless.skill.ssid" not in resolved["uci_batch"]
    assert "set dhcp.skill.addr='192.168.50.10'" in resolved["uci_batch"]


def test_a_wifi_key_value_stays_literal_in_the_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The substitution is one pass: a value that looks like a
    placeholder stays the text it is."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with a passphrase and a MAC."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        "[params.mac]\n"
        'kind = "mac"\n'
        'help = "the device address"\n'
        "\n"
        "[params.net_key]\n"
        'kind = "wifi_key"\n'
        'help = "the passphrase"\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.mac='{mac}'\n"
        "set wireless.skill.key='{net_key}'\n"
        '"""\n',
    )

    recipe = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(
        recipe, {"mac": "aa:bb:cc:dd:ee:ff", "net_key": "xx{mac}xx"}
    )

    assert "set wireless.skill.key='xx{mac}xx'" in resolved["uci_batch"]
    assert "set dhcp.skill.mac='aa:bb:cc:dd:ee:ff'" in resolved["uci_batch"]
    # the MAC is not substituted into the key: one pass, and no other
    assert resolved["uci_batch"].count("aa:bb:cc:dd:ee:ff") == 1


def test_a_resolved_check_must_pass_the_router_grammar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A check that the router would refuse refuses the recipe."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with a bad check."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        "[params.value]\n"
        'kind = "ipv4"\n'
        'help = "the address"\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.addr='{value}'\n"
        '"""\n'
        "\n"
        "[[checks]]\n"
        'probe = ["uci-equals", "dhcp.skill", "{value}"]\n',
    )

    recipe = recipes_mod.load_recipe("kind-test")
    with pytest.raises(RecipeError):
        recipes_mod.resolve(recipe, {"value": "192.168.50.10"})


# ---- when on a value --------------------------------------------------------


#: The choice param of the fixtures below.
CHOICE_PARAM = (
    "[params.mode]\n"
    'kind = "choice"\n'
    'values = ["fast", "slow"]\n'
    'help = "the mode"\n'
)


def when_value_recipe(
    when: str, extra_params: str = "", default: str = ""
) -> str:
    """A recipe with a choice param ``mode`` and a step that waits for the
    value of a param."""
    return (
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with a step that waits for a value."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        f"{CHOICE_PARAM}"
        f"{default}"
        f"{extra_params}"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.base='on'\n"
        '"""\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        f'when = "{when}"\n'
        'text = """\n'
        "set dhcp.skill.mode='on'\n"
        '"""\n'
    )


def when_value_check_recipe(when: str, extra_params: str = "") -> str:
    """A recipe with a choice param ``mode`` and a check that waits for the
    value of a param."""
    return (
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with a check that waits for a value."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        "\n"
        f"{CHOICE_PARAM}"
        f"{extra_params}"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.base='on'\n"
        '"""\n'
        "\n"
        "[[checks]]\n"
        'probe = ["uci-equals", "dhcp.skill.base", "on"]\n'
        "\n"
        "[[checks]]\n"
        f'when = "{when}"\n'
        'probe = ["uci-equals", "dhcp.skill.mode", "on"]\n'
    )


#: A param that is not of kind choice: a ``when`` on its value is refused.
NOT_A_CHOICE_PARAM = (
    "[params.addr]\n"
    'kind = "ipv4"\n'
    'help = "an address"\n'
)


def test_the_loader_refuses_a_when_on_a_value_of_an_undeclared_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``when = "param=value"`` names a param the recipe must declare: the
    file is refused, with the recipe and the step, and never the value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("nosuch=tcp"))

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "step 2" in message, message
    assert "nosuch" in message, message
    assert "tcp" not in message, message


def test_the_loader_refuses_a_when_on_a_value_of_a_param_that_is_not_a_choice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a choice param has values to wait for: another kind is
    refused, with the recipe and the step, and never the value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        when_value_recipe("addr=192.168.50.10", NOT_A_CHOICE_PARAM),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "step 2" in message, message
    assert "addr" in message, message
    assert "choice" in message, message
    assert "192.168.50.10" not in message, message


def test_the_loader_refuses_a_when_on_a_value_the_param_does_not_allow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A value the choice param does not allow is refused, with the recipe
    and the step, and never the value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("mode=sctp"))

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "step 2" in message, message
    assert "mode" in message, message
    assert "sctp" not in message, message


@pytest.mark.parametrize("when", ["=fast", "mode="])
def test_the_loader_refuses_a_when_with_an_empty_side(
    when: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``when`` on a value needs both sides: an empty one is refused."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe(when))

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "step 2" in message, message
    assert "param" in message, message


def test_the_loader_refuses_a_when_with_two_equals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``when`` on a value names one param and one value: two equals are
    refused."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("mode=fast=slow"))

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "step 2" in message, message
    assert "fast=slow" not in message, message


def test_the_loader_refuses_a_when_on_a_value_of_a_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A check's ``when`` is checked the same way, and the refusal names
    the check."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_check_recipe("mode=sctp"))

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "check 2" in message, message
    assert "mode" in message, message
    assert "sctp" not in message, message


def test_each_bad_form_of_a_when_has_its_own_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The five bad forms of a ``when`` on a value are five different
    reasons."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    reasons: list[str] = []
    for when, extra in (
        ("nosuch=tcp", ""),
        ("addr=192.168.50.10", NOT_A_CHOICE_PARAM),
        ("mode=sctp", ""),
        ("=fast", ""),
        ("mode=fast=slow", ""),
    ):
        write_recipe(recipes, "kind-test", when_value_recipe(when, extra))
        with pytest.raises(RecipeError) as exc:
            recipes_mod.load_recipe("kind-test")
        reasons.append(str(exc.value))

    assert len(set(reasons)) == len(reasons), reasons
    # each reason names the recipe and the step it is about
    for reason in reasons:
        assert "kind-test" in reason, reason
        assert "step 2" in reason, reason


def test_a_step_is_kept_by_the_value_of_its_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step with ``when = "param=value"`` is used only when the resolved
    value of that param is that value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("mode=fast"))
    recipe = recipes_mod.load_recipe("kind-test")

    fast = recipes_mod.resolve(recipe, {"mode": "fast"})
    assert "set dhcp.skill.mode='on'" in fast["uci_batch"]
    assert "set dhcp.skill.base='on'" in fast["uci_batch"]

    slow = recipes_mod.resolve(recipe, {"mode": "slow"})
    assert "set dhcp.skill.mode='on'" not in slow["uci_batch"]
    assert "set dhcp.skill.base='on'" in slow["uci_batch"]


def test_a_check_is_kept_by_the_value_of_its_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A check with ``when = "param=value"`` is used only when the resolved
    value of that param is that value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_check_recipe("mode=fast"))
    recipe = recipes_mod.load_recipe("kind-test")

    fast = recipes_mod.resolve(recipe, {"mode": "fast"})
    assert len(fast["probes"]) == 2, fast["probes"]

    slow = recipes_mod.resolve(recipe, {"mode": "slow"})
    assert len(slow["probes"]) == 1, slow["probes"]


def test_the_default_of_a_param_drives_the_when_on_its_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default of the param drives the ``when`` on its value: nobody
    gives the value, and the step of the default is used."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        when_value_recipe("mode=fast", default='default = "fast"\n'),
    )
    recipe = recipes_mod.load_recipe("kind-test")

    resolved = recipes_mod.resolve(recipe, {})

    assert "set dhcp.skill.mode='on'" in resolved["uci_batch"]


def test_a_choice_param_named_by_a_when_on_a_value_stays_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A choice param a ``when`` on a value names is required like any
    other param: nobody gives it and it is refused as missing, by its
    name.  Given, it resolves as before, and a default drives the step of
    its value."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("mode=fast"))
    recipe = recipes_mod.load_recipe("kind-test")

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {})

    message = str(exc.value)
    assert message == "missing value for param(s): mode", message

    # given, the step of that value is used
    given = recipes_mod.resolve(recipe, {"mode": "fast"})
    assert "set dhcp.skill.mode='on'" in given["uci_batch"], given["uci_batch"]

    # with a default, the default drives the step of its value
    write_recipe(
        recipes,
        "kind-test",
        when_value_recipe("mode=fast", default='default = "fast"\n'),
    )
    with_default = recipes_mod.load_recipe("kind-test")
    resolved = recipes_mod.resolve(with_default, {})
    assert "set dhcp.skill.mode='on'" in resolved["uci_batch"], resolved["uci_batch"]


def test_the_bare_when_form_still_means_the_param_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``when = "param"`` is unchanged: the step is used when the param is
    given, and a param nobody gives is still refused by its name."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("mode"))
    recipe = recipes_mod.load_recipe("kind-test")

    given = recipes_mod.resolve(recipe, {"mode": "fast"})
    assert "set dhcp.skill.mode='on'" in given["uci_batch"]

    with pytest.raises(RecipeError) as exc:
        recipes_mod.resolve(recipe, {})
    assert "mode" in str(exc.value)


def test_a_param_named_only_by_a_value_when_counts_as_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The usage check counts the param of either form of ``when``: a param
    no step and no check names otherwise is not "never used"."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", when_value_recipe("mode=fast"))

    recipe = recipes_mod.load_recipe("kind-test")

    assert "mode" in recipe["params"], recipe["params"]


# ---- the no-install key -----------------------------------------------------


def header_recipe(extra: str) -> str:
    """A recipe with the given extra header keys."""
    return (
        'id = "kind-test"\n'
        'title = "Kind test"\n'
        'summary = "A recipe with a header key."\n'
        'platform = "openwrt"\n'
        'version = 1\n'
        'risk = "LOW: adds one line."\n'
        f"{extra}"
        "\n"
        "[params.value]\n"
        'kind = "ipv4"\n'
        'help = "the address"\n'
        "\n"
        "[[steps]]\n"
        'kind = "uci"\n'
        'text = """\n'
        "set dhcp.skill.addr='{value}'\n"
        '"""\n'
    )


def test_a_recipe_that_refuses_the_no_install_mode_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The noinstall key and its reason are read by the loader."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        header_recipe(
            'noinstall = "refuse"\n'
            'noinstall_reason = "the no-install mode cannot read the package"\n'
        ),
    )

    recipe = recipes_mod.load_recipe("kind-test")

    assert recipe["noinstall"] == "refuse", recipe
    assert recipe["noinstall_reason"] == (
        "the no-install mode cannot read the package"
    ), recipe


def test_a_recipe_without_the_noinstall_key_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe without the key carries neither of the two keys."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "kind-test", header_recipe(""))

    recipe = recipes_mod.load_recipe("kind-test")

    assert "noinstall" not in recipe, recipe
    assert "noinstall_reason" not in recipe, recipe


@pytest.mark.parametrize("value", ["allow", "auto", "true", ""])
def test_the_loader_refuses_a_noinstall_value_that_is_not_refuse(
    value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The only value of the noinstall key is ``refuse``."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        header_recipe(
            f'noinstall = "{value}"\n'
            'noinstall_reason = "the no-install mode cannot read the package"\n'
        ),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "refuse" in message, message


def test_the_loader_refuses_a_refusing_recipe_without_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe that refuses the no-install mode says why."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        header_recipe('noinstall = "refuse"\n'),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "noinstall_reason" in message, message


def test_the_loader_refuses_a_reason_without_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reason without the key is a mistake the loader refuses."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        header_recipe(
            'noinstall_reason = "the no-install mode cannot read the package"\n'
        ),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "noinstall" in message, message


def test_the_loader_refuses_a_reason_that_is_too_long(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reason longer than 200 characters refuses the file."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        header_recipe(
            'noinstall = "refuse"\n'
            f'noinstall_reason = "{"x" * 201}"\n'
        ),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "200" in message, message


def test_the_loader_refuses_a_reason_with_a_line_break(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reason is one line of text: a line break in it refuses the file."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(
        recipes,
        "kind-test",
        header_recipe(
            'noinstall = "refuse"\n'
            'noinstall_reason = "a\\nb"\n'
        ),
    )

    with pytest.raises(RecipeError) as exc:
        recipes_mod.load_recipe("kind-test")

    message = str(exc.value)
    assert "kind-test" in message, message
    assert "printable" in message, message


# ---- the shipped recipes ----------------------------------------------------


#: The sha256 of every recipe file the repo ships: a shipped recipe does
#: not change without a change to this test.
SHIPPED_RECIPE_SHA256 = {
    "bufferbloat": "01f23e78da0758ed20b31d33f9c5373d143848fc8061b0287d8a841eec693388",
    "dhcp-reservation": "6afa5aeb9aec6fd7f827c2766b93a1d9180b762d3bb1c26fd6486164e57b3965",
    "dns-host": "ab1f796cc2c4768f590aba58272920a94a179c415c72da54f0ae83a5f8444b77",
    "dns-upstream": "7ae75b7adc5295a7f053c5261b400c3e0c1975a75eeeee2b8d90df84e2d279bf",
    "guest-network": "248375c057348ae0542ce5850350570cf43d81c0ecf52c98b035afd4d785c3e0",
    "port-forward": "2cf0e19c7558f751d547a622ad3b3fa7e8039e4b6c74200c9d2f110c713f78f8",
    "wireguard": "e9f86f82e5730c934f2506650449b35bdac6e657e6f59a66e27dc55c4f6a7623",
}


def test_the_shipped_recipe_files_are_the_ones_the_repo_ships(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The recipe files the repo ships do not change: their bytes are
    pinned here."""
    monkeypatch.setenv("NEWTON_MANIFEST", str(REPO_MANIFEST))

    for recipe_id, digest in sorted(SHIPPED_RECIPE_SHA256.items()):
        path = recipes_mod.recipes_dir() / f"{recipe_id}.toml"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, recipe_id


def test_the_shipped_recipes_load_and_resolve_as_they_did(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The shipped recipes load and resolve byte for byte as they did: the
    1.6.3 format changes do not touch one line of them."""
    monkeypatch.setenv("NEWTON_MANIFEST", str(REPO_MANIFEST))
    from test_recipe_files import GOLDEN
    from test_recipe_files import VALUES

    for recipe_id in sorted(GOLDEN):
        recipe = recipes_mod.load_recipe(recipe_id)
        resolved = recipes_mod.resolve(recipe, VALUES[recipe_id])
        batch, probes = GOLDEN[recipe_id]

        assert resolved["uci_batch"] == batch, recipe_id
        assert resolved["probes"] == probes, recipe_id


# ---- the listing -----------------------------------------------------------


def test_list_recipes_lists_a_broken_file_with_its_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file that does not load is listed with its error, never skipped
    silently."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "aaa-good", kind_recipe("ipv4"))
    write_recipe(recipes, "bbb-broken", "id = \n")

    listed = recipes_mod.list_recipes("openwrt")

    broken = [entry for entry in listed if entry["id"] == "bbb-broken"]
    assert len(broken) == 1, listed
    assert broken[0]["error"], broken
    assert [entry["id"] for entry in listed] == ["aaa-good", "bbb-broken"]


def test_list_recipes_sorts_by_id_and_never_hides_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The listing is sorted by id, and a file of a platform 1.6.1 does
    not know is listed with its error, never skipped silently."""
    recipes = recipe_dir(tmp_path, monkeypatch)
    write_recipe(recipes, "zzz-last", kind_recipe("ipv4"))
    write_recipe(recipes, "aaa-first", kind_recipe("ipv4"))
    write_recipe(
        recipes,
        "mmm-other",
        kind_recipe("ipv4").replace('platform = "openwrt"', 'platform = "ad"'),
    )

    listed = recipes_mod.list_recipes("openwrt")
    assert [entry["id"] for entry in listed] == [
        "aaa-first",
        "mmm-other",
        "zzz-last",
    ]
    assert "error" in listed[1]


def test_list_recipes_of_an_empty_dir_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipe_dir(tmp_path, monkeypatch)
    assert recipes_mod.list_recipes("openwrt") == []
