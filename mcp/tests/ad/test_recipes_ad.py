"""The Active Directory recipe files (1.6.2).

A recipe is a reviewed file that plans a common AD job.  It is checked
whole when it loads, so a recipe that could never plan is refused before
it plans half of a domain, and a refusal of a value names the param and
never the value: a name of the directory is data that never reaches a
message.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from newton_mcp.ad import recipes


#: The recipe file the installer ships.
SHIPPED = Path(__file__).resolve().parents[3] / "profiles" / "ad" / "recipes"

#: A recipe of the tests, with the parts a test changes left out.
BASE = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A test recipe"
summary = "A recipe of the tests."
tier = "newton"

[params.user]
kind = "sam"
help = "The account the recipe changes."

[params.group1]
kind = "group"
help = "A group the account is taken out of."
optional = true

[[steps]]
kind = "ad"
verb = "disable"
names = ["user"]

[[steps]]
kind = "ad"
verb = "member-remove"
names = ["group1", "user"]
when = "group1"
"""


def _recipes_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The recipes directory of a test, with the manifest moved to it."""
    root = tmp_path / "profiles"
    (root / "openwrt").mkdir(parents=True, exist_ok=True)
    manifest = root / "openwrt" / "manifest.toml"
    manifest.write_text("", encoding="utf-8")
    monkeypatch.setenv("NEWTON_MANIFEST", str(manifest))
    directory = root / "ad" / "recipes"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    text: str,
    name: str = "test-recipe",
) -> Path:
    """One recipe file of a test."""
    directory = _recipes_dir(tmp_path, monkeypatch)
    (directory / f"{name}.toml").write_text(text, encoding="utf-8")
    return directory


# ---- the shipped file ------------------------------------------------------


def test_the_shipped_offboard_recipe_loads() -> None:
    """The offboard recipe of the installer loads and says what it does."""
    recipe = recipes.load_recipe("ad-offboard-user")

    assert recipe["id"] == "ad-offboard-user"
    assert recipe["platform"] == "ad"
    assert recipe["version"] == 1
    assert recipe["tier"] == "newton"
    assert recipe["title"]
    assert len(recipe["title"]) <= 80
    assert len(recipe["summary"]) <= 400
    assert recipe["sha256"] == recipe["sha256"].lower()
    assert len(recipe["sha256"]) == 64


def test_the_shipped_offboard_recipe_names_its_params() -> None:
    """The offboard recipe takes the account, the disabled OU and five groups."""
    recipe = recipes.load_recipe("ad-offboard-user")

    params = recipe["params"]
    assert params["user"]["kind"] == "sam"
    assert params["disabled_ou"]["kind"] == "ou"
    for index in range(1, 6):
        group = params[f"group{index}"]
        assert group["kind"] == "group"
        assert group["optional"] is True
    assert params["user"]["optional"] is False
    assert params["disabled_ou"]["optional"] is False


def test_the_shipped_offboard_recipe_runs_its_steps_in_order() -> None:
    """The offboard recipe disables, takes the account out of the named
    groups and moves it, in that order."""
    recipe = recipes.load_recipe("ad-offboard-user")

    steps = recipes.resolve(
        recipe,
        {
            "user": "jsmith",
            "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
            "group1": "engineering",
        },
        ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
    )

    assert [step["verb"] for step in steps] == ["disable", "member-remove", "move"]
    assert steps[0]["names"] == ["jsmith"]
    assert steps[1]["names"] == ["engineering", "jsmith"]
    assert steps[2]["names"] == ["jsmith"]
    assert steps[2]["value"] == "af9619ff-8b86-d011-b42d-00c04fc964ff"


def test_the_shipped_offboard_recipe_says_what_it_does() -> None:
    """The summary of the offboard recipe says what it does and what the
    DC does when Newton does not confirm."""
    summary = " ".join(recipes.load_recipe("ad-offboard-user")["summary"].split())

    assert "disables the account" in summary
    assert "groups" in summary
    assert "delegated OU" in summary
    assert "primary group" in summary
    assert "privileged" in summary
    assert "undone by the domain controller" in summary
    assert "does not confirm" in summary


# ---- the refusals of the file ----------------------------------------------


def test_a_recipe_with_more_than_seven_steps_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe holds at most seven steps: every step is one signature."""
    steps = "".join(
        f'\n[[steps]]\nkind = "ad"\nverb = "disable"\nnames = ["user"]\n'
        for _ in range(8)
    )
    _write(tmp_path, monkeypatch, BASE + steps)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "7" in str(caught.value)


def test_a_step_that_names_no_param_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that names a param the recipe does not declare is refused."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace('names = ["user"]', 'names = ["nosuchparam"]', 1),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "nosuchparam" in str(caught.value)


def test_a_step_whose_value_names_no_param_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A value that names a param the recipe does not declare is refused."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            'names = ["user"]',
            'names = ["user"]\nvalue = "nosuchparam"',
            1,
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "nosuchparam" in str(caught.value)


def test_a_step_whose_when_names_no_param_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A when that names a param the recipe does not declare is refused."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace('when = "group1"', 'when = "nosuchparam"'),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "nosuchparam" in str(caught.value)


def test_a_when_that_names_a_param_which_is_not_optional_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only an optional param may drop a step."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace('when = "group1"', 'when = "user"'),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "user" in str(caught.value)
    assert "optional" in str(caught.value)


def test_an_optional_param_no_when_names_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An optional param that no step drops is a param the owner may leave
    out for nothing."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace('names = ["group1", "user"]\nwhen = "group1"', 'names = ["group1", "user"]'),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "group1" in str(caught.value)


def test_a_step_that_takes_an_optional_param_must_drop_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that names an optional param must name it as its when.

    A step that names an optional param and does not drop it would plan
    a step whose target is missing when the owner leaves the param out.
    """
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            'kind = "ad"\nverb = "disable"\nnames = ["user"]',
            'kind = "ad"\nverb = "member-remove"\nnames = ["group1", "user"]',
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "group1" in message
    assert "when" in message
    assert "the step 0" in message


def test_a_step_whose_value_is_an_optional_param_must_drop_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step whose value is an optional param must name it as its when."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            'kind = "ad"\nverb = "disable"\nnames = ["user"]',
            'kind = "ad"\nverb = "disable"\nnames = ["user"]\nvalue = "group1"',
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "group1" in message
    assert "when" in message


def test_a_step_that_takes_two_optional_params_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step takes one optional param at most: it drops one param."""
    text = BASE.replace(
        '[params.group1]\nkind = "group"\nhelp = "A group the account is taken out of."\noptional = true',
        '[params.group1]\nkind = "group"\nhelp = "A group the account is taken out of."\noptional = true\n'
        '\n[params.group2]\nkind = "group"\nhelp = "Another group."\noptional = true',
    ).replace(
        'names = ["group1", "user"]\nwhen = "group1"',
        'names = ["group1", "group2"]\nwhen = "group1"',
    )
    _write(tmp_path, monkeypatch, text)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "group1" in message
    assert "group2" in message


def test_a_recipe_whose_every_step_drops_a_param_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe runs at least one step: the steps that always run."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            'kind = "ad"\nverb = "disable"\nnames = ["user"]',
            'kind = "ad"\nverb = "disable"\nnames = ["user"]\nwhen = "group1"',
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "test-recipe" in message
    assert "always run" in message


def test_a_value_param_which_is_not_an_ou_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A move takes an OU, and nothing else."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            'kind = "ad"\nverb = "disable"\nnames = ["user"]',
            'kind = "ad"\nverb = "move"\nnames = ["user"]\nvalue = "group1"',
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "group1" in str(caught.value)
    assert "OU" in str(caught.value)


def test_a_names_param_of_kind_ou_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An OU is the value of a step, never a name of its target."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            '[params.group1]',
            '[params.disabled_ou]\nkind = "ou"\nhelp = "The OU."\n\n[params.group1]',
        ).replace('names = ["user"]', 'names = ["disabled_ou"]', 1),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "disabled_ou" in str(caught.value)
    assert "OU" in str(caught.value)


def test_a_step_whose_verb_takes_another_number_of_names_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A member-remove takes two names, a disable takes one."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace('names = ["group1", "user"]', 'names = ["user"]'),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "member-remove" in str(caught.value)
    assert "2 name(s)" in str(caught.value)


def test_a_verb_which_is_not_a_recipe_verb_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """uac-clear, enc-types, maq and unlock are no recipe verbs."""
    for verb in ("uac-clear", "enc-types", "maq", "unlock"):
        _write(
            tmp_path,
            monkeypatch,
            BASE.replace('verb = "disable"', f'verb = "{verb}"'),
        )

        with pytest.raises(recipes.RecipeError) as caught:
            recipes.load_recipe("test-recipe")

        assert verb in str(caught.value)


def test_an_unknown_key_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A key Newton does not know is a refusal: a file that means something
    else is never half read."""
    _write(tmp_path, monkeypatch, BASE + '\nunknown_key = "x"\n')

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "unknown_key" in str(caught.value)


def test_a_param_which_is_not_group1_to_group5_may_not_be_optional(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the five group params may be optional."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            '[params.group1]\nkind = "group"\nhelp = "A group the account is taken out of."\noptional = true',
            '[params.staff]\nkind = "group"\nhelp = "A group the account is taken out of."\noptional = true',
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "staff" in str(caught.value)


def test_a_recipe_of_another_platform_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe of 1.6.2 is an AD recipe."""
    _write(tmp_path, monkeypatch, BASE.replace('platform = "ad"', 'platform = "openwrt"'))

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "openwrt" in str(caught.value)


def test_a_recipe_whose_id_is_not_the_stem_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The id of the file is the name of the file."""
    _write(tmp_path, monkeypatch, BASE.replace('id = "test-recipe"', 'id = "other-recipe"'))

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "other-recipe" in str(caught.value)


def test_a_bad_id_never_builds_a_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """The id is checked before any path is built, so a name that walks out
    of the recipes directory never reaches the disk."""

    def never() -> Path:
        raise AssertionError("the loader built a path for a bad id")

    monkeypatch.setattr(recipes, "recipes_dir", never)

    with pytest.raises(recipes.RecipeError):
        recipes.load_recipe("../../etc/passwd")


def test_a_bad_id_is_not_echoed() -> None:
    """The refusal of a bad id names the shape and not the name.

    The name may be anything the caller sent, and a name is data that
    never reaches a message.
    """
    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("../x")

    message = str(caught.value)
    assert "../x" not in message
    assert message == "the recipe id must match [a-z][a-z0-9-]{0,31}"


def test_a_broken_file_is_listed_with_its_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file that does not load is listed with its error, never skipped."""
    directory = _recipes_dir(tmp_path, monkeypatch)
    (directory / "broken.toml").write_text("this is not TOML", encoding="utf-8")

    listed = recipes.list_recipes()

    assert len(listed) == 1
    assert listed[0]["id"] == "broken"
    assert listed[0]["error"]


# ---- the values ------------------------------------------------------------


def _recipe() -> dict:
    """The recipe of the tests."""
    return recipes.load_recipe("ad-offboard-user")


def test_an_unknown_value_name_is_refused() -> None:
    """A value the recipe does not declare is refused, and its name is not
    echoed.

    A name the agent sent is data that never reaches a message: the
    refusal names the shape of the name and not the name.
    """
    recipe = _recipe()

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(recipe, {"nosuchparam": "x"}, ())

    message = str(caught.value)
    assert "nosuchparam" not in message
    assert message == "a value name is not a param of this recipe"


def test_an_unknown_value_name_with_an_escape_is_not_echoed() -> None:
    """A name that holds an escape never reaches a message."""
    recipe = _recipe()
    name = "CN=x\x1b[31m"

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(recipe, {name: "x"}, ())

    message = str(caught.value)
    assert name not in message
    assert "\x1b" not in message
    assert message == "a value name is not a param of this recipe"


def test_a_missing_value_is_refused() -> None:
    """A param the recipe needs and the owner did not give is refused."""
    recipe = _recipe()

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(recipe, {"disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff"}, ())

    assert "user" in str(caught.value)


def test_a_value_that_fails_its_kind_names_the_param_and_not_the_value() -> None:
    """A refusal of a value names the param and never the value."""
    recipe = _recipe()
    bad = "JSmith with a space"

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(recipe, {"user": bad, "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff"}, ())

    message = str(caught.value)
    assert "user" in message
    assert bad not in message


def test_a_group_that_is_not_a_name_is_refused() -> None:
    """A group is a name of the write contract too."""
    recipe = _recipe()
    bad = "Engineering Team"

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(
            recipe,
            {
                "user": "jsmith",
                "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
                "group1": bad,
            },
            ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
        )

    message = str(caught.value)
    assert "group1" in message
    assert bad not in message


def test_an_optional_param_given_as_an_empty_string_is_refused() -> None:
    """An empty value is a value that fails its kind, not a value that was
    not given.

    A param that was not given is a param whose key is absent: an empty
    value is a value, and it fails the kind of its param like any other.
    """
    recipe = _recipe()

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(
            recipe,
            {
                "user": "jsmith",
                "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
                "group1": "",
            },
            ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
        )

    message = str(caught.value)
    assert "group1" in message
    assert "the value is" in message
    assert '""' not in message


def test_an_ou_that_is_not_delegated_is_refused() -> None:
    """An OU the write entry does not delegate is refused."""
    recipe = _recipe()
    other = "1119619ff-8b86-d011-b42d-00c04fc964ff"

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(
            recipe,
            {"user": "jsmith", "disabled_ou": other},
            ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
        )

    message = str(caught.value)
    assert "disabled_ou" in message
    assert other not in message


def test_a_write_entry_without_delegated_ous_refuses_every_ou_param() -> None:
    """A write entry that lists no delegated OU refuses every OU param."""
    recipe = _recipe()

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(
            recipe,
            {"user": "jsmith", "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff"},
            (),
        )

    assert str(caught.value) == (
        "param disabled_ou: the write entry lists no delegated_ous; run the "
        "write setup again and copy its delegated_ous line into the entry"
    )


def test_a_group_named_twice_is_refused() -> None:
    """The same group twice across the group params is refused."""
    recipe = _recipe()

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolve(
            recipe,
            {
                "user": "jsmith",
                "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
                "group1": "engineering",
                "group2": "engineering",
            },
            ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
        )

    assert str(caught.value) == "a group is named twice"


def test_one_group_in_two_spellings_is_refused() -> None:
    """``Sales`` and ``sales`` are one group: the directory compares names
    without their case, so the folded name decides and the offboard is
    refused before it plans two removals of one group (1.6.3)."""
    recipe = _recipe()

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.resolved_values(
            recipe,
            {
                "user": "jsmith",
                "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
                "group1": "Sales",
                "group2": "sales",
            },
            ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
        )

    assert str(caught.value) == recipes.GROUP_TWICE
    assert "ales" not in str(caught.value)


def test_two_groups_in_any_case_are_still_two_groups() -> None:
    """``Sales`` and ``Support`` are two groups: both are kept, folded."""
    recipe = _recipe()

    resolved = recipes.resolved_values(
        recipe,
        {
            "user": "jsmith",
            "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
            "group1": "Sales",
            "group2": "Support",
        },
        ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
    )

    assert resolved["group1"] == "sales"
    assert resolved["group2"] == "support"


def test_named_twice_names_the_params_of_one_group_in_two_spellings() -> None:
    """``named_twice`` folds the names too: the pair of params is named."""
    recipe = _recipe()

    pair = recipes.named_twice(
        recipe, {"user": "jsmith", "group1": "Sales", "group3": "sales"}
    )

    assert pair == ("group1", "group3")
    assert recipes.named_twice(
        recipe, {"user": "jsmith", "group1": "Sales", "group3": "Support"}
    ) is None


def test_the_steps_whose_param_is_not_given_are_dropped_and_the_order_is_kept() -> None:
    """A step whose optional param was not given is dropped, and the steps
    that run keep the order of the file."""
    recipe = _recipe()

    steps = recipes.resolve(
        recipe,
        {
            "user": "jsmith",
            "disabled_ou": "af9619ff-8b86-d011-b42d-00c04fc964ff",
            "group2": "engineering",
            "group4": "sales",
        },
        ("af9619ff-8b86-d011-b42d-00c04fc964ff",),
    )

    assert [step["verb"] for step in steps] == [
        "disable",
        "member-remove",
        "member-remove",
        "move",
    ]
    assert steps[1]["names"] == ["engineering", "jsmith"]
    assert steps[2]["names"] == ["sales", "jsmith"]
    assert steps[3]["value"] == "af9619ff-8b86-d011-b42d-00c04fc964ff"


# ---- the script tier (1.6.3) -----------------------------------------------

#: A script recipe of the tests: the tier, the two params, no step.
SCRIPT = """
id = "test-recipe"
platform = "ad"
version = 1
title = "A script recipe of the tests"
summary = "A recipe of the tests the owner runs."
tier = "script"

[params.parent]
kind = "ou"
help = "The objectGUID of a delegated OU."

[params.ou_name]
kind = "ou_name"
help = "The name of the new OU."
"""


def test_the_shipped_department_ou_recipe_is_a_script_recipe_without_steps() -> None:
    """The department OU recipe is an owner script: it holds no step, and
    it takes a delegated OU and the name of the new OU."""
    recipe = recipes.load_recipe("ad-department-ou")

    assert recipe["id"] == "ad-department-ou"
    assert recipe["platform"] == "ad"
    assert recipe["tier"] == "script"
    assert recipe["steps"] == []
    assert len(recipe["title"]) <= 80
    assert len(recipe["summary"]) <= 400
    params = recipe["params"]
    assert list(params) == ["parent", "ou_name"]
    assert params["parent"]["kind"] == "ou"
    assert params["ou_name"]["kind"] == "ou_name"
    assert params["parent"]["optional"] is False
    assert params["ou_name"]["optional"] is False
    raw = (SHIPPED / "ad-department-ou.toml").read_text(encoding="utf-8")
    assert "[[steps]]" not in raw


def test_a_script_recipe_with_a_step_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A script recipe holds no step: Newton never runs it."""
    _write(
        tmp_path,
        monkeypatch,
        SCRIPT
        + '\n[params.user]\nkind = "sam"\nhelp = "An account."\n'
        + '\n[[steps]]\nkind = "ad"\nverb = "disable"\nnames = ["user"]\n',
    )
    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")
    assert "step" in str(caught.value)

    # Even an empty steps key: a script recipe holds no steps key at all.
    _write(
        tmp_path,
        monkeypatch,
        SCRIPT.replace('tier = "script"\n', 'tier = "script"\nsteps = []\n'),
    )
    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")
    assert "script recipe holds no step" in str(caught.value)


@pytest.mark.parametrize(
    "params",
    [
        # ou_name missing
        '[params.parent]\nkind = "ou"\nhelp = "An OU."\n',
        # parent missing
        '[params.ou_name]\nkind = "ou_name"\nhelp = "A name."\n',
        # parent of another kind
        '[params.parent]\nkind = "sam"\nhelp = "An OU."\n'
        '[params.ou_name]\nkind = "ou_name"\nhelp = "A name."\n',
        # the name under another param name
        '[params.parent]\nkind = "ou"\nhelp = "An OU."\n'
        '[params.name]\nkind = "ou_name"\nhelp = "A name."\n',
        # a third param
        '[params.parent]\nkind = "ou"\nhelp = "An OU."\n'
        '[params.ou_name]\nkind = "ou_name"\nhelp = "A name."\n'
        '[params.user]\nkind = "sam"\nhelp = "An account."\n',
        # no param at all
        "",
    ],
)
def test_a_script_recipe_whose_params_are_not_parent_and_ou_name_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, params: str
) -> None:
    """This packet builds one script recipe, not an engine: its params
    are the delegated parent and the name of the new OU, nothing else."""
    head = SCRIPT.split("[params.parent]")[0]
    _write(tmp_path, monkeypatch, head + params)

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    assert "a script recipe takes exactly" in str(caught.value)


def test_a_newton_recipe_with_an_ou_name_param_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No verb takes the name of a new OU, so a recipe Newton runs may not
    ask for one."""
    _write(
        tmp_path,
        monkeypatch,
        BASE.replace(
            "[params.group1]",
            '[params.ou_name]\nkind = "ou_name"\nhelp = "A name."\n\n[params.group1]',
        ),
    )

    with pytest.raises(recipes.RecipeError) as caught:
        recipes.load_recipe("test-recipe")

    message = str(caught.value)
    assert "ou_name" in message
    assert "only a script recipe" in message


def test_the_listing_names_the_tier_of_every_recipe() -> None:
    """The agent sees the tier of a recipe before it plans one."""
    listed = {entry["name"]: entry for entry in recipes.listing()}

    assert "ad-department-ou" in listed
    for entry in listed.values():
        assert "error" not in entry, entry
        assert entry["tier"] in ("newton", "script")
    assert listed["ad-department-ou"]["tier"] == "script"
    assert listed["ad-department-ou"]["steps"] == []
    assert listed["ad-offboard-user"]["tier"] == "newton"
    assert listed["ad-onboard-user"]["tier"] == "newton"
