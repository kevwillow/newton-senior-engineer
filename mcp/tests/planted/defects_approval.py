"""Planted defects for the approval and recipe-record guards.

Each mutation removes one fail-closed comparison or validation from the
controller.  The named test must reject the changed record or approval.
"""

L = "mcp/newton_mcp/service/lifecycle.py"
P = "mcp/newton_mcp/service/plan.py"
A = "mcp/newton_mcp/approve/__init__.py"
T = "mcp/newton_mcp/approve/token.py"
B = "mcp/newton_mcp/approve/ad_build.py"
R = "mcp/newton_mcp/approve/ad_recipe.py"

MUTANTS = [
    (
        "TP07-01",
        "a held confirm accepts a record whose stored plan hash differs",
        P,
        "        if not isinstance(stored_plan_hash, str) or not hmac.compare_digest(\n"
        "            stored_plan_hash, actual_plan_hash\n"
        "        ):\n",
        "        if False:\n",
        ["mcp/tests/test_hold_client_checks.py::test_a_confirm_with_a_tampered_plan_record_is_refused"],
    ),
    (
        "TP07-02",
        "apply accepts a plan record whose stored hash differs",
        L,
        "        if not isinstance(stored_plan_hash, str) or not hmac.compare_digest(stored_plan_hash, actual_plan_hash):\n",
        "        if False:\n",
        ["mcp/tests/test_staged_check.py::test_sc03b_apply_refuses_an_edited_staged_check"],
    ),
    (
        "TP07-03",
        "a mismatched approval fingerprint is accepted",
        T,
        "    return (APPROVAL_FP_MATCH\n"
        "            if hmac.compare_digest(stored_hex, expected_hex)\n"
        "            else APPROVAL_FP_MISMATCH)\n",
        "    return APPROVAL_FP_MATCH\n",
        ["mcp/tests/test_approve.py::test_approve_refuses_when_fingerprint_mismatches"],
    ),
    (
        "TP07-04",
        "an AD build fingerprint mismatch is accepted",
        B,
        "        if not hmac.compare_digest(stored, approval_fingerprint(key)):\n"
        "            return device\n",
        "        if False:\n"
        "            return device\n",
        ["mcp/tests/ad/build/test_build_approve.py::test_a_wrong_stage_passphrase_is_recorded_as_a_failure"],
    ),
    (
        "TP07-05",
        "an AD build token that differs from the computed token is accepted",
        B,
        "        if not hmac.compare_digest(stored, expected):\n"
        "            return False\n",
        "        if False:\n"
        "            return False\n",
        ["mcp/tests/ad/build/test_build_approve.py::test_the_stage_approval_refuses_an_approval_copied_from_another_plan"],
    ),
    (
        "TP07-06",
        "a recipe step may name a different device",
        R,
        "        if step.get(\"device\") != device:\n"
        "            return None, RECIPE_INVALID\n",
        "        if False:\n"
        "            return None, RECIPE_INVALID\n",
        ["mcp/tests/ad/write/test_approve_recipe.py::test_a_broken_step_is_refused_with_no_prompt"],
    ),
    (
        "TP07-07",
        "recipe approval reuses the digest supplied by its record",
        R,
        "        digests.append(hashlib.sha256(canonical).hexdigest())\n",
        "        digests.append(str(step.get(\"digest\", \"\")))\n",
        ["mcp/tests/ad/write/test_approve_recipe.py::test_an_edited_digest_in_the_record_changes_nothing"],
    ),
    (
        "TP07-10",
        "a recipe record may hold a step of any window",
        R,
        "        window = step.get(\"window\")\n"
        "        if type(window) is not int or window != RECIPE_WINDOW_S:\n"
        "            # A float of the window is not the window, and the type is\n"
        "            # checked, not only the value.\n"
        "            return None, RECIPE_INVALID\n",
        "        window = step.get(\"window\")\n"
        "        if False:\n"
        "            # A float of the window is not the window, and the type is\n"
        "            # checked, not only the value.\n"
        "            return None, RECIPE_INVALID\n",
        ["mcp/tests/ad/write/test_approve_recipe.py::test_a_step_whose_window_is_not_an_int_is_refused"],
    ),
]
