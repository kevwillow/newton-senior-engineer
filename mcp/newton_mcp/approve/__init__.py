"""Out-of-band console approval for a persisted Newton plan."""

from __future__ import annotations

import json
import os  # noqa: F401  (tests read approve.os)
import sys
from typing import Any

from .. import redact  # noqa: F401  (tests read approve.redact)
from .. import scans as _scans
from ..plan import compute_plan_hash
from .base import (  # noqa: F401  (re-exports)
    ApprovalRefused as ApprovalRefused,
    DEVICE_NAME_RE as DEVICE_NAME_RE,
    HEX64_RE as HEX64_RE,
    PLAN_ID_RE as PLAN_ID_RE,
    RECOVERY_PREFIX as RECOVERY_PREFIX,
    state_dir as state_dir,
)
from .terminal import (  # noqa: F401  (re-exports)
    _atomic_write as _atomic_write,
    _confirm_typed as _confirm_typed,
    _flush_the_typed_ahead as _flush_the_typed_ahead,
    _forbid_the_core_dump as _forbid_the_core_dump,
    _getpass as _getpass,
    _KeyBuffer as _KeyBuffer,
    _launcher as _launcher,
    _masked as _masked,
    _read_the_typed_line as _read_the_typed_line,
    _sanitize_terminal_value as _sanitize_terminal_value,
    _set_the_core_limit as _set_the_core_limit,
    _set_the_dumpable as _set_the_dumpable,
    ONE_SITTING_CORE as ONE_SITTING_CORE,
)
from .screen import (  # noqa: F401  (re-exports)
    _canonical_claim_line as _canonical_claim_line,
    _CHECK_WORD_RE as _CHECK_WORD_RE,
    _claim_line as _claim_line,
    _console_note as _console_note,
    _no_install_plan as _no_install_plan,
    _owner_script_lines as _owner_script_lines,
    _print_agent as _print_agent,
    _print_explanation as _print_explanation,
    _print_plan_head as _print_plan_head,
    _print_plan_tail as _print_plan_tail,
    _reboot_line as _reboot_line,
    _rule_claims as _rule_claims,
    _rule_labels as _rule_labels,
    _rule_lines as _rule_lines,
    _staged_check_lines as _staged_check_lines,
    AGENT_MARK as AGENT_MARK,
    blast_lines as blast_lines,
    BLAST_UNREADABLE as BLAST_UNREADABLE,
    CARD_HEAD as CARD_HEAD,
    COLUMNS as COLUMNS,
    EXPLANATION_HEADING as EXPLANATION_HEADING,
    is_lockout_plan as is_lockout_plan,
    platform_can_write as platform_can_write,
    recovery_card_lines as recovery_card_lines,
    recovery_line as recovery_line,
    render_plan_text as render_plan_text,
    RULES_HEADING as RULES_HEADING,
    stage_expiry as stage_expiry,
    STAGE_OVERHEAD_S as STAGE_OVERHEAD_S,
    STAGE_TOTAL_BUDGET_S as STAGE_TOTAL_BUDGET_S,
    validate_plan_for_approval as validate_plan_for_approval,
)
from .proof import (  # noqa: F401  (re-exports)
    _ask_proof as _ask_proof,
    _first_approval as _first_approval,
    _lock_remaining as _lock_remaining,
    _lock_refusal as _lock_refusal,
    _minutes as _minutes,
    _record_failure as _record_failure,
    _record_success as _record_success,
    _wrong_text as _wrong_text,
    FIRST_APPROVAL_WARNING as FIRST_APPROVAL_WARNING,
    LEVEL_PASSPHRASE as LEVEL_PASSPHRASE,
    LEVEL_TOTP as LEVEL_TOTP,
)
from .ad_build import (  # noqa: F401  (re-exports)
    _ask_build_passphrase as _ask_build_passphrase,
    _build_dc1_key as _build_dc1_key,
    _BUILD_ITEM_LABELS as _BUILD_ITEM_LABELS,
    _build_lock_refusal as _build_lock_refusal,
    _BUILD_PLAN_LABELS as _BUILD_PLAN_LABELS,
    _build_server_keys as _build_server_keys,
    _BUILD_STAGE_FILE_RE as _BUILD_STAGE_FILE_RE,
    _check_build_fingerprints as _check_build_fingerprints,
    _check_build_plan_tokens as _check_build_plan_tokens,
    _check_setup_fingerprints as _check_setup_fingerprints,
    _checked_build_id as _checked_build_id,
    _load_build_plan as _load_build_plan,
    _load_build_plan_approval as _load_build_plan_approval,
    _load_build_run_state as _load_build_run_state,
    _plan_approval_expired_text as _plan_approval_expired_text,
    _plan_approval_expired_waiting_text as _plan_approval_expired_waiting_text,
    _plan_approval_open as _plan_approval_open,
    _print_build_field as _print_build_field,
    _print_build_plan as _print_build_plan,
    _refuse_build as _refuse_build,
    _restore_cost as _restore_cost,
    _run_waits_with_checkpoint as _run_waits_with_checkpoint,
    _setup_fingerprints_missing as _setup_fingerprints_missing,
    _verify_checkpoint as _verify_checkpoint,
    approve_ad_build as approve_ad_build,
    approve_ad_build_stage as approve_ad_build_stage,
    build_approval_path as build_approval_path,
    BUILD_CHECKPOINT_KINDS as BUILD_CHECKPOINT_KINDS,
    BUILD_CHECKPOINT_OF_STAGE as BUILD_CHECKPOINT_OF_STAGE,
    build_plan_approve_command as build_plan_approve_command,
    build_plan_dir as build_plan_dir,
    build_plan_path as build_plan_path,
    BUILD_PLAN_WINDOW_S as BUILD_PLAN_WINDOW_S,
    BUILD_REFUSAL_CODES as BUILD_REFUSAL_CODES,
    build_run_state_path as build_run_state_path,
    build_stage_approval_path as build_stage_approval_path,
    build_stage_approve_command as build_stage_approve_command,
    BUILD_STAGE_WINDOW_S as BUILD_STAGE_WINDOW_S,
    BUILD_WBADMIN_ALL_CRITICAL_STAGES as BUILD_WBADMIN_ALL_CRITICAL_STAGES,
    CheckpointAdapter as CheckpointAdapter,
    CheckpointVerifier as CheckpointVerifier,
    CheckpointVerifierCallable as CheckpointVerifierCallable,
)
from .ad_change import (  # noqa: F401  (re-exports)
    _ad_high_reasons as _ad_high_reasons,
    _ask_ad_passphrase as _ask_ad_passphrase,
    _print_ad_password as _print_ad_password,
    _print_ad_plan as _print_ad_plan,
    approve_ad_change as approve_ad_change,
)
from .ad_recipe import (  # noqa: F401  (re-exports)
    _ask_the_dc_about_the_account as _ask_the_dc_about_the_account,
    _binds_the_values as _binds_the_values,
    _check_the_bind as _check_the_bind,
    _live_children_of as _live_children_of,
    _print_the_bound_values as _print_the_bound_values,
    _print_the_steps_of_the_recipe as _print_the_steps_of_the_recipe,
    _read_the_account_of_stage_one as _read_the_account_of_stage_one,
    _recipe_record as _recipe_record,
    _shipped_recipe as _shipped_recipe,
    _stage_one_of as _stage_one_of,
    _stage_two_account as _stage_two_account,
    _stage_two_parent as _stage_two_parent,
    _StageOneState as _StageOneState,
    _take_the_lock_of_the_child as _take_the_lock_of_the_child,
    _the_bind_is_over as _the_bind_is_over,
    _the_bytes_of_the_record as _the_bytes_of_the_record,
    _the_child_holds_what_stage_one_showed as _the_child_holds_what_stage_one_showed,
    _the_child_is_the_one_on_the_screen as _the_child_is_the_one_on_the_screen,
    _the_dc_has_no_record_of as _the_dc_has_no_record_of,
    _the_dc_holds_the_step as _the_dc_holds_the_step,
    _the_dc_target as _the_dc_target,
    _the_groups_of_stage_one as _the_groups_of_stage_one,
    _the_marker_dir_is_safe as _the_marker_dir_is_safe,
    _the_password_is_there as _the_password_is_there,
    _the_recipe_has_not_run as _the_recipe_has_not_run,
    _the_stage_two_child as _the_stage_two_child,
    _the_status_of_the_step as _the_status_of_the_step,
    _the_used_markers_dir as _the_used_markers_dir,
    _write_the_bind as _write_the_bind,
    _write_the_used_marker as _write_the_used_marker,
    approve_ad_recipe as approve_ad_recipe,
    approve_ad_recipe_one_sitting as approve_ad_recipe_one_sitting,
    BIND_ERROR as BIND_ERROR,
    ONE_SITTING_POLL_S as ONE_SITTING_POLL_S,
    ONE_SITTING_PROMPT_S as ONE_SITTING_PROMPT_S,
    ONE_SITTING_PROMPT_TEXT as ONE_SITTING_PROMPT_TEXT,
    ONE_SITTING_RECORD as ONE_SITTING_RECORD,
    ONE_SITTING_WAIT_S as ONE_SITTING_WAIT_S,
    ONE_SITTING_WAIT_TEXT as ONE_SITTING_WAIT_TEXT,
    ONE_SITTING_WARNING as ONE_SITTING_WARNING,
    RECIPE_APPLIED as RECIPE_APPLIED,
    RECIPE_BUSY as RECIPE_BUSY,
    RECIPE_FILE_CHANGED as RECIPE_FILE_CHANGED,
    RECIPE_FILE_MISSING as RECIPE_FILE_MISSING,
    RECIPE_INVALID as RECIPE_INVALID,
    STAGE_INVALID as STAGE_INVALID,
    STAGE_ONE_DC_SILENT as STAGE_ONE_DC_SILENT,
    STAGE_ONE_NO_DC_LOGIN as STAGE_ONE_NO_DC_LOGIN,
    STAGE_ONE_NOTE as STAGE_ONE_NOTE,
    STAGE_ONE_TXID_USED as STAGE_ONE_TXID_USED,
    STAGE_TWO_ACCOUNT as STAGE_TWO_ACCOUNT,
    STAGE_TWO_ACCOUNT_CHANGED as STAGE_TWO_ACCOUNT_CHANGED,
    STAGE_TWO_ALREADY as STAGE_TWO_ALREADY,
    STAGE_TWO_BIND_S as STAGE_TWO_BIND_S,
    STAGE_TWO_BUSY as STAGE_TWO_BUSY,
    STAGE_TWO_CHILD_DEVICE as STAGE_TWO_CHILD_DEVICE,
    STAGE_TWO_DC_SILENT as STAGE_TWO_DC_SILENT,
    STAGE_TWO_DEVICE as STAGE_TWO_DEVICE,
    STAGE_TWO_EXPIRED as STAGE_TWO_EXPIRED,
    STAGE_TWO_GROUPS as STAGE_TWO_GROUPS,
    STAGE_TWO_MARKER as STAGE_TWO_MARKER,
    STAGE_TWO_NO_DC_LOGIN as STAGE_TWO_NO_DC_LOGIN,
    STAGE_TWO_NOT_BOUND as STAGE_TWO_NOT_BOUND,
    STAGE_TWO_NOT_CONFIRMED as STAGE_TWO_NOT_CONFIRMED,
    STAGE_TWO_PARENT_INVALID as STAGE_TWO_PARENT_INVALID,
    STAGE_TWO_PARENT_MISSING as STAGE_TWO_PARENT_MISSING,
    STAGE_TWO_REPLANNED as STAGE_TWO_REPLANNED,
    STAGE_TWO_STEPS as STAGE_TWO_STEPS,
    STAGE_TWO_USED as STAGE_TWO_USED,
    STAGE_TWO_VALUES as STAGE_TWO_VALUES,
    STAGE_TWO_WARNING as STAGE_TWO_WARNING,
    USED_MARKERS_DIR as USED_MARKERS_DIR,
)
from .openwrt import (  # noqa: F401  (re-exports)
    _approve_scan as _approve_scan,
    approve_plan as approve_plan,
    mint_approval as mint_approval,
    write_approval as write_approval,
)
from .token import (  # noqa: F401  (re-exports)
    _fingerprint_file_line as _fingerprint_file_line,
    _read_salt_record as _read_salt_record,
    _salt_record_path as _salt_record_path,
    approval_fingerprint as approval_fingerprint,
    APPROVAL_FP_DAMAGED as APPROVAL_FP_DAMAGED,
    APPROVAL_FP_MATCH as APPROVAL_FP_MATCH,
    APPROVAL_FP_MISMATCH as APPROVAL_FP_MISMATCH,
    APPROVAL_FP_MISSING as APPROVAL_FP_MISSING,
    APPROVAL_PASSPHRASE_MIN as APPROVAL_PASSPHRASE_MIN,
    approval_salt as approval_salt,
    APPROVAL_SALT_BYTES as APPROVAL_SALT_BYTES,
    approval_token as approval_token,
    APPROVAL_WINDOW_MAX_EPOCH as APPROVAL_WINDOW_MAX_EPOCH,
    APPROVAL_WINDOW_MIN_EPOCH as APPROVAL_WINDOW_MIN_EPOCH,
    build_salt as build_salt,
    check_approval_fingerprint as check_approval_fingerprint,
    derive_k as derive_k,
    device_salt as device_salt,
    fingerprint_line as fingerprint_line,
    FINGERPRINT_LINE_RE as FINGERPRINT_LINE_RE,
    FINGERPRINT_LINE_V2_RE as FINGERPRINT_LINE_V2_RE,
    new_approval_salt as new_approval_salt,
    read_passphrase_file as read_passphrase_file,
    read_salt_record as read_salt_record,
    salt_record as salt_record,
    SALT_RECORD_RE as SALT_RECORD_RE,
)


def _load_plan(plan_id: str) -> dict[str, Any]:
    try:
        value = json.loads(
            (state_dir() / "plans" / f"{plan_id}.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError("plan record not found or invalid") from exc
    if not isinstance(value, dict):
        raise ValueError("plan record not found or invalid")
    try:
        actual_hash = compute_plan_hash(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("plan record was modified or is invalid") from exc
    if value.get("plan_hash") != actual_hash or value.get("session_id") != plan_id:
        raise ValueError("plan record was modified or is invalid")
    return value


# --------------------------------------------------------------------------
# The approval of an AD build (PLAN-1.5 task 2)
#
# The plan of a build is one document: the owner approves its bytes
# once, and the helpers receive those bytes with every request.  The
# approval of the plan mints one token per server, over the digest of
# those bytes, and the approval of a stage mints one token per server,
# over the digest of the stage, which binds the checkpoint of the stage.
#
# The secrets of the build are derived from the key of the forest root
# and are shown once, in the owner's terminal: they are never written
# in the state directory, and the runner never holds them.
# --------------------------------------------------------------------------


def _main_ad_build(args: list[str]) -> int:
    """``newton-approve ad-build <plan-id>``: the approval of a build plan."""
    if len(args) != 2:
        print("usage: newton-approve ad-build <32-hex-plan-id>", file=sys.stderr)
        return 2
    plan_id = args[1]
    if not PLAN_ID_RE.fullmatch(plan_id):
        print(
            "newton-approve: plan id must be 32 lowercase hexadecimal characters",
            file=sys.stderr,
        )
        return 2
    if not sys.stdin.isatty():
        print("newton-approve: stdin must be an interactive terminal", file=sys.stderr)
        return 1
    return approve_ad_build(plan_id)


def _main_ad_build_stage(args: list[str]) -> int:
    """``newton-approve ad-build-stage <plan-id> <stage>``: the approval of
    one irreversible stage.  The checkpoint adapters and the helper
    transport come from the owner's build config (``ad-build.toml`` in
    Newton's config directory), never from the runner."""
    if len(args) != 3:
        print(
            "usage: newton-approve ad-build-stage <32-hex-plan-id> <stage>",
            file=sys.stderr,
        )
        return 2
    plan_id, stage = args[1], args[2]
    if not PLAN_ID_RE.fullmatch(plan_id):
        print(
            "newton-approve: plan id must be 32 lowercase hexadecimal characters",
            file=sys.stderr,
        )
        return 2
    if _BUILD_STAGE_FILE_RE.fullmatch(stage) is None:
        print("newton-approve: the stage must be a stage of the design", file=sys.stderr)
        return 2
    if not sys.stdin.isatty():
        print("newton-approve: stdin must be an interactive terminal", file=sys.stderr)
        return 1
    from ..ad.build import config as _build_config

    try:
        loaded = _build_config.load_config()
    except _build_config.BuildConfigError as exc:
        return _refuse_build(
            "checkpoint_unverified",
            f"{exc} ({_sanitize_terminal_value(str(_build_config.config_path()))}); "
            "no token was written",
        )
    build_transport = _build_config.build_transport(loaded)
    return approve_ad_build_stage(
        plan_id,
        stage,
        verifier=_build_config.build_adapters(loaded, transport=build_transport),
        transport=build_transport,
    )


def _ad_record_word(plan_id: str) -> str | None:
    """The subcommand word of an AD recipe or build plan with this id, if one is stored."""
    for folder, word in (("ad-recipes", "ad-recipe"), ("ad-build-plans", "ad-build")):
        if (state_dir() / folder / f"{plan_id}.json").exists():
            return word
    return None


def _ad_word_hint(plan_id: str, word: str) -> str:
    kind = "recipe" if word == "ad-recipe" else "build plan"
    return (
        f"newton-approve: this is an Active Directory {kind}; approve it "
        f"with the {word} word: {_launcher('newton-approve')} {word} {plan_id}"
    )


def main(argv: list[str] | None = None) -> int:
    """Run newton-approve; Ctrl-C anywhere is a refusal, never a traceback."""
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print(
            "\nnewton-approve: interrupted before it finished; an approval "
            "may already have been written (an Approved line above means it "
            "was); run the same command again to check",
            file=sys.stderr,
        )
        return 1


def _main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "ad-change":
        if len(args) != 2:
            print(
                "usage: newton-approve ad-change <32-hex-plan-id>",
                file=sys.stderr,
            )
            return 2
        plan_id = args[1]
        if not PLAN_ID_RE.fullmatch(plan_id):
            print(
                "newton-approve: plan id must be 32 lowercase hexadecimal characters",
                file=sys.stderr,
            )
            return 2
        if not sys.stdin.isatty():
            print("newton-approve: stdin must be an interactive terminal", file=sys.stderr)
            return 1
        word = _ad_record_word(plan_id)
        if word is not None and not (state_dir() / "ad-plans" / f"{plan_id}.json").exists():
            print(_ad_word_hint(plan_id, word), file=sys.stderr)
            return 2
        if not (state_dir() / "ad-plans" / f"{plan_id}.json").exists() and (
            (state_dir() / "plans" / f"{plan_id}.json").exists()
            or _scans.request_path(state_dir(), plan_id).exists()
        ):
            # The reverse of the hint below: a router plan or a scan
            # request is approved without the ad-change word.
            print(
                "newton-approve: this is not an Active Directory plan but a "
                "router plan or a scan request; approve it without the "
                f"ad-change word: {_launcher('newton-approve')} {plan_id}",
                file=sys.stderr,
            )
            return 2
        ok, refusal = approve_ad_change(plan_id)
        if not ok:
            print(f"newton-approve: {refusal}", file=sys.stderr)
            return 1
        return 0
    if args and args[0] == "ad-recipe":
        one_sitting = False
        if len(args) == 3:
            if args[2] != "--one-sitting":
                print(
                    "usage: newton-approve ad-recipe <32-hex-recipe-id> "
                    "[--one-sitting]",
                    file=sys.stderr,
                )
                return 2
            one_sitting = True
        elif len(args) != 2:
            print(
                "usage: newton-approve ad-recipe <32-hex-recipe-id> "
                "[--one-sitting]",
                file=sys.stderr,
            )
            return 2
        recipe_id = args[1]
        if not PLAN_ID_RE.fullmatch(recipe_id):
            print(
                "newton-approve: recipe id must be 32 lowercase hexadecimal characters",
                file=sys.stderr,
            )
            return 2
        if not sys.stdin.isatty():
            print("newton-approve: stdin must be an interactive terminal", file=sys.stderr)
            return 1
        if one_sitting:
            ok, refusal = approve_ad_recipe_one_sitting(recipe_id)
        else:
            ok, refusal = approve_ad_recipe(recipe_id)
        if not ok:
            print(f"newton-approve: {refusal}", file=sys.stderr)
            return 1
        return 0
    if args and args[0] == "ad-build":
        return _main_ad_build(args)
    if args and args[0] == "ad-build-stage":
        return _main_ad_build_stage(args)
    if len(args) != 1:
        print("usage: newton-approve <32-hex-plan-or-scan-request-id>", file=sys.stderr)
        return 2
    plan_id = args[0]
    if not PLAN_ID_RE.fullmatch(plan_id):
        print("newton-approve: plan id must be 32 lowercase hexadecimal characters", file=sys.stderr)
        return 2
    if not sys.stdin.isatty():
        print("newton-approve: stdin must be an interactive terminal", file=sys.stderr)
        return 1
    if not (state_dir() / "plans" / f"{plan_id}.json").exists():
        if _scans.request_path(state_dir(), plan_id).exists():
            return _approve_scan(plan_id)
        if (state_dir() / "ad-plans" / f"{plan_id}.json").exists():
            print(
                "newton-approve: this is an Active Directory plan; approve it "
                f"with the ad-change word: {_launcher('newton-approve')} ad-change {plan_id}",
                file=sys.stderr,
            )
            return 2
        word = _ad_record_word(plan_id)
        if word is not None:
            print(_ad_word_hint(plan_id, word), file=sys.stderr)
            return 2
        print(
            "newton-approve: no plan or scan request with this id; it was "
            "mistyped, or the plan was dropped: plan the change again",
            file=sys.stderr,
        )
        return 1
    try:
        plan = _load_plan(plan_id)
    except ValueError as exc:
        print(f"newton-approve: {exc}", file=sys.stderr)
        return 1

    ok, refusal = approve_plan(plan_id, plan)
    if not ok:
        print(f"newton-approve: {refusal}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
