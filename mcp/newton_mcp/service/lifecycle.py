"""NewtonService's change lifecycle: apply, consume and settle the approval, status, confirm and abort.

Moved from server.py unchanged (the function-local `from . import noinstall_flow` imports gain a dot, so
they still name newton_mcp.openwrt.noinstall_flow from service/); NewtonService inherits these methods.
SESSION_RE and require_session move with them; server.py re-exports both.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import approval_gate as _gate
from .. import change_receipt as _change_receipt
from ..openwrt import client_checks as _client_checks
from .. import envelope as _envelope
from .. import explanation as _explanation
from .. import receipts as _receipts
from .. import scans as _scans
from ..openwrt import undo_plan as _undo_plan
from .. import vendor_flow
from ..audit_log import script_log, write_audit
from ..grant_hold import _end_grant_after_a_failed_change, _forget_held_under_grant
from ..inventory import OLD_APPROVAL_MSG, ApprovalGrant, Device, NewtonError, script_path
from ..plan import compute_plan_hash
from ..router_output import (
    _host_confirm_refusal_re,
    _remove_config_hashes,
    _status_running,
    classify_apply,
    held_until_of,
)
from .texts import (
    ABORT_TIMEOUT_NEXT_STEP,
    APPLY_TIMEOUT_NEXT_STEP,
    HELD_NEXT_STEP,
    RUNNING_MISMATCH_NEXT_STEP,
    STATUS_TIMEOUT_NEXT_STEP,
    _timeout_text,
)

SESSION_RE = re.compile(r"^[0-9a-f]{32}$")


def require_session(session_id: str, name: str = "session_id") -> None:
    """Refuse an id that is not 32 lowercase hex; *name* is the tool's parameter."""
    if not isinstance(session_id, str) or not SESSION_RE.fullmatch(session_id):
        raise NewtonError(f"{name} must be 32 lowercase hexadecimal characters")


def _add_running(result: dict[str, Any], stdout: str, session_id: str) -> None:
    """Put the host's RUNNING line next to the result of a status, apply or abort."""
    running = _status_running(stdout, session_id)
    if running is None:
        return
    result["running"] = running
    if running in ("differs", "unproven"):
        result["next_step"] = RUNNING_MISMATCH_NEXT_STEP


class LifecycleMixin:
    def apply(
        self, device_name: str, session_id: str, hold: Any = False
    ) -> dict[str, Any]:
        if not isinstance(hold, bool):
            raise NewtonError("hold must be true or false")
        device = self.device_for("newton_apply_change", device_name)
        if hold and (device.platform != "openwrt" or device.access == "no-install"):
            # only the installed OpenWrt flow can leave a change armed and
            # confirm it later; the others confirm before they return
            raise NewtonError(
                "hold is available only for an installed OpenWrt router; nothing applied"
            )
        if device.platform != "openwrt":
            return vendor_flow.apply(self, device, device_name, session_id)
        require_session(session_id)
        if device.access == "no-install":
            # (ADR-021 point 4) a no-install router is changed by
            # Newton itself over the router's own web API.  The
            # installed path stages the change on the router, and a
            # no-install router has no program of Newton on it.
            from ..openwrt import noinstall_flow

            return noinstall_flow.apply(self, device_name, session_id)
        record_path = self.state / "plans" / f"{session_id}.json"
        try:
            record = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:
            raise NewtonError("no plan record for this device and session") from exc
        if not isinstance(record, dict):
            raise NewtonError("plan record was modified or is invalid; plan again")
        if record.get("device") != device_name:
            raise NewtonError("no plan record for this device and session")
        if record.get("host") != device.host or record.get("session_id") != session_id:
            raise NewtonError("plan device or host changed since planning; plan again")
        try:
            actual_plan_hash = compute_plan_hash(record)
        except (TypeError, ValueError) as exc:
            raise NewtonError("plan record was modified or is invalid; plan again") from exc
        stored_plan_hash = record.get("plan_hash")
        if not isinstance(stored_plan_hash, str) or not hmac.compare_digest(stored_plan_hash, actual_plan_hash):
            raise NewtonError("plan record was modified or is invalid; plan again")
        recipe_record = record.get("recipe", {})
        if not isinstance(recipe_record, dict):
            raise NewtonError("plan record was modified or is invalid; plan again")
        if recipe_record.get("requires_hold") is True and hold is not True:
            raise NewtonError(
                "this plan's recipe requires hold=true: apply it with "
                "hold=true, test the change, then confirm it; nothing applied"
            )
        timeout_s = record.get("timeout_s")
        probes_record = record.get("probes")
        base_hash = record.get("base_hash")
        router_digest = record.get("router_digest")
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, int)
            or not 60 <= timeout_s <= 600
            or not isinstance(probes_record, list)
            or not all(
                isinstance(probe, list) and all(isinstance(f, str) for f in probe)
                for probe in probes_record
            )
            or not isinstance(base_hash, str)
            or not re.fullmatch(r"[0-9a-f]{64}", base_hash)
            or not isinstance(router_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", router_digest)
            or not isinstance(record.get("requires_approval"), bool)
        ):
            raise NewtonError("plan record was modified or is invalid; plan again")
        # a stored plan must still carry a valid explanation and the owner's
        # chat yes, and a device outside the lab carve-out must not run a plan
        # that says no approval is needed.  (The hash above already makes the
        # stored values tamper-evident; this catches a self-consistent record.)
        # A plan consented by a live grant carries no chat yes but
        # names its consent basis instead.
        if (
            record.get("owner_confirmed_in_chat") is not True
            and record.get("consent_basis") != "grant"
        ):
            raise NewtonError(
                "plan record has no owner_confirmed_in_chat; plan again after explaining to the owner and asking them"
            )
        try:
            checked_explanation = _explanation.parse_explanation(
                record.get("explanation"),
                change_lines=_explanation.change_lines(str(record.get("uci_batch", ""))),
                allow_targets=True,
            )
        except _explanation.ExplanationError as exc:
            raise NewtonError(f"plan record has an invalid explanation ({exc}); plan again") from exc
        # the claims must be the last sealed probes, or they would not be
        # checked after apply.
        if not _explanation.claims_match_probes(probes_record, checked_explanation):
            raise NewtonError(
                "plan record does not carry the explanation's expect claims as its last probes; plan again"
            )
        if record["requires_approval"] is not True and not _gate.lab_carve_out_applies(device):
            raise NewtonError(
                "this device requires approval for every change but the plan record says none is needed; plan again"
            )
        client_rows = _client_checks.client_claims(checked_explanation["expect"])
        spec_path: Path | None = None
        spec: dict[str, Any] | None = None
        spec_directory = self.state / "vantage-runs"
        if client_rows:
            try:
                vantages = self.scan_vantages()
                for _, claim in client_rows:
                    _client_checks.vantage_for_zone(
                        vantages, device_name, claim["zone"]
                    )
            except (
                NewtonError,
                _scans.ScanError,
                _client_checks.ClientCheckError,
            ) as exc:
                raise NewtonError(
                    "client check vantage no longer registered; plan again"
                ) from exc
            run_path = script_path().parent / "newton-vantage-run"
            if not run_path.is_file() or not os.access(run_path, os.X_OK):
                raise NewtonError("the vantage runner is missing")
            try:
                spec = _client_checks.build_spec(
                    session_id, checked_explanation["expect"], vantages, device_name
                )
            except _client_checks.ClientCheckError as exc:
                raise NewtonError(str(exc)) from exc
        token = "none"
        approval_window: tuple[int, int] | None = None
        reached_router = False
        cp: subprocess.CompletedProcess[str] | None = None
        timed_out_log: str | None = None
        kept_spec = False
        try:
            if client_rows:
                try:
                    assert spec is not None
                    spec_path = spec_directory / f"{session_id}.json"
                    written_spec_path = _client_checks.write_spec(spec_directory, spec)
                    spec_path = written_spec_path
                except _client_checks.ClientCheckError as exc:
                    raise NewtonError(str(exc)) from exc
            if record.get("requires_approval") is True:
                # consume_approval now CLAIMS the record
                # by renaming <sid>.json to <sid>.claimed; settle happens
                # in the finally block below once we know whether the
                # script reached the router.
                grant = self.consume_approval(device_name, session_id, record)
                token = grant.token
                approval_window = (grant.not_before, grant.not_after)
            try:
                # SW2 (design Item 2): the window goes with the token; the
                # router recomputes the HMAC over NBF/EXP, so an edited
                # expires_at cannot extend the approval.  With no approval
                # required (token none) nothing is passed: the wrapper
                # defaults NBF/EXP to 0 0.
                extra_env = {
                    "OWRT_EXPECT_BASE": base_hash,
                    "OWRT_APPROVAL_TOKEN": token,
                }
                if approval_window is not None:
                    extra_env["OWRT_APPROVAL_NBF"] = str(approval_window[0])
                    extra_env["OWRT_APPROVAL_EXP"] = str(approval_window[1])
                if client_rows:
                    extra_env.update(
                        self._client_check_env(run_path, session_id, spec_directory)
                    )
                cp = self.run_script(
                    device,
                    "apply",
                    device.destination,
                    session_id,
                    str(timeout_s),
                    *(("--hold",) if hold else ()),
                    timeout=timeout_s + 300,
                    extra_env=extra_env,
                )
            except subprocess.TimeoutExpired as exc:
                # outcome unknown -- the run may have reached the
                # router; treat it as reached so the approval is
                # burned and the next apply cannot replay it.
                reached_router = True
                log = _timeout_text(exc.stdout) + _timeout_text(exc.stderr)
                timed_out_log = log
            else:
                # split on "\n" only -- device text is untrusted and
                # could carry U+2028/U+2029 separators.  A line
                # that is exactly ``APPLYING session=<sid>`` is the
                # signal owrt-change.sh prints right before it invokes
                # the helper over ssh; if the script got that far, the
                # token reached the router.  Mid-line occurrences do
                # NOT count.
                apply_token_line = f"APPLYING session={session_id}"
                reached_router = any(
                    line == apply_token_line
                    for line in (cp.stdout or "").split("\n")
                )
            finally:
                if record.get("requires_approval") is True:
                    self.settle_approval(session_id, reached_router=reached_router)
            if timed_out_log is not None:
                self._write_change_receipt(device_name, record, "unknown", timed_out_log)
                timed_out: dict[str, Any] = {
                    "result": "unknown",
                    "log": (
                        _envelope.envelope(f"{device_name}:apply", timed_out_log)
                        if timed_out_log
                        else "apply subprocess timed out"
                    ),
                    "next_step": APPLY_TIMEOUT_NEXT_STEP,
                }
                return timed_out
            assert cp is not None  # only reached on the non-timeout path
            stdout, confighash_text = _remove_config_hashes(cp.stdout or "")
            log = stdout + (cp.stderr or "")
            outcome: dict[str, Any] = {
                "result": classify_apply(cp.returncode, stdout, session_id),
                "log": _envelope.envelope(f"{device_name}:apply", log),
            }
            held_until: int | None = None
            if outcome["result"] == "held":
                held_until = held_until_of(stdout, session_id)
                if not hold or held_until is None:
                    # a HELD line nobody asked for is not a known outcome
                    outcome["result"] = "unknown"
            if outcome["result"] == "held":
                outcome["confirm_by"] = held_until
                outcome["next_step"] = HELD_NEXT_STEP
                # the change is armed and waits for its confirm: the spec
                # of its client checks stays on disk until then
                kept_spec = True
            # A receipt for every change that ended CONFIRMED, ROLLED BACK or UNKNOWN.  An
            # error after the APPLYING line means the request reached the router, so it is UNKNOWN.
            # A held change has not ended yet: its receipt says unknown, so the
            # trail holds it even if nobody confirms; the confirm adds its own.
            receipt_outcome = outcome["result"] if outcome["result"] in _change_receipt.OUTCOME_WORDS else None
            if receipt_outcome is None and reached_router:
                receipt_outcome = "unknown"
            if receipt_outcome is not None:
                self._write_change_receipt(device_name, record, receipt_outcome, log)
            if outcome["result"] == "confirmed" and not self._keep_after_hash(
                device_name, session_id, confighash_text
            ):
                outcome["undo_record"] = _undo_plan.NO_UNDO_RECORD_NOTE
            # Say which expect claim failed verify (the result is rolled_back;
            # the armed rollback restores the router).  Built from the stored claim,
            # not device text; the device supplies only a probe number, a probe name
            # and a reason word that must fit the strict shape.  A client claim
            # is named by the vantage runner's own line instead.
            if outcome["result"] not in ("confirmed", "held"):
                failed = _explanation.failed_claim(
                    stdout, session_id, probes_record, checked_explanation["expect"]
                )
                if failed is not None:
                    outcome["failed_claim"] = failed
                _add_running(outcome, stdout, session_id)
            return outcome
        finally:
            # The rule of the held apply: the spec of a held apply stays on
            # disk until the confirm, the abort or the session's end, because
            # the confirm runs the same client checks again and reads this
            # file.  Every other apply removes its spec here.
            if spec_path is not None and not kept_spec:
                try:
                    spec_path.unlink()
                except Exception:
                    pass

    def _write_change_receipt(
        self, device_name: str, record: dict[str, Any], outcome: str, apply_output: str
    ) -> None:
        """Best effort: a receipt problem never changes the apply result."""
        try:
            path = _change_receipt.write_receipt(self.state, record, outcome, apply_output)
            if path is not None:
                write_audit(
                    "newton_receipt", device_name,
                    f"session={record.get('session_id')} outcome={outcome} file={path.name}",
                )
        except Exception:
            return

    def consume_approval(
        self, device_name: str, session_id: str, record: dict[str, Any]
    ) -> ApprovalGrant:
        """Validate the out-of-band approval record and CLAIM it.

        The checks are the earlier rounds'; the approval's ``token``
        (written by newton-approve, ^[0-9a-f]{64}$) is also returned now.
        A missing or malformed token is a refusal with a clear message,
        never a silent ``none``.

        A record that is not valid UTF-8, not valid JSON, has a non-dict
        body, an unparseable ``expires_at``, a missing token, or a token
        that is not 64 lowercase hex characters (notably 63 or 65) is
        refused with the same client-safe message; the bad file is left
        in place so the user can inspect it.

        SW2 (design Item 2): the approval window is bound into the token
        by newton-approve, so the record must carry it.  A record whose
        ``not_before``/``not_after`` are missing, not integers (a bool is
        not one here), not ordered, or not equal to the UNIX-second floors
        of its own ``created_at``/``expires_at`` is refused with
        OLD_APPROVAL_MSG -- it was written by an older newton-approve or
        edited after the fact.  That refusal runs BEFORE the expiry test.
        The grant returned carries the token and the window so apply()
        can hand both to the wrapper (``OWRT_APPROVAL_TOKEN``,
        ``OWRT_APPROVAL_NBF``, ``OWRT_APPROVAL_EXP``); the router
        recomputes the token over those numbers, so a window edited in the
        file fails there as ``bad-approval``.

        the record is now CLAIMED here, not consumed.
        The file is renamed from <sid>.json to <sid>.claimed so a
        concurrent second apply (or a pre-router failure) cannot double-
        spend it.  apply() calls settle_approval() after run_script
        returns: if the script reached the router (stdout has the exact
        ``APPLYING session=<sid>`` line, or the run timed out so the
        outcome is unknown) the claim is converted to <sid>.used;
        otherwise it is restored to <sid>.json so the human approval
        can be reused on the next apply call.
        """
        approvals = self.state / "approvals"
        refusal = _receipts.check_state_write_path(approvals, self.state)
        if refusal is not None:
            raise NewtonError(refusal)
        approvals.mkdir(mode=0o700, parents=True, exist_ok=True)
        approval_path = approvals / f"{session_id}.json"
        claimed_path = approvals / f"{session_id}.claimed"
        used_path = approvals / f"{session_id}.used"
        invalid_msg = "approval record is invalid; ask the user to approve the plan again"
        # a plan with a used or expired approval record gets no new dialog, so
        # the refusal names the way out
        again = (
            "ask the user to approve the plan again with "
            f"`sudo -u newton /usr/local/bin/newton-approve {session_id}` in their own terminal"
        )
        try:
            raw = approval_path.read_bytes()
        except FileNotFoundError as exc:
            if used_path.exists():
                raise NewtonError(f"approval already used; {again}") from exc
            if claimed_path.exists():
                # a concurrent apply is in progress (or the previous one
                # crashed after claim and before settle); the human
                # approval is single-use under concurrency.
                raise NewtonError(
                    "approval is in use by an apply in progress; ask the user to approve the plan again if the in-flight apply did not succeed"
                ) from exc
            command = f"sudo -u newton /usr/local/bin/newton-approve {session_id}"
            raise NewtonError(
                f"approval required; ask the user to run `{command}` in their own terminal, then call apply again"
            ) from exc
        except OSError as exc:
            raise NewtonError(invalid_msg) from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise NewtonError(invalid_msg) from exc
        try:
            approval = json.loads(text)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise NewtonError(invalid_msg) from exc
        if not isinstance(approval, dict):
            raise NewtonError(invalid_msg)
        if approval.get("plan_id") != session_id:
            raise NewtonError("approval plan id mismatch")
        if approval.get("plan_hash") != record["plan_hash"]:
            raise NewtonError("approval plan hash mismatch; approve the current plan again")
        if approval.get("device") != device_name:
            raise NewtonError("approval device mismatch")
        if approval.get("base_hash") != record["base_hash"]:
            raise NewtonError("approval base hash mismatch; approve the current plan again")
        try:
            expires_at = datetime.fromisoformat(approval["expires_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise NewtonError(invalid_msg) from exc
        # SW2 (design Item 2): the approval window travels inside the v2
        # token as two integers.  A record that does not carry them, or
        # carries values that do not equal the floors of its own
        # created_at/expires_at, is either one an older newton-approve
        # wrote or one an agent edited after the fact -- both are refused
        # here, BEFORE the expiry test, so the operator is told to
        # approve again instead of being told the approval expired.
        not_before = approval.get("not_before")
        not_after = approval.get("not_after")
        if (
            isinstance(not_before, bool)
            or isinstance(not_after, bool)
            or not isinstance(not_before, int)
            or not isinstance(not_after, int)
            or not_after <= not_before
        ):
            raise NewtonError(OLD_APPROVAL_MSG)
        try:
            created_at = datetime.fromisoformat(approval["created_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise NewtonError(OLD_APPROVAL_MSG) from exc
        if (
            not_before != int(created_at.timestamp())
            or not_after != int(expires_at.timestamp())
        ):
            raise NewtonError(OLD_APPROVAL_MSG)
        if expires_at.tzinfo is None or expires_at <= datetime.now(timezone.utc):
            raise NewtonError(f"approval expired; {again}")
        token = approval.get("token")
        if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
            raise NewtonError(invalid_msg)
        try:
            approval_path.replace(claimed_path)
        except FileNotFoundError as exc:
            # lost a race to another claim/settle; refuse like the
            # single-use case so the human is asked to approve again.
            if used_path.exists():
                raise NewtonError(f"approval already used; {again}") from exc
            if claimed_path.exists():
                raise NewtonError(
                    "approval is in use by an apply in progress; ask the user to approve the plan again if the in-flight apply did not succeed"
                ) from exc
            raise NewtonError(invalid_msg) from exc
        return ApprovalGrant(token, not_before, not_after)

    def settle_approval(
        self, session_id: str, *, reached_router: bool
    ) -> None:
        """Settle a previously CLAIMED approval.

        reached_router=True: rename <sid>.claimed to <sid>.used (the
        token reached the router and must not be reused).

        reached_router=False: rename <sid>.claimed back to <sid>.json
        so the human approval can be reused on the next apply call.

        The methods tolerate a missing <sid>.claimed -- apply() may call
        us after a validation failure inside consume_approval() already
        raised, and a crash between claim and settle is harmless to the
        next apply (consume_approval surfaces the in-use refusal above).
        The <sid>.json restore is also tolerant: a <sid>.json left
        behind by a previous settle of a different apply must not be
        overwritten.
        """
        approvals = self.state / "approvals"
        claimed_path = approvals / f"{session_id}.claimed"
        if not claimed_path.exists():
            return
        if reached_router:
            used_path = approvals / f"{session_id}.used"
            try:
                claimed_path.replace(used_path)
            except FileNotFoundError:
                pass
            return
        approval_path = approvals / f"{session_id}.json"
        if approval_path.exists():
            # a second approval file is already in place; drop the
            # stale claim so the in-use refusal above does not stick
            try:
                claimed_path.unlink()
            except FileNotFoundError:
                pass
            return
        try:
            claimed_path.replace(approval_path)
        except FileNotFoundError:
            pass

    def status(self, device_name: str, session_id: str) -> dict[str, Any]:
        device = self.device_for("newton_change_status", device_name)
        if device.platform != "openwrt":
            return vendor_flow.status(self, device, device_name, session_id)
        require_session(session_id)
        if device.access == "no-install":
            from ..openwrt import noinstall_flow

            return noinstall_flow.status(self, device_name, session_id)
        try:
            cp = self.run_script(device, "status", device.destination, session_id)
        except subprocess.TimeoutExpired as exc:
            partial = _timeout_text(exc.stdout) + _timeout_text(exc.stderr)
            return {
                "exit_code": 124,
                "log": _envelope.envelope(f"{device_name}:status", partial or "status timed out"),
                "next_step": STATUS_TIMEOUT_NEXT_STEP,
            }
        self._record_held_rollback(device_name, session_id, cp)
        self._record_reconciled_confirm(device_name, session_id, cp)
        stdout, _hashes = _remove_config_hashes(cp.stdout or "")
        # The session ended on its own (its window passed unconfirmed and the
        # router put the change back): the spec of its client checks goes
        # with it, like it does after a confirm or an abort.  The marker is
        # the host's own line, never router text (the host masks it).
        marker = f"HELD APPLY ROLLED BACK session={session_id}"
        if any(
            line == marker or line.startswith(marker + " (")
            for line in stdout.split("\n")
        ):
            self._remove_vantage_spec(session_id)
        # The router confirmed the session and this host learned it from the
        # status (the reconciled confirm): the session is over too, so the
        # spec of its client checks goes with it.  The line starts the line
        # (router text is masked and never starts a line with it).
        confirmed = re.compile(rf"^CONFIRMED session={re.escape(session_id)}(\s|$)")
        if any(
            confirmed.match(line.removesuffix("\r"))
            for line in stdout.split("\n")
        ):
            self._remove_vantage_spec(session_id)
        result = {"exit_code": cp.returncode,
                  "log": _envelope.envelope(f"{device_name}:status", stdout + (cp.stderr or ""))}
        # The host's machine line names what the router runs now, when the
        # guard put this session's settings back on its own. The host
        # prints the value on a line of its own, because the router's line
        # is cut at 120 characters and the field stands at its end. The
        # value is Newton's own answer, so it does not live in the
        # untrusted envelope only: a warning that the running network may
        # not match the files on the router belongs next to the result.
        _add_running(result, stdout, session_id)
        return result

    def _record_reconciled_confirm(
        self, device_name: str, session_id: str, cp: subprocess.CompletedProcess[str]
    ) -> None:
        """The router confirmed a change whose answer never reached this
        host (the apply or confirm ended OUTCOME UNKNOWN). A later status,
        abort or confirm that reads the router's confirmed status writes a
        line of its own (router text is masked and never starts a line
        with CONFIRMED); the confirmed receipt and the after-hash follow,
        as for any confirmed change."""
        stdout, confighash_text = _remove_config_hashes(cp.stdout or "")
        marker = f"CONFIRMED session={session_id} (reconciled: "
        lines = [line.removesuffix("\r") for line in stdout.split("\n")]
        if not any(line.startswith(marker) for line in lines):
            return
        # the router confirmed it: its window passing is no failure
        _forget_held_under_grant(device_name, session_id)
        record = self._plan_record_for(device_name, session_id)
        if record is None:
            return
        self._write_change_receipt(device_name, record, "confirmed", stdout + (cp.stderr or ""))
        self._keep_after_hash(device_name, session_id, confighash_text)

    def _keep_after_hash(self, device_name: str, session_id: str, confighash_text: str) -> bool:
        """Store the undo record of a confirmed change; False when it was not
        kept, after a NO UNDO RECORD audit line says so (the undo refusal then
        names that reason, not "confirmed before undo records were kept")."""
        try:
            kept = _undo_plan.record_after_hash(self.state, session_id, confighash_text)
        except Exception:
            kept = False
        if not kept:
            try:
                _undo_plan.note_no_undo_record(device_name, session_id)
            except Exception:
                pass
        return kept

    def _record_held_rollback(
        self, device_name: str, session_id: str, cp: subprocess.CompletedProcess[str]
    ) -> None:
        """A held apply whose window ended unconfirmed: the wrapper writes a
        line of its own (router text is masked and never starts with it)
        only when the router's status said rolled-back; the receipt follows."""
        marker = f"HELD APPLY ROLLED BACK session={session_id}"
        lines = [line.removesuffix("\r") for line in (cp.stdout or "").split("\n")]
        if not any(line == marker or line.startswith(marker + " (") for line in lines):
            return
        record = self._plan_record_for(device_name, session_id)
        if record is not None:
            self._write_change_receipt(device_name, record, "rolled_back", script_log(cp))
        # a held change the router rolled back failed: it ends the grant
        _end_grant_after_a_failed_change(device_name)

    def confirm(self, device_name: str, session_id: str) -> dict[str, Any]:
        """Confirm a change an apply with hold=True left armed.

        The wrapper's confirm subcommand checks that this host holds the
        apply, that its window is still open, runs one more verify round
        over a new connection and only then confirms; the router refuses
        a confirm after its window as well.

        A plan with client claims runs them again here, the way the apply
        did: the same inside vantage must still be registered, and the
        sealed spec of the held apply is what the check reads.
        """
        device = self.device_for("newton_confirm_change", device_name)
        require_session(session_id)
        # a plan with client claims runs them again before the confirm; a
        # plan with none needs no environment at all
        extra_env = self._confirm_client_check_env(device, device_name, session_id)
        try:
            return self._confirm_held(device, device_name, session_id, extra_env)
        finally:
            # The rule of the held apply: the spec of a held apply stays on
            # disk until the confirm, the abort or the session's end.  The
            # confirm has run, so it goes now, whatever its result: the
            # change is confirmed, not confirmed or unknown, and in none of
            # them does the client check run again.
            self._remove_vantage_spec(session_id)

    def _confirm_held(
        self,
        device: Device,
        device_name: str,
        session_id: str,
        extra_env: dict[str, str] | None,
    ) -> dict[str, Any]:
        """The confirm of a held change: the wrapper's run and its answer."""
        try:
            cp = self.run_script(
                device, "confirm", device.destination, session_id, timeout=180,
                extra_env=extra_env,
            )
        except subprocess.TimeoutExpired as exc:
            # the run may have reached the router's confirm: not known
            partial = _timeout_text(exc.stdout) + _timeout_text(exc.stderr)
            record = self._plan_record_for(device_name, session_id)
            if record is not None:
                self._write_change_receipt(device_name, record, "unknown", partial)
            return {
                "result": "unknown",
                "log": _envelope.envelope(f"{device_name}:confirm", partial or "confirm subprocess timed out"),
                "next_step": (
                    "The confirm did not finish in time, so whether the change was confirmed "
                    "is not known from here. Call newton_change_status to see where it "
                    "stands; the router rolls the change back when its window ends unless "
                    "it was confirmed."
                ),
            }
        stdout, confighash_text = _remove_config_hashes(cp.stdout or "")
        log = stdout + (cp.stderr or "")
        lines = [line.removesuffix("\r") for line in stdout.split("\n")]
        final = next((line for line in reversed(lines) if line.strip()), "")
        sid = re.escape(session_id)
        if cp.returncode != 0 and _host_confirm_refusal_re(session_id).match(final):
            # refused on this host, never confirmed (the shapes are
            # anchored: router text reaches a line only after a prefix); a
            # closed window may have learned the router rolled it back, and
            # a failed check may have found the router already confirmed it
            self._record_held_rollback(device_name, session_id, cp)
            self._record_reconciled_confirm(device_name, session_id, cp)
            raise NewtonError(final.removeprefix("ERROR: "))
        if cp.returncode == 0 and re.match(rf"^CONFIRMED session={sid}(\s|$)", final):
            result = "confirmed"
        elif "OUTCOME UNKNOWN" in final:
            result = "unknown"
        else:
            result = "not_confirmed"
        outcome: dict[str, Any] = {
            "result": result,
            "log": _envelope.envelope(f"{device_name}:confirm", log),
        }
        if result != "confirmed" and _end_grant_after_a_failed_change(device_name):
            # a held change that did not confirm failed, so it ends the
            # grant (the apply left the grant open while the change was held)
            outcome["easy_grant"] = "ended"
        if result == "not_confirmed":
            outcome["next_step"] = (
                "Not confirmed: the router rolls the change back when its window ends. "
                "Call newton_change_status to see where it stands, or newton_abort_change "
                "to roll it back now."
            )
        if result in ("confirmed", "unknown"):
            record = self._plan_record_for(device_name, session_id)
            if record is not None:
                self._write_change_receipt(device_name, record, result, log)
            if result == "confirmed":
                _forget_held_under_grant(device_name, session_id)
                if not self._keep_after_hash(device_name, session_id, confighash_text):
                    outcome["undo_record"] = _undo_plan.NO_UNDO_RECORD_NOTE
        return outcome

    def _plan_record_for(
        self, device_name: str, session_id: str
    ) -> dict[str, Any] | None:
        """The stored plan record of this device and session, or None."""
        try:
            record = json.loads(
                (self.state / "plans" / f"{session_id}.json").read_text(encoding="utf-8")
            )
        except (OSError, ValueError, RecursionError):
            return None
        if not isinstance(record, dict) or record.get("device") != device_name:
            return None
        return record

    def abort(self, device_name: str, session_id: str) -> dict[str, Any]:
        device = self.device_for("newton_abort_change", device_name)
        if device.platform != "openwrt":
            return vendor_flow.abort(self, device, device_name, session_id)
        require_session(session_id)
        if device.access == "no-install":
            from ..openwrt import noinstall_flow

            return noinstall_flow.abort(self, device_name, session_id)
        try:
            return self._abort_run(device, device_name, session_id)
        finally:
            # the abort ends the session: the spec of its client checks
            # goes with it, like it does after a confirm
            self._remove_vantage_spec(session_id)

    def _abort_run(
        self, device: Device, device_name: str, session_id: str
    ) -> dict[str, Any]:
        """The abort itself: the wrapper's run and what its answer means."""
        try:
            cp = self.run_script(device, "abort", device.destination, session_id)
        except subprocess.TimeoutExpired as exc:
            partial = _timeout_text(exc.stdout) + _timeout_text(exc.stderr)
            return {
                "exit_code": 124,
                "result": "unknown",
                "log": _envelope.envelope(f"{device_name}:abort", partial or "abort timed out"),
                "next_step": ABORT_TIMEOUT_NEXT_STEP,
            }
        abort_stdout, _hashes = _remove_config_hashes(cp.stdout or "")
        result: dict[str, Any] = {
            "exit_code": cp.returncode,
            "log": _envelope.envelope(f"{device_name}:abort", abort_stdout + (cp.stderr or "")),
        }
        _add_running(result, abort_stdout, session_id)
        # The wrapper's own refusal for a confirmed session, matched as a
        # whole line (router text reaches the output only after a prefix
        # and never starts a line with it).
        refused_line = (
            f"ERROR: abort refused: session {session_id} was already confirmed; "
            "the change stays live. To undo it, plan the reverse change (newton_plan_undo)"
        )
        stdout_lines = [line.removesuffix("\r") for line in (cp.stdout or "").split("\n")]
        # the router answered gone and its status said rolled-back: the
        # wrapper's HELD APPLY ROLLED BACK line, the receipt follows it
        self._record_held_rollback(device_name, session_id, cp)
        # the router refused the abort as confirmed, or its status said so,
        # for a change this host never logged CONFIRMED: the receipt follows
        self._record_reconciled_confirm(device_name, session_id, cp)
        if cp.returncode == 0 and f"HELD APPLY ABORTED session={session_id}" in stdout_lines:
            # the abort of a held apply ends it: rolled back on the router
            record = self._plan_record_for(device_name, session_id)
            if record is not None:
                self._write_change_receipt(device_name, record, "rolled_back", script_log(cp))
            if _end_grant_after_a_failed_change(device_name):
                result["easy_grant"] = "ended"
        if cp.returncode != 0 and refused_line in (cp.stdout or "").split("\n"):
            result["result"] = "refused_confirmed"
            result["next_step"] = (
                "Nothing was aborted: this change was already confirmed and stays live. "
                "To undo it, call newton_plan_undo with this session id."
            )
        return result
