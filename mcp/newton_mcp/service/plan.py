"""NewtonService's planning: backup, plan, plan_undo, plan_tier, recipes, plan_ad_forward and their checks.

Moved from server.py unchanged (the function-local `from . import ...` imports gain a dot, so they
still name modules in newton_mcp from service/); NewtonService inherits these methods.
OWNER_CONFIRMATION_HELP, EXPLANATION_HELP, _refuse_rules_in_this_mode, _load_network_rules and
check_explanation_inputs move with them; server.py re-exports each.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shlex
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .. import ad_forward as _ad_forward
from .. import approval_gate as _gate
from .. import blast as _blast
from .. import change_classes as _change_classes
from ..openwrt import client_checks as _client_checks
from .. import consequences as _consequences
from .. import envelope as _envelope
from .. import explanation as _explanation
from .. import net_rules as _net_rules
from .. import probes as _probes
from .. import receipts as _receipts
from .. import recipes as _recipes
from .. import redact as _redact
from .. import network_replay as _network_replay
from .. import route_guard as _route_guard
from .. import scans as _scans
from ..openwrt import tiers as _tiers
from ..openwrt import touched as _touched
from ..openwrt import undo_plan as _undo_plan
from .. import vendor_flow
from ..audit_log import script_log, write_audit
from ..grant_hold import _grant_can_waive_chat, _grant_waives_chat
from ..inventory import Device, DeviceTextError, NewtonError, inventory_file_path, script_path
from ..plan import compute_plan_hash
from ..policy import classify
from ..probes import validate_probes, write_probe_file
from ..read_check import _read_text
from ..router_output import parse_backup, parse_plan, parse_section_fact
from .lifecycle import require_session
from .texts import (
    BACKUP_TIMEOUT_ERROR,
    PLAN_RECORD_UNREADABLE,
    PLAN_TIMEOUT_ERROR,
    returned_approval_reasons,
)


OWNER_CONFIRMATION_HELP = (
    "owner_confirmed_in_chat must be true. Next step: explain the change to the owner in plain "
    "words in the conversation (intent, one step per change line, what you expect to be true "
    "afterwards, and what could go wrong), ask them to confirm, and only after their yes call "
    "this tool again with owner_confirmed_in_chat=true and an explanation."
)
# Why a waived plan came back to the owner after all.  Fixed words: a value
# from the router never goes into them.
GRANT_REFUSED_CRITICAL = (
    "The easy grant doesn't cover this change, because Newton's policy calls it critical."
)
GRANT_REFUSED_FLAGGED = (
    "The easy grant doesn't cover this change, because the router's own check flagged it."
)
EXPLANATION_HELP = (
    "explanation is required: an object with intent (one line), steps (one short reason per "
    "change line), expect (1-8 claims, each {\"kind\": \"uci_equals\", \"path\": "
    "\"config.section.option\", \"equals\": \"text\"} or {\"kind\": \"probe\", \"probe\": "
    "[name, fields...]}) and risk (one or two lines)"
)


def _refuse_rules_in_this_mode(device_name: str) -> None:
    """Refuse a plan for a device whose rules Newton cannot check.

    The rules are the owner's, and Newton does not plan a change it
    cannot keep them on.  The reads still work.
    """
    rules = _load_network_rules(device_name)
    if rules:
        ids = ", ".join(rule.id for rule in rules)
        raise NewtonError(
            f"network rules: {device_name} has rules, and Newton cannot run "
            f"them in this mode; nothing planned (rules: {ids}; the owner "
            f"drops one with newton-rules remove {device_name} <id>)"
        )


def _load_network_rules(device_name: str) -> tuple[_net_rules.Rule, ...]:
    """The owner's network rules for one device, loaded from the rules file.

    The rules live in ``rules.toml`` next to the inventory and only the
    owner writes them.  A file that cannot be loaded refuses the plan:
    the message says what is wrong with the file and that nothing was
    planned.  A file that is not there is simply no rules.
    """
    try:
        loaded = _net_rules.load_rules(
            _net_rules.rules_path(inventory_file_path())
        )
    except _net_rules.NetRuleError as exc:
        raise NewtonError(f"network rules: {exc}; nothing planned") from exc
    return loaded.get(device_name, ())


def check_explanation_inputs(
    explanation: Any,
    owner_confirmed: Any,
    change_lines: int,
    waived: bool = False,
    *,
    platform: str = "openwrt",
) -> dict[str, Any]:
    """Refuse a plan request without the owner's chat yes or a valid explanation.

    Returns the masked, plain-JSON explanation to store.  The owner flag is
    checked first so the agent is told to talk to the owner before it spends
    effort on the object.

    ``waived`` is True when a live grant covers the change: the
    grant IS the owner's consent, so the missing chat yes is not an error.
    The explanation is required either way.
    """
    if owner_confirmed is not True and not waived:
        raise NewtonError(OWNER_CONFIRMATION_HELP)
    if explanation is None:
        raise NewtonError(EXPLANATION_HELP)
    try:
        return _explanation.parse_explanation(
            explanation,
            change_lines=change_lines,
            platform=platform,
        )
    except _explanation.ExplanationError as exc:
        raise NewtonError(f"{exc}. {EXPLANATION_HELP}") from exc


class PlanMixin:
    def backup(self, device_name: str) -> dict[str, Any]:
        device = self.device_for("newton_backup", device_name)
        if device.platform != "openwrt":
            return vendor_flow.backup(self, device, device_name)
        try:
            cp = self.run_script(device, "backup", device.destination)
        except subprocess.TimeoutExpired:
            raise NewtonError(BACKUP_TIMEOUT_ERROR) from None
        parsed = parse_backup(cp.stdout + cp.stderr)
        if cp.returncode or not parsed:
            log = script_log(cp)
            if log:
                raise DeviceTextError(log)
            raise NewtonError("backup failed")
        return {
            "backup_path": _envelope.envelope(f"{device_name}:backup", parsed["backup_path"]),
            "config_files": parsed["config_files"],
        }

    def _require_supported_release(self, device_name: str) -> None:
        """Read the router's release and refuse one Newton cannot plan for.

        The release is read again for every plan and never cached: a
        router that was upgraded or downgraded between two plans is
        judged by the release it runs at that moment.  A read that fails
        (the router is unreachable, it refuses the read) is a release
        Newton could not read: nothing is planned on it.
        """
        from ..openwrt import openwrt_release as _openwrt_release

        try:
            result = self.read(device_name, _openwrt_release.RELEASE_COMMAND)
        except NewtonError:
            raise NewtonError(_openwrt_release.unreadable(device_name)) from None
        _openwrt_release.require_supported(device_name, result)

    def plan(
        self,
        device_name: str,
        uci_batch: str,
        timeout_s: int | None = None,
        probes: list[list[str]] | None = None,
        manifest_checks: list[str] | None = None,
        *,
        explanation: Any = None,
        owner_confirmed_in_chat: Any = None,
        _tool: str = "newton_plan_change",
        _deleted_values: Mapping[tuple[str, str, str], str | tuple[str, ...]] | None = None,
        _recipe: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        # (ADR-021 point 4) a no-install device is planned by the
        # no-install flow, which decides between an auto plan and an
        # owner script.  It branches here, before any ssh: the
        # installed flow stages the change on the router, and a
        # no-install router has no program of Newton on it.
        device = self.device_for(_tool, device_name)
        no_install = device.access == "no-install"
        if no_install:
            _refuse_rules_in_this_mode(device_name)
            # The no-install flow reads the release itself, after the
            # owner's yes and the explanation and before its first
            # device contact (ADR-018).
            from ..openwrt import noinstall_flow

            return noinstall_flow.plan(
                self,
                device_name,
                uci_batch,
                180 if timeout_s is None else timeout_s,
                explanation=explanation,
                owner_confirmed_in_chat=owner_confirmed_in_chat,
            )
        # The timeout the caller named (None when it named none): a plan
        # that carries client claims takes the minimum the vantage round
        # needs, and a caller who named less is refused as before.
        caller_timeout_s = timeout_s
        if timeout_s is None:
            timeout_s = 90
        if device.platform != "openwrt":
            _refuse_rules_in_this_mode(device_name)
            return vendor_flow.plan(
                self,
                device,
                device_name,
                uci_batch,
                timeout_s,
                explanation,
                owner_confirmed_in_chat,
            )
        if not isinstance(uci_batch, str):
            raise NewtonError("uci_batch must be a string")
        uci_batch = self._resolve_placeholders(device_name, uci_batch)
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or not 60 <= timeout_s <= 600:
            raise NewtonError("timeout_s must be an integer 60..600")
        caller_probes = probes if probes is not None else []
        if not isinstance(caller_probes, list):
            validate_probes(caller_probes)  # raises the clear type error
        # the owner's yes in the conversation and the
        # agent's explanation come before any device contact.  The steps count
        # is taken on the resolved batch, the same text apply and newton-approve
        # count later (a dropped placeholder line still counts).
        #
        # A change a live grant covers is consented by the grant, so
        # it needs no second yes in the chat.  The waiver is decided here,
        # before any device contact, from the staged batch and the grant on
        # disk -- never from what the agent says about the change.
        waived = _grant_waives_chat(device_name, uci_batch, owner_confirmed_in_chat)
        stored_explanation = check_explanation_inputs(
            explanation,
            owner_confirmed_in_chat,
            _explanation.change_lines(uci_batch),
            waived=waived,
        )
        # The owner's network rules for this device join the plan.  Their
        # claims are appended to the agent's, so the vantage check, the
        # timeout minimum, the targets Newton derives, the sealing and
        # the plan hash all treat them like the agent's own client
        # claims.
        rules = _load_network_rules(device_name)
        rule_claims = _net_rules.rule_claims(rules)
        if rule_claims:
            # A rule claim that repeats one of the agent's claims (the
            # same kind, zone and target) is NOT merged with it: both
            # are kept.  The check then runs twice, which is harmless,
            # and the rule keeps its own identity (its id), so the owner
            # can see which rule was checked.
            #
            # The rule claims do NOT count toward the agent's claim cap
            # (explanation.MAX_CLAIMS): a device may have
            # net_rules.MAX_RULES_PER_DEVICE rules, and the agent's own
            # claims were already checked against the cap.  The plan
            # still needs the agent's own claims, and nothing is ever
            # trimmed: every other cap (the router probes, the vantage
            # spec) refuses the plan when it does not fit.
            stored_explanation = {
                **stored_explanation,
                "expect": [*stored_explanation["expect"], *rule_claims],
            }
        client_rows = _client_checks.client_claims(stored_explanation["expect"])
        if client_rows:
            if caller_timeout_s is None:
                # the caller gave no timeout of its own: a plan that
                # carries client claims needs the time the vantage round
                # takes, so it takes the minimum
                timeout_s = _client_checks.MIN_TIMEOUT_S
            elif timeout_s < _client_checks.MIN_TIMEOUT_S:
                raise NewtonError(
                    f"timeout_s must be at least {_client_checks.MIN_TIMEOUT_S} "
                    "seconds for a client check"
                )
            try:
                vantages = self.scan_vantages()
                for _, claim in client_rows:
                    try:
                        _client_checks.vantage_for_zone(
                            vantages, device_name, claim["zone"]
                        )
                    except _client_checks.ClientCheckError as exc:
                        rule_id = claim.get("rule")
                        if claim.get("source") == "rule" and isinstance(rule_id, str):
                            # the refusal names the rule the owner wrote
                            raise NewtonError(f"network rule {rule_id}: {exc}") from exc
                        raise NewtonError(str(exc)) from exc
            except (_client_checks.ClientCheckError, _scans.ScanError) as exc:
                raise NewtonError(str(exc)) from exc

        # Refuse up front when the router's firewall already fails
        # `fw4 check` before any change: planning on a broken firewall
        # can only produce a plan we cannot safely apply.  Only fw4's
        # own verdict (exit_code == 1) refuses; any other result
        # (clean, ssh timeout, ssh failure, no fw4 binary, read lane
        # refusal) lets the existing apply-time gate catch it.
        #
        # Before it, the release gate: every plan on an OpenWrt router,
        # whatever tool asked for it, reads the router's release after the
        # owner's yes, the explanation and every local refusal (ADR-018),
        # and before anything is staged.  Reads that come earlier: a
        # placeholder's value (_resolve_placeholders, above), and the
        # recipe, undo and AD forward tools, which read the release
        # themselves before their own reads (so they read it twice).
        self._require_supported_release(device_name)
        self._refuse_failing_fw4(device_name)

        # ADR-010: every apply runs the live checks of the manifest controls
        # it touches.  ``auto_entries`` are derived from the staged batch
        # alone (no router round-trip yet); they are entry INDEXES, not ids,
        # so a duplicate-id sibling (e.g. OW-FW-06 '0' and '1') is distinct.
        # ``caller_ids`` are the ``manifest_checks`` the MCP caller named;
        # they go through the by-id lookup (an id naming more than one entry
        # is REFUSED).  ``caller_probes`` count into the same sealed-probe
        # cap in seal_manifest_ids, so a refusal names the control ids being
        # added (never a bare ``too-many`` from later validate_probes).
        caller_ids = list(manifest_checks) if manifest_checks is not None else []
        auto_entries = _touched.derive_touched_entries(uci_batch)
        # the agent's expect claims are sealed as probes AFTER Newton's
        # own and the caller's, into the same list the router verifies from a
        # fresh session.  They count toward the same cap; a plan that would not
        # fit is refused, never trimmed (a claim cannot displace a Newton probe).
        claim_probes = _explanation.claim_probes(stored_explanation)
        extra_probes = caller_probes + claim_probes
        try:
            sealed_entries, manifest_probes = _touched.seal_manifest_ids(
                caller_ids, auto_entries, extra_probes=extra_probes,
            )
        except ValueError as exc:
            raise NewtonError(
                f"{exc} (the {len(claim_probes)} expect claims are sealed as probes too and count toward the same cap)"
            ) from exc
        controls = _probes._load_controls(_probes.manifest_path())
        sealed_ids = _touched.entry_ids(controls, sealed_entries)

        if client_rows:
            def _load_interface_dump() -> dict[str, Any]:
                return _scans.read_json(
                    self.read(device_name, "ubus call network.interface dump"),
                    "interface dump",
                )

            try:
                filled_expect = _client_checks.fill_targets(
                    stored_explanation["expect"], _load_interface_dump
                )
                # A claim the zone's vantage may not probe cannot run: the
                # forced command would answer NOT-TESTED not-allowed and the
                # change would roll back after the whole window.  The plan is
                # refused here, before anything is staged on the router.
                _client_checks.check_targets_allowed(
                    filled_expect, vantages, device_name
                )
            except (_client_checks.ClientCheckError, _scans.ScanError) as exc:
                raise NewtonError(str(exc)) from exc
            filled_explanation = {
                **stored_explanation,
                "expect": filled_expect,
            }
            try:
                stored_explanation = _explanation.parse_explanation(
                    filled_explanation,
                    change_lines=_explanation.change_lines(uci_batch),
                    allow_targets=True,
                )
            except _explanation.ExplanationError as exc:
                raise NewtonError("internal: client claims did not re-parse") from exc
            if stored_explanation["expect"] != filled_expect:
                raise NewtonError("internal: client claims did not re-parse")

        def _stage_plan(sealed_probes: list[list[str]]) -> dict[str, Any]:
            try:
                cp_norm = validate_probes(list(sealed_probes) + caller_probes + claim_probes)
            except NewtonError as exc:
                if not str(exc).endswith(("too-many", "too-long")):
                    raise
                raise NewtonError(
                    f"{exc} (the {len(claim_probes)} expect claims are sealed as probes too and count toward the same cap)"
                ) from exc
            cp_fd, cp_filename = tempfile.mkstemp(prefix="newton-uci-", suffix=".uci")
            cp_probe_filename: str | None = None
            # stamp the stage time BEFORE the plan
            # script starts so the host's stage expiry is never later
            # than the router's -- the router counts from stage-up at
            # stage time, while the previous code stamped staged_at
            # AFTER the whole plan script returned (stage, seal, diff,
            # masking), so the host could show and cap an approval a
            # few seconds to tens of seconds too late.  An approval at
            # the edge would then fail with stale-stage and be burned.
            # Stamped before, the host's window is the
            # strict subset of the router's; an approval that the
            # router would reject is also rejected by the host.
            staged_at = datetime.now(timezone.utc).isoformat()
            try:
                os.fchmod(cp_fd, 0o600)
                with os.fdopen(cp_fd, "w", encoding="utf-8") as f:
                    f.write(uci_batch)
                cp_probe_filename = write_probe_file(cp_norm)
                try:
                    cp_cp = self.run_script(
                        device, "plan", device.destination, cp_filename, str(timeout_s), cp_probe_filename
                    )
                except subprocess.TimeoutExpired:
                    raise NewtonError(PLAN_TIMEOUT_ERROR) from None
            finally:
                for path in (cp_filename, cp_probe_filename):
                    if path is not None:
                        try:
                            Path(path).unlink()
                        except OSError:
                            pass
            cp_parsed = parse_plan(cp_cp.stdout + cp_cp.stderr)
            if cp_cp.returncode or not cp_parsed:
                log = script_log(cp_cp)
                if log:
                    raise DeviceTextError(log)
                raise NewtonError("planning failed")
            return {"parsed": cp_parsed, "normalized": cp_norm, "staged_at": staged_at}

        staged = _stage_plan(manifest_probes)
        parsed = staged["parsed"]
        normalized = staged["normalized"]
        # _stage_plan now stamps staged_at BEFORE
        # the plan script runs, so the host's stage expiry can never
        # run later than the router's.  The restage branch below
        # overwrites this when the diff surfaces a manifest entry the
        # batch alone did not, so the persisted record always names
        # the freshest live stage on the device.
        staged_at = staged["staged_at"]

        # ADR-010: re-check using the router's diff + section facts.  A diff
        # that pulls in a manifest entry the batch alone did not surface
        # -> abort the staged session and re-plan ONCE with the union.  The
        # shared ``needs_restage`` decision lives in ``touched.py`` and
        # compares entry INDEXES; the lab runner applies the same rule when
        # it cannot reach the MCP.
        diff_entries = _touched.derive_touched_entries(
            uci_batch, parsed["diff"], parsed["sections"]
        )
        needs, missing = _touched.needs_restage(sealed_entries, diff_entries)
        if needs:
            self.abort(device_name, parsed["session_id"])
            union_entries = list(sealed_entries) + list(missing)
            try:
                sealed_entries, manifest_probes = _touched.seal_manifest_ids(
                    [], union_entries, extra_probes=extra_probes,
                )
            except ValueError as exc:
                raise NewtonError(
                    f"{exc} (the {len(claim_probes)} expect claims are sealed as probes too and count toward the same cap)"
                ) from exc
            sealed_ids = _touched.entry_ids(controls, sealed_entries)
            staged = _stage_plan(manifest_probes)
            parsed = staged["parsed"]
            normalized = staged["normalized"]
            staged_at = staged["staged_at"]
            diff_entries = _touched.derive_touched_entries(
                uci_batch, parsed["diff"], parsed["sections"]
            )
            needs2, missing2 = _touched.needs_restage(sealed_entries, diff_entries)
            if needs2:
                self.abort(device_name, parsed["session_id"])
                missing_ids = _touched.entry_ids(controls, missing2)
                raise NewtonError(
                    "manifest checks keep needing more after the union; "
                    f"aborting: control ids missing: {missing_ids!r}"
                )
        # The persisted ``manifest_checks_auto`` records every id the
        # auto-derivation surfaced (batch-side + diff-restage-added).
        # It can overlap with ``manifest_checks`` when the caller and the
        # derivation both named the same id; that overlap is informational
        # and does NOT mean a duplicate probe was sealed (the seal dedupes
        # caller + auto before expansion).
        caller_set = set(caller_ids)
        batch_auto_ids = _touched.entry_ids(controls, auto_entries)
        diff_added: list[str] = []
        for cid in sealed_ids:
            if cid in caller_set or cid in batch_auto_ids:
                continue
            diff_added.append(cid)
        final_auto_ids = batch_auto_ids + diff_added
        try:
            section_facts = {}
            for section_line in parsed["sections"]:
                parsed_fact = parse_section_fact(section_line)
                if parsed_fact is not None:
                    section_facts[parsed_fact[0]] = parsed_fact[1]
            # the type each retyped section had, as the router reported it
            committed_types = {
                (config, section): committed_type
                for config, section, committed_type in parsed["sections_was"]
            }
            if _deleted_values is None:
                decision = classify(
                    device, uci_batch, parsed["diff"], section_facts, committed_types=committed_types
                )
            else:
                decision = classify(
                    device,
                    uci_batch,
                    parsed["diff"],
                    section_facts,
                    deleted_values=_deleted_values,
                    committed_types=committed_types,
                )
        except ValueError as exc:
            # the router holds the stage: drop it, or it answers busy for its life
            self._abort_orphan_stage(device_name, parsed["session_id"])
            raise NewtonError(str(exc)) from exc
        # A static route over a network the router is connected to, or
        # over the address Newton reaches it from, can cut the router
        # off.  The plan is refused and the stage is dropped; a stage the
        # abort cannot reach expires on its own.
        try:
            self._refuse_route_over_connected(device_name, parsed["diff"])
        except Exception:
            try:
                self.abort(device_name, parsed["session_id"])
            except Exception:
                # whatever the abort raises, the refusal is what the owner
                # must see; the stage expires on its own
                pass
            raise
        # A grant covers the KIND of change, but the policy's own
        # verdict on this plan still stands, and so does the router's
        # seal.  A plan the policy calls critical, or one the seal has
        # anything against, is never waived by a grant: it goes back to
        # the owner in the chat, with why and then the usual words.
        grant_eligible = _change_classes.classify_sealed(
            uci_batch, parsed["leash"], parsed["sections"], parsed["sections_was"]
        ).grantable
        if waived and (decision["risk"] == "critical" or not grant_eligible):
            self._abort_orphan_stage(device_name, parsed["session_id"])
            why = GRANT_REFUSED_CRITICAL if decision["risk"] == "critical" else GRANT_REFUSED_FLAGGED
            raise NewtonError(f"{why} {OWNER_CONFIRMATION_HELP}")
        # What depends on the touched sections, read from the router now
        # (1.6.6).  It never refuses and never raises (design section 4).
        blast_radius = self._blast_radius(device_name, parsed["diff"], section_facts)
        router_requires = parsed["approval_required"]
        approval = _gate.plan_requires_approval(
            device,
            router_requires=bool(router_requires),
            policy_requires=bool(decision["requires_approval"]),
        )
        reasons = list(decision["reasons"])
        record = {
            "device": device_name,
            "host": device.host,
            "session_id": parsed["session_id"],
            "uci_batch": uci_batch,
            "diff": parsed["diff"],
            "probes": normalized,
            "timeout_s": timeout_s,
            "base_hash": parsed["base_hash"],
            "requires_approval": approval,
            "router_digest": parsed["digest"],
            "explanation": stored_explanation,
            # A waived plan was consented by a live grant, so the
            # owner's chat yes is false and the consent basis says so.  A
            # plan the owner confirmed in chat carries no basis key at all.
            "owner_confirmed_in_chat": not waived,
            "grant_eligible": grant_eligible,
            "reasons": reasons,
            "risk": decision["risk"],
            "created_at": datetime.now(timezone.utc).isoformat(),
            "staged_at": staged_at,
            "manifest_checks": caller_ids,
            "router_leash": parsed["leash"],
            "router_profile": parsed["profile"],
            "router_requires_approval": router_requires,
            "router_sections": parsed["sections"],
            "staged_check": parsed["staged_check"],
            # Where the pre-change backup is, for the change receipt and the
            # recovery card.  Hash-bound together with blast_radius (plan.py).
            "backup_path": parsed["backup_path"],
            "blast_radius": blast_radius,
        }
        if _recipe is not None:
            # The recipe this plan came from: its id, its version, its
            # title, its risk and the hash of the file it was read from.
            # The plan hash binds it (see ``plan.canonical_plan_json``),
            # so an edited recipe cannot be approved.
            record["recipe"] = dict(_recipe)
        if waived:
            record["consent_basis"] = "grant"
        if final_auto_ids:
            record["manifest_checks_auto"] = final_auto_ids
        record["plan_hash"] = compute_plan_hash(record)
        plans = self.state / "plans"
        refusal = _receipts.check_state_write_path(plans, self.state)
        if refusal is not None:
            # the router staged the change already: abort that stage, or
            # the router stays busy until the stage expires
            self._abort_orphan_stage(device_name, parsed["session_id"])
            return {"error": refusal}
        target = plans / f"{parsed['session_id']}.json"
        # the record holds the raw uci_batch, so it is written the
        # way approve.py writes a record: a fresh mkstemp file (mode 0600
        # from the start, never a fixed name an attacker can plant), an
        # fsync, and an atomic replace into place.  A failure removes the
        # temporary file.
        try:
            plans.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(plans, 0o700)
            descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=plans)
        except BaseException:
            self._abort_orphan_stage(device_name, parsed["session_id"])
            raise
        try:
            # the stream owns the descriptor from here on, so every later
            # failure closes it (mkstemp already made the file 0600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(json.dumps(record, sort_keys=True))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            # no record, so no approval can ever name this stage: abort it
            self._abort_orphan_stage(device_name, parsed["session_id"])
            raise
        # Free-form explanation text can carry a secret that redaction cannot see
        # (it only catches ``name=value`` forms), so the audit line carries no
        # text at all: just the intent length and a short hash for cross-record
        # correlation.
        intent_text = stored_explanation["intent"]
        audit_line = (
            f"session={parsed['session_id']} "
            f"intent_len={len(intent_text)} "
            f"intent_sha256={hashlib.sha256(intent_text.encode('utf-8')).hexdigest()[:12]}"
        )
        write_audit("newton_explanation", device_name, audit_line)
        result: dict[str, Any] = {
            "session_id": parsed["session_id"],
            "plan_hash": record["plan_hash"],
            "base_hash": parsed["base_hash"],
            "touched_configs": parsed["touched_configs"],
            "requires_approval": approval,
            "approval_required": approval,
            "staged_check": record["staged_check"],
            "router_requires_approval": router_requires,
            "approval_reasons": returned_approval_reasons(reasons, uci_batch, parsed["diff"]),
            "risk": decision["risk"],
            # Where the consent came from, so the agent can tell
            # the owner "your grant covered this; nothing to confirm".
            "consent_basis": "grant" if waived else "chat",
            "what_this_does": _consequences.describe(uci_batch),
            "smaller_alternatives": _consequences.alternatives(uci_batch),
            "diff": _envelope.envelope(f"{device_name}:plan", parsed["diff"]),
            "backup_path": _envelope.envelope(f"{device_name}:plan", parsed["backup_path"]),
            "blast_radius": _envelope.envelope(f"{device_name}:blast", "\n".join(blast_radius)),
        }
        if approval is not True:
            # only the lab carve-out lets a plan go without approval
            result["approval_note"] = _gate.CARVE_OUT_NOTE
        return result

    def plan_undo(
        self,
        device_name: str,
        change_id: str,
        explanation: Any = None,
        owner_confirmed_in_chat: Any = None,
    ) -> dict[str, Any]:
        device = self.device_for("newton_plan_undo", device_name)
        require_session(change_id, "change_id")
        # the owner's yes comes before any device contact, also the backup below.
        if owner_confirmed_in_chat is not True:
            raise NewtonError(OWNER_CONFIRMATION_HELP)
        # The release gate runs before the backup: a router on a release
        # Newton has no lab proof for is not touched at all.  plan() reads
        # it again below; one more read is cheaper than a flag.
        if device.platform == "openwrt":
            self._require_supported_release(device_name)
        try:
            cp = self.run_script(device, "backup", device.destination)
        except subprocess.TimeoutExpired:
            raise NewtonError(BACKUP_TIMEOUT_ERROR) from None
        parsed = parse_backup(cp.stdout + cp.stderr)
        if cp.returncode or not parsed:
            log = script_log(cp)
            if log:
                raise DeviceTextError(log)
            raise NewtonError("backup failed")
        try:
            draft = _undo_plan.draft_undo(
                self.state,
                device_name,
                device.host,
                change_id,
                Path(parsed["backup_path"]),
                explanation,
            )
        except _undo_plan.UndoRefused as exc:
            raise NewtonError(str(exc)) from exc
        result = self.plan(
            device_name,
            draft.batch,
            explanation=draft.explanation,
            owner_confirmed_in_chat=owner_confirmed_in_chat,
            _tool="newton_plan_undo",
            _deleted_values=draft.deleted_values,
        )
        if "error" in result:
            return result
        session_id = result["session_id"]
        record_path = self.state / "plans" / f"{session_id}.json"
        try:
            record = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise NewtonError(
                "the undo plan record cannot be read; plan the undo again"
            ) from exc
        if not isinstance(record, dict):
            raise NewtonError("the undo plan record cannot be read; plan the undo again")
        backup_path = record.get("backup_path")
        if not isinstance(backup_path, str) or not backup_path:
            raise NewtonError(
                "the undo plan record has no backup path; plan the undo again"
            )
        try:
            _undo_plan.verify_plan_base(draft, Path(backup_path))
        except _undo_plan.UndoRefused as exc:
            self.abort(device_name, session_id)
            raise NewtonError(str(exc)) from exc
        try:
            marked = _undo_plan.mark_undo(self.state, session_id, change_id)
        except _undo_plan.UndoRefused as exc:
            self.abort(device_name, session_id)
            raise NewtonError(str(exc)) from exc
        if not marked:
            self.abort(device_name, session_id)
            raise NewtonError(
                "the undo plan record could not be marked; plan the undo again"
            )
        return {
            **result,
            "undo_of": change_id,
            "packages": list(draft.packages),
            "not_undone": list(draft.not_undone),
        }

    def plan_tier(
        self,
        device_name: str,
        tier: str,
        batch_index: int = 0,
        values: dict[str, str] | None = None,
        timeout_s: int | None = None,
        *,
        explanation: Any = None,
        owner_confirmed_in_chat: Any = None,
    ) -> dict[str, Any]:
        """Plan ONE batch of a hardening tier (R2).

        The full tier exceeds the router's sealed-probe cap, so ``tiers``
        (R1) splits it into ordered batches that each fit.  This method
        picks ``batch_index`` of those batches, resolves the
        ``{name}`` placeholders against ``values``, and calls the same
        ``plan()`` the existing tool uses -- so the seal, ADR-010 touched
        checks on the RESOLVED lines, the approval gate, the leash and
        the prod-profile decisions all apply unchanged.

        No automatic router lookups: ``values`` is the operator's
        payload, gathered with the existing read tool.  Fail closed: a
        missing / unknown / bad value name is refused BEFORE any device
        call (and the error message never echoes a rejected value).

        ``timeout_s`` is the caller's own: None (the default) lets
        ``plan()`` choose -- 90 s, or the 150 s a plan with client checks
        needs.
        """
        self.device_for("newton_plan_tier", device_name)
        if tier not in _tiers.TIER_NAMES:
            raise NewtonError("tier must be one of: standard, hardened, lockdown")
        if isinstance(batch_index, bool) or not isinstance(batch_index, int):
            raise NewtonError("batch_index must be an integer")
        try:
            info = _tiers.split_tier(tier)
        except _tiers.TierError as exc:
            raise NewtonError(str(exc)) from exc
        batches_total = len(info["batches"])
        if not 0 <= batch_index < batches_total:
            raise NewtonError(
                f"batch_index out of range; this tier has batches_total={batches_total}"
            )
        try:
            _tiers.validate_values(values)
            batch = info["batches"][batch_index]
            tier_names = sorted({
                name
                for b in info["batches"]
                for name in _tiers.tier_placeholders(b["text"])
            })
            text = _tiers.resolve_batch(
                batch["text"], values, tier_names=tier_names
            )
        except _tiers.TierError as exc:
            raise NewtonError(str(exc)) from exc
        planned = self.plan(
            device_name, text, timeout_s, _tool="newton_plan_tier",
            explanation=explanation, owner_confirmed_in_chat=owner_confirmed_in_chat,
        )
        result: dict[str, Any] = {
            **planned,
            "tier": tier,
            "batch_index": batch_index,
            "batches_total": batches_total,
            "control_ids": batch["control_ids"],
            "skipped": info["skipped"],
        }
        session_id = planned.get("session_id")
        if isinstance(session_id, str):
            # A control whose manifest entry has no probes, or whose
            # batch has a {placeholder} (ADR-010 never matches those), seals
            # no control probe; say which, from the stored plan record (an
            # unreadable record lists every control: never a false "checked").
            record = self._plan_record_for(device_name, session_id) or {}
            sealed = set(record.get("manifest_checks") or []) | set(
                record.get("manifest_checks_auto") or []
            )
            missing = [cid for cid in batch["control_ids"] if cid not in sealed]
            result["controls_without_probe"] = missing
            if missing:
                result["controls_without_probe_note"] = (
                    "No control probe is sealed for " + ", ".join(missing)
                    + ": after the apply Newton checks them only with its built-in "
                    "steps (router ping, DNS, DHCP test, health), not that the "
                    "setting itself took effect. Read the settings back after the "
                    "confirm (for example `uci get`) to see them applied."
                )
        return result

    def list_recipes(self, device_name: str) -> dict[str, Any]:
        """The recipes of the device's platform (1.6.1: OpenWrt only).

        A recipe is a reviewed file in the recipes dir, next to the
        manifest.  The listing is a read of the host's own files: it
        never reaches the device.  A recipe file that does not load is
        listed with its error, never skipped silently.

        Every recipe carries its steps: each step's own text, with the
        placeholders left in, and the param a step waits for.  The plan
        of a recipe needs one explanation step per change line, so the
        listing has to show the lines the plan will make.

        A recipe that refuses the no-install mode says so in the
        listing, with the reason the owner reads; a recipe without that
        key carries neither of the two.
        """
        device = self.device_for("newton_list_recipes", device_name)
        listed: list[dict[str, Any]] = []
        for entry in _recipes.list_recipes(device.platform):
            if "error" in entry:
                listed.append({"id": entry["id"], "error": entry["error"]})
                continue
            params: dict[str, Any] = {}
            for name, spec in entry["params"].items():
                shown: dict[str, Any] = {
                    "kind": spec["kind"],
                    "help": spec["help"],
                    # a param with a default is optional; the default ""
                    # means "not given"
                    "required": "default" not in spec,
                }
                for key in ("default", "min", "max", "values"):
                    if key in spec:
                        shown[key] = spec[key]
                params[name] = shown
            listed.append({
                "id": entry["id"],
                "title": entry["title"],
                "summary": entry["summary"],
                "version": entry["version"],
                "risk": entry["risk"],
                "packages": list(entry["packages"]),
                "params": params,
                # the steps of the file, with their own text: the agent
                # has to explain every change line of the plan, and the
                # plan is built from these steps.  The text is the file's
                # own text, so no value is ever in it.
                "steps": [
                    {"when": step.get("when", ""), "text": step["text"]}
                    for step in entry["steps"]
                ],
                "suggest_rule": entry["suggest_rule"],
                # a recipe that refuses the no-install mode says so here,
                # with the reason the owner reads
                **(
                    {
                        "noinstall": entry["noinstall"],
                        "noinstall_reason": entry["noinstall_reason"],
                    }
                    if "noinstall" in entry
                    else {}
                ),
            })
        note = (
            "A recipe is a reviewed file in the recipes dir; `newton_plan_recipe` "
            "plans one by name and the values its params ask for. A recipe file "
            "that does not load is listed with its error, never skipped."
        )
        return {"result": "ok", "recipes": listed, "note": note}

    def plan_recipe(
        self,
        device_name: str,
        recipe: str,
        values: dict[str, str] | None = None,
        timeout_s: int | None = None,
        *,
        explanation: Any = None,
        owner_confirmed_in_chat: Any = None,
    ) -> dict[str, Any]:
        """Plan one recipe (1.6.1: the recipes of an OpenWrt router).

        The recipe file is read and checked, and every value is checked
        by the kind of its param, BEFORE any device call: a bad value is
        refused by the name of its param and is never echoed.  The
        resolved batch and the resolved checks then go to the same
        ``plan()`` every other change uses, so the seal, the ADR-010
        touched checks on the RESOLVED lines, the network rules, the
        approval gate, the leash, the hold and the undo all apply
        unchanged.

        These preconditions are checked on an installed router: the
        packages the recipe needs (Newton installs none: a missing one
        refuses the plan with the ``apk add`` line for the owner), the
        UCI paths the recipe needs to hold a value (a path that is not
        set refuses the plan with the owner's own command), the UCI
        paths that must not be there (a path that exists refuses the
        plan) and, for a recipe that keeps networks apart, a firewall that
        blocks between them by default.  On a router Newton cannot install on the UCI
        path are checked over the router's own web API, with the same
        words; a path that must not be there counts as absent only on
        that lane's own "not found" answer (it reports a refused read
        with the same exit code), and one in a config that lane cannot
        read is not read.  The packages are not read there, and the
        result says which preconditions were not checked.
        """
        device = self.device_for("newton_plan_recipe", device_name)
        try:
            loaded = _recipes.load_recipe(recipe)
            resolved = _recipes.resolve(loaded, values)
        except _recipes.RecipeError as exc:
            raise NewtonError(str(exc)) from exc
        recipe_id = loaded["id"]
        # no router read before the owner's yes: without a chat yes and
        # without a live grant that could waive it, refuse here.  Whether a
        # grant covers the change can depend on the section types the router
        # holds, so that, and the explanation, are decided later by plan()
        # or the no-install flow, exactly as for a plain plan.
        if owner_confirmed_in_chat is not True and not _grant_can_waive_chat(
            device_name
        ):
            raise NewtonError(OWNER_CONFIRMATION_HELP)
        no_install = device.access == "no-install"
        if no_install:
            if loaded.get("requires_hold") is True:
                raise NewtonError(
                    f"recipe {recipe_id}: this recipe needs hold=true, which "
                    "only the installed mode has; nothing planned"
                )
            # A recipe whose safety rests on something the no-install
            # mode does not read refuses there, before any device call.
            if loaded.get("noinstall") == "refuse":
                raise NewtonError(
                    f"recipe {recipe_id}: this recipe refuses the no-install "
                    f"mode: {loaded['noinstall_reason']}; nothing planned"
                )
            # The release comes first: a router Newton has no lab proof
            # for is refused before its paths are read (plan() reads it
            # again; one more read is cheaper than a flag).
            self._require_supported_release(device_name)
            # The paths are read over the router's own web API, as they
            # are on an installed router; the packages cannot be read
            # there, so they stay unchecked and the result says so.
            self._check_recipe_paths(device_name, recipe_id, resolved)
            unset_unchecked = self._check_recipe_unset(
                device_name, recipe_id, resolved, no_install=True
            )
            if loaded["requires_blocked_forward"]:
                self._check_blocked_forward(device_name, recipe_id, no_install=True)
        else:
            # the release before the package check: an older release
            # would otherwise be told to run apk, which it may not have
            if device.platform == "openwrt":
                self._require_supported_release(device_name)
            self._check_recipe_preconditions(
                device_name, recipe_id, loaded, resolved
            )
        recipe_record: dict[str, Any] = {
            "id": recipe_id,
            "version": loaded["version"],
            "title": loaded["title"],
            "risk": loaded["risk"],
            "sha256": loaded["sha256"],
        }
        if loaded.get("requires_hold") is True:
            recipe_record["requires_hold"] = True
        planned = self.plan(
            device_name,
            resolved["uci_batch"],
            timeout_s,
            resolved["probes"],
            _tool="newton_plan_recipe",
            explanation=explanation,
            owner_confirmed_in_chat=owner_confirmed_in_chat,
            _recipe=recipe_record,
        )
        result: dict[str, Any] = {
            **planned,
            "recipe": recipe_id,
            "recipe_version": loaded["version"],
        }
        if loaded.get("requires_hold") is True:
            result["requires_hold"] = True
            result["hold_note"] = (
                "This recipe must be applied with hold=true: test the change "
                "(for example log in again) before you confirm it."
            )
        if resolved["short_wifi_key"]:
            # warn, never refuse (ruling 2026-12-09); the key is not named
            result["password_note"] = (
                "This Wi-Fi password is shorter than 12 characters; "
                "a longer one is much harder to guess."
            )
        if no_install:
            # the packages, and the must-not-exist paths in a config this
            # mode cannot read, were not read: the owner sees what was not
            # checked
            result["preconditions_unchecked"] = [
                *loaded["packages"],
                *unset_unchecked,
            ]
            # The rule the recipe suggests cannot be run here: newton-rules
            # refuses a no-install device, so no rule command is handed out
            # and the owner is told why, in the words the CLI itself uses.
            result["network_rules_note"] = (
                "network rules need the installed mode; "
                "Newton cannot run client checks in the no-install mode"
            )
        elif resolved["suggest_rule"]:
            result["suggest_rule"] = resolved["suggest_rule"]
        return result

    def _check_recipe_preconditions(
        self,
        device_name: str,
        recipe_id: str,
        loaded: dict[str, Any],
        resolved: dict[str, Any],
    ) -> None:
        """The preconditions of a recipe on an installed router.

        The packages it needs, the UCI paths that must hold a value, the UCI
        paths that must NOT be there, and for some recipes a firewall that
        blocks between networks by default.  The reads' output never
        reaches a result or a message: a refusal names the package or the
        path and the command the owner runs.
        """
        missing: list[str] = []
        for package in loaded["packages"]:
            read = self.read(device_name, f"apk list -I {package}")
            output = _read_text(read.get("stdout"))
            if not any(
                line.startswith(f"{package}-") for line in output.splitlines()
            ):
                missing.append(package)
        if missing:
            raise NewtonError(
                f"recipe {recipe_id}: the router needs package(s) "
                f"{', '.join(missing)}; the owner runs: apk add "
                f"{' '.join(missing)}; nothing planned"
            )
        self._check_recipe_paths(device_name, recipe_id, resolved)
        self._check_recipe_unset(device_name, recipe_id, resolved)
        if loaded["requires_blocked_forward"]:
            self._check_blocked_forward(device_name, recipe_id)

    def _check_blocked_forward(
        self, device_name: str, recipe_id: str, *, no_install: bool = False
    ) -> None:
        """The firewall blocks traffic between networks that nothing else decides.

        fw4 ends its forward chain with this policy, and a zone's own
        ``forward`` covers only traffic back into the same zone.  Not set
        means drop.  fw4 also takes a beginning of ``accept`` ("acc"), so
        only the two blocking words pass.  What was read is never shown.
        """
        path = "firewall.@defaults[0].forward"
        read = self.read(device_name, f"uci get {path}")
        if not isinstance(read, dict):
            read = {}
        exit_code = read.get("exit_code")
        text = _read_text(read.get("stdout")).strip()
        unset = exit_code == 1 and not text
        if no_install:
            # that lane reports a denied read with the same exit code
            unset = unset and (
                _read_text(read.get("stderr")).strip() == "uci: Entry not found"
            )
        if unset:
            return
        if exit_code != 0:
            raise NewtonError(
                f"recipe {recipe_id}: Newton could not check {path}; nothing planned"
            )
        if text.lower() not in ("reject", "drop"):
            raise NewtonError(
                f"recipe {recipe_id}: this router lets its networks reach each other "
                f"unless a rule forbids it ({path} is not REJECT or DROP), so the recipe "
                "cannot keep them apart; set it to REJECT in a change of its own first; "
                "nothing planned"
            )

    def _check_recipe_unset(
        self,
        device_name: str,
        recipe_id: str,
        resolved: dict[str, Any],
        *,
        no_install: bool = False,
    ) -> list[str]:
        """The UCI paths a recipe needs absent, in both modes.

        A path that is there refuses the plan; so does a read Newton cannot
        read as "absent".  On a no-install router the section is read with
        ``uci show`` (that mode refuses ``uci get`` of a whole section), and
        only rpcd's "not found" counts as absent: a denied or refused read
        prints nothing on stdout too.  A path in a config that mode cannot
        read is not read; it is returned, so the result lists it as
        unchecked.  What a read answered is never shown.
        """
        unchecked: list[str] = []
        for path in resolved["requires_unset"]:
            if no_install:
                from ..openwrt import noinstall_read as _noinstall_read

                if path.split(".", 1)[0] not in _noinstall_read.READABLE_CONFIGS:
                    unchecked.append(path)
                    continue
                read = self.read(device_name, f"uci show {path}")
            else:
                read = self.read(device_name, f"uci get {path}")
            if not isinstance(read, dict):
                read = {}
            exit_code = read.get("exit_code")
            if exit_code == 0:
                raise NewtonError(
                    f"recipe {recipe_id}: {path} exists on the router, and this "
                    "recipe needs it absent; nothing planned"
                )
            absent = exit_code == 1 and not _read_text(read.get("stdout"))
            if no_install:
                absent = absent and (
                    _read_text(read.get("stderr")).strip() == "uci: Entry not found"
                )
            if not absent:
                raise NewtonError(
                    f"recipe {recipe_id}: Newton could not check {path}; "
                    "nothing planned"
                )
        return unchecked

    def _check_recipe_paths(
        self,
        device_name: str,
        recipe_id: str,
        resolved: dict[str, Any],
    ) -> None:
        """The UCI paths a recipe needs to hold a value, in both modes.

        A path that is not set refuses the plan with the command the
        owner runs.  The read's output never reaches a result or a
        message: a refusal names the path, never what was read.  A read
        that cannot be made raises, so a plan is never built on a value
        nobody saw.
        """
        for path in resolved["requires_set"]:
            read = self.read(device_name, f"uci get {path}")
            text = _read_text(read.get("stdout")).strip()
            # an option that exists but is empty reads as the placeholder
            # the scrub gives an empty secret value: that is not set either
            if (
                read.get("exit_code") != 0
                or not text
                or text == f"<redacted:{_redact.fingerprint(path, '')}>"
            ):
                raise NewtonError(
                    f"recipe {recipe_id}: {path} is not set; the owner runs on "
                    f"the router: {resolved['owner_command']}; nothing planned"
                )

    def plan_ad_forward(
        self,
        device_name: str,
        domain: Any,
        dc_addresses: Any,
        timeout_s: int | None = None,
        *,
        explanation: Any = None,
        owner_confirmed_in_chat: Any = None,
    ) -> dict[str, Any]:
        """Plan the dnsmasq change that forwards an AD domain to its DCs.

        Newton builds the lines (``ad_forward``) from the validated domain
        and addresses and from what the router holds now, then hands them
        to the same ``plan()`` every change uses: the seal, the explanation,
        the approval and the device-side rollback are not new code, and a
        no-install router is planned by the no-install flow as before.

        Order: the inputs are checked and the owner's yes is required before
        the router is read.  A router that already holds every line is a
        no-op: nothing is staged.
        """
        device = self.device_for("newton_plan_ad_forward", device_name)
        try:
            name = _ad_forward.validate_domain(domain)
            addresses = _ad_forward.validate_dcs(dc_addresses)
        except _ad_forward.ForwardError as exc:
            raise NewtonError(str(exc)) from exc
        if owner_confirmed_in_chat is not True:
            raise NewtonError(OWNER_CONFIRMATION_HELP)
        # the release first: a router Newton has no lab proof for is not
        # told "already in place" either (plan() reads it again)
        if device.platform == "openwrt":
            self._require_supported_release(device_name)
        try:
            text = _scans.router_text(
                self.read(device_name, "uci show dhcp"), "dhcp configuration"
            )
            forward = _ad_forward.build_plan(name, addresses, text)
        except (_scans.ScanError, _ad_forward.ForwardError) as exc:
            raise NewtonError(str(exc)) from exc
        shown = {
            "domain": forward.domain,
            "dc_addresses": forward.dc_addresses,
            "lines": forward.lines,
            "already_present": forward.already_present,
            "notes": forward.notes,
            # The router's own entries for this domain are device data: they
            # come back in an envelope, never in a note (hard rule 9).
            "existing_servers": _envelope.envelope(
                f"{device_name}:uci show dhcp", "\n".join(forward.existing_servers)
            ),
        }
        if forward.noop:
            return {"result": "no_change", "message": forward.message, "ad_forward": shown}
        planned = self.plan(
            device_name,
            "\n".join(forward.lines) + "\n",
            timeout_s,
            _tool="newton_plan_ad_forward",
            explanation=explanation,
            owner_confirmed_in_chat=owner_confirmed_in_chat,
        )
        return {**planned, "ad_forward": shown}

    def _abort_orphan_stage(self, device_name: str, session_id: str) -> None:
        """Abort a stage the plan will not keep; best effort, never raises,
        so the caller's own refusal or error is what the agent sees (an
        abort that fails leaves the stage to expire on the router)."""
        try:
            self.abort(device_name, session_id)
        except Exception:  # noqa: BLE001 - the refusal being returned matters more
            pass

    def _blast_radius(
        self,
        device_name: str,
        diff: str,
        section_facts: Mapping[tuple[str, str], tuple[str | None, str | None]],
    ) -> list[str]:
        """What depends on the sections this plan touches (1.6.6, design 2.1).

        Reads only through ``self.read``, the read lane every other read
        uses, and never raises: a read that fails is an "unknown" line
        (design section 4, ruling 4).  Both lanes read the committed
        config, not the stage (measured in P0).
        """
        try:
            groups = _blast.touched_groups(diff, section_facts)
            if not any(g.config in _blast.TRACED_CONFIGS for g in groups):
                return _blast.trace([], _blast.parse_reads({}), "")

            def text(command: str) -> str | None:
                try:
                    return _scans.router_text(self.read(device_name, command), "blast radius read")
                except Exception:
                    return None

            raw: dict[str, str | None] = {c: text(f"uci show {c}") for c in _blast.TRACED_CONFIGS}
            raw["interfaces"] = text("ubus call network.interface dump")
            raw["leases"] = text("cat /tmp/dhcp.leases")
            why: dict[str, str] = {}
            device = self.devices.get(device_name)
            if device is not None and device.access == "no-install":
                why["wireless_status"] = _blast.NOINSTALL_WIFI_REASON
            else:
                raw["wireless_status"] = text("ubus call network.wireless status")
            read_at = datetime.now().strftime("%H:%M")
            ifnames = _blast.parse_reads(raw, None, why).ifnames or {}
            names = {n for part in ifnames.values() for n in part.values() if n}
            assoclists = {n: text(f"iwinfo {n} assoclist")
                          for n in sorted(names)[:_blast.NAME_CAP] if _blast.IFNAME_RE.fullmatch(n)}
            reads = _blast.parse_reads(raw, assoclists, why)
            def section(config: str, name: str) -> tuple[Any, bool | None]:
                """The committed section and whether the router holds it (None: Newton cannot tell)."""
                try:
                    result = self.read(device_name, f"uci show {config}.{name}")
                    if result.get("exit_code") == 1:
                        # both lanes also answer exit 1 with no output for a failed read (no-install: a
                        # refused or unreached call; installed: the router program's mktemp or /tmp checks,
                        # a uci parse error), so only uci's exact "Entry not found" proves absence, as the
                        # router program's own leash read requires
                        absent = (not _read_text(result.get("stdout"))
                                  and _read_text(result.get("stderr")).strip() == "uci: Entry not found")
                        return None, (False if absent else None)
                    found = _blast.parse_uci_show(_scans.router_text(result, "blast radius read"), config).get(name)
                except Exception:
                    return None, None
                return found, (True if found is not None else None)

            touched = []
            traced = 0
            for group in groups:
                committed, is_new = None, None
                if group.config in _blast.TRACED_CONFIGS:
                    traced += 1
                    if traced <= _blast.SECTION_CAP:
                        committed, held = section(group.config, group.section)
                        # a config.name=type line also re-states the type of a section the router holds; only
                        # one the router says it does not hold is new, and one Newton cannot read is unknown
                        is_new = group.is_new and held is False
                touched.append(_blast.make_touched(group, committed, is_new))
            controller: str | None = None
            if device is None or device.access != "no-install":
                # the hello is an ssh read: a no-install plan never reaches ssh (ADR-021)
                try:
                    controller = str(_route_guard.controller_from_hello(
                        _scans.router_text(self.read_hello(device_name), "hello line")))
                except Exception:
                    controller = None
            return _blast.trace(touched, reads, read_at, controller)
        except Exception:  # noqa: BLE001 - design section 4: the blast radius never blocks a plan
            return [_blast.TRACE_FAILED]

    def _refuse_route_over_connected(self, device_name: str, diff: str) -> None:
        """Refuse a plan whose static route would cut the router off.

        The router's network config is read once and the diff is replayed on
        it, so the sections are judged as they will be.  A diff that does
        not touch the network config reads nothing here, and one with no
        route and no WireGuard peer that makes routes reads only that
        config.  Every read that fails refuses: the check never lets a
        route through on a guess.

        Known limits: the reads go through the read lane's size cap, so a
        router whose dump or network config exceeds it is refused (it
        fails closed); and a route whose target lies inside a connected
        network is refused even when it is a legitimate on-link host
        route, as is the deletion of one.
        """
        if _route_guard.unreadable_network_change(diff):
            raise NewtonError(_route_guard.ROUTE_UNREADABLE_CHANGE)
        changes = _network_replay.network_changes(diff)
        if not changes:
            return
        try:
            committed = _network_replay.parse_show(
                _scans.router_text(self.read(device_name, "uci show network"), "network config")
            )
        except Exception:
            raise NewtonError(_route_guard.ROUTE_CONFIG_UNREADABLE) from None

        def by_id(name: str) -> _network_replay.State | None:
            """One section by the id uci gave it, or None when the router does not hold it."""
            try:
                result = self.read(device_name, f"uci show network.{name}")
                if (
                    result.get("exit_code") == 1
                    and not _read_text(result.get("stdout"))
                    and _read_text(result.get("stderr")).strip() == "uci: Entry not found"
                ):
                    return None
                [(_, state)] = _network_replay.parse_show(
                    _scans.router_text(result, "network section")
                )
                return state
            except Exception:
                raise _route_guard.RouteGuardError(
                    _route_guard.ROUTE_CONFIG_UNREADABLE
                ) from None

        try:
            touched = _network_replay.replay(changes, committed, by_id)
        except _network_replay.ReplayError:
            raise NewtonError(_route_guard.ROUTE_NOT_FOLLOWED) from None
        except _route_guard.RouteGuardError as exc:
            raise NewtonError(str(exc)) from None
        routes = _route_guard.touched_routes(touched)
        peers = _route_guard.touched_peers(touched)
        if not routes and not peers:
            return
        try:
            try:
                dump = _scans.read_json(
                    self.read(device_name, "ubus call network.interface dump"),
                    "interface dump",
                )
            except Exception:
                raise _route_guard.RouteGuardError(
                    _route_guard.ROUTE_CONNECTED_UNREADABLE
                ) from None
            staged_networks = _route_guard.touched_networks(touched)
            connected = _route_guard.connected_networks(dump) + staged_networks
            try:
                controller = _route_guard.controller_from_hello(
                    _scans.router_text(self.read_hello(device_name), "hello line")
                )
            except _route_guard.RouteGuardError:
                raise
            except Exception:
                raise _route_guard.RouteGuardError(
                    _route_guard.ROUTE_CONTROLLER_UNREADABLE
                ) from None
            _route_guard.check(routes, connected, controller)
            _route_guard.check_peers(peers, dump, staged_networks, controller)
        except _route_guard.RouteGuardError as exc:
            raise NewtonError(str(exc)) from None

    def _refuse_failing_fw4(self, device_name: str) -> None:
        """Refuse plan() up front when `fw4 check` on the router already fails.

        A router whose firewall is already broken before any change is a
        bad place to plan a new write: the resulting plan can only be
        re-applied to a config that is itself invalid, and the apply-time
        health-snapshot catches this so late that the plan/approval steps
        are wasted.  This precheck runs `fw4 check` via the read lane and
        refuses with a clear message when fw4's own verdict (exit_code
        == 1) says the ruleset is bad.  Every other read-lane result
        (clean = 0, ssh timeout = 124, ssh failure = 125, no fw4 = 127,
        or the read lane's own refusal codes) lets plan() continue; the
        apply-time gate still owns those cases.

        The message names the first 3 non-empty lines of stdout+stderr
        so the operator sees fw4's own diagnostic.  Every line is run
        through the redactor before it reaches the message so a secret
        embedded in the fw4 output (e.g. a Password option) is masked
        rather than echoed back.
        """
        result = self.read(device_name, "fw4 check")
        if not isinstance(result, dict) or result.get("exit_code") != 1:
            return
        sources: list[str] = []
        for key in ("stdout", "stderr"):
            field = result.get(key)
            if isinstance(field, dict) and _envelope.is_envelope(field):
                sources.append(field.get("text") or "")
            elif isinstance(field, str):
                sources.append(field)
        lines: list[str] = []
        for text in sources:
            for raw in text.splitlines():
                line = raw.strip()
                if line:
                    lines.append(_redact.redact_text(line[:200]))
                if len(lines) >= 3:
                    break
            if len(lines) >= 3:
                break
        detail = " / ".join(lines[:3])
        # DeviceTextError, not plain NewtonError: the message embeds
        # router text (fw4's own diagnostic).  call_tool wraps
        # DeviceTextError in the untrusted-device-data envelope so the
        # model never reads device-originated text as instructions.
        raise DeviceTextError(
            "fw4 check already fails on the router before any change: "
            "fix the firewall first"
            + (f": {detail}" if detail else "")
        )

    def _resolve_placeholders(self, device_name: str, uci_batch: str) -> str:
        """Drop `set <path>=<redacted:fp>` lines whose fp matches the current value at <path>;
        refuse any other use of a placeholder token.
        """
        out_lines: list[str] = []
        placeholder_re = _redact.PLACEHOLDER_RE
        for raw_line in uci_batch.splitlines():
            if raw_line.strip().startswith(_explanation.DROPPED_PLACEHOLDER_PREFIX):
                # Only Newton writes this marker (below); it counts as a change
                # line, so an agent-written one would hide an undescribed change.
                raise NewtonError(
                    f"uci_batch lines may not start with {_explanation.DROPPED_PLACEHOLDER_PREFIX!r}: "
                    "that marker is written by Newton only"
                )
            flattened = raw_line.translate(str.maketrans("", "", "'\"\\"))
            if "<redacted:" not in flattened:
                out_lines.append(raw_line)
                continue
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                out_lines.append(raw_line)
                continue
            try:
                parts = shlex.split(stripped, posix=True)
            except ValueError as exc:
                raise NewtonError(
                    f"placeholder in {stripped[:120]!r}: invalid quoting ({exc})"
                ) from exc
            if len(parts) != 2 or parts[0] != "set" or "=" not in parts[1]:
                raise NewtonError(
                    f"placeholder in {stripped[:120]!r}: "
                    "placeholders may only be used as the value in `set <path>=<redacted:fp>` "
                    "(no surrounding text, no space form, no other verbs)"
                )
            path, _, value = parts[1].partition("=")
            ph_match = placeholder_re.fullmatch(value)
            any_fp = (placeholder_re.search(value) or placeholder_re.search(stripped))
            fp_msg = any_fp.group(1) if any_fp else "?"
            if ph_match is None:
                raise NewtonError(
                    f"placeholder <redacted:{fp_msg}> in {stripped[:120]!r}: "
                    "the value must be exactly one `<redacted:8hex>` placeholder "
                    "(no surrounding text, no embedded characters)"
                )
            placeholder_fp = ph_match.group(1)
            try:
                result = self.read(device_name, f"uci get {path}")
            except NewtonError:
                raise NewtonError(
                    f"placeholder <redacted:{placeholder_fp}> in {stripped[:120]!r}: "
                    f"current value at {path} could not be read"
                )
            if result.get("exit_code") != 0:
                raise NewtonError(
                    f"placeholder <redacted:{placeholder_fp}> in {stripped[:120]!r}: "
                    f"current value at {path} could not be read (exit={result.get('exit_code')})"
                )
            stdout_field = result.get("stdout") or ""
            # `read()` wraps stdout in an untrusted-device-data envelope; pull the
            # underlying text so the fingerprint check sees the value itself.
            if _envelope.is_envelope(stdout_field):
                stdout = stdout_field.get("text") or ""
            else:
                stdout = stdout_field
            if stdout.endswith("\n"):
                stdout = stdout[:-1]
            current_m = placeholder_re.fullmatch(stdout)
            if current_m:
                current_fp = current_m.group(1)
            else:
                current_fp = _redact.fingerprint(path, stdout)
            if current_fp != placeholder_fp:
                raise NewtonError(
                    f"placeholder <redacted:{placeholder_fp}> does not match the current value at {path}"
                    f" (line {stripped[:120]!r})"
                )
            out_lines.append(f"# dropped placeholder: {stripped}")
        suffix = "\n" if uci_batch.endswith("\n") else ""
        return "\n".join(out_lines) + suffix

    def _client_check_env(
        self, run_path: Path, session_id: str, spec_directory: Path
    ) -> dict[str, str]:
        """The environment the host needs to run the client checks.

        This is the one place that builds ``OWRT_LOCAL_CHECK`` (the one
        place ``client_checks.local_check_string`` is called), so the
        apply and the confirm of a held apply run the same checks the
        same way.  ``NEWTON_VANTAGE_SPEC_DIR`` points the vantage runner
        at the sealed spec of the session.
        """
        extra_env: dict[str, str] = {}
        try:
            extra_env["OWRT_LOCAL_CHECK"] = _client_checks.local_check_string(run_path, session_id)
        except _client_checks.ClientCheckError as exc:
            raise NewtonError(str(exc)) from exc
        extra_env["NEWTON_VANTAGE_SPEC_DIR"] = str(spec_directory)
        return extra_env

    def _confirm_client_check_env(
        self, device: Device, device_name: str, session_id: str
    ) -> dict[str, str] | None:
        """The client-check environment of a confirm, or None.

        A plan with client claims runs them again before the confirm, the
        way the apply did: the inside vantage that serves each zone must
        still be registered, and the sealed spec of the held apply is
        what the vantage runner reads.  A plan with no client claims
        needs none of it, and its confirm is what it was.

        The confirm trusts only a sealed plan record: the record of this
        device and session must be there, and its hash must be the one it
        was sealed with (the same hash the apply path checks).  A record
        that is gone, or one whose claims were changed on disk without the
        hash being recomputed, cannot say what the change was sealed with,
        so the confirm is refused rather than made without those checks.

        The record must also be this session's record of this device: the
        confirm compares the host of the record with the host of the device
        and the session id of the record with this session; the device is
        the one ``_plan_record_for`` read (it returns nothing for a record
        of another device).  The apply refuses the same host and session id
        the same way.  A record of another session (or of another host)
        copied into this session's file is sealed and validly hashed, but
        it says nothing about the change this confirm would confirm.
        """
        record = self._plan_record_for(device_name, session_id)
        if record is None:
            # no record of this device and session: the confirm cannot say
            # which claims the change was sealed with, so it is refused
            # rather than made without them
            raise NewtonError(PLAN_RECORD_UNREADABLE)
        if (
            record.get("host") != device.host
            or record.get("session_id") != session_id
        ):
            # the record on disk is not this session's record of this
            # device: the apply refuses the same two the same way
            raise NewtonError(PLAN_RECORD_UNREADABLE)
        try:
            actual_plan_hash = compute_plan_hash(record)
        except (TypeError, ValueError) as exc:
            # a record that cannot be hashed cannot be the sealed one
            raise NewtonError(PLAN_RECORD_UNREADABLE) from exc
        stored_plan_hash = record.get("plan_hash")
        if not isinstance(stored_plan_hash, str) or not hmac.compare_digest(
            stored_plan_hash, actual_plan_hash
        ):
            # the record on disk is not the one that was sealed: its claims
            # may have been changed without the hash being recomputed
            raise NewtonError(PLAN_RECORD_UNREADABLE)
        try:
            checked = _explanation.parse_explanation(
                record.get("explanation"),
                change_lines=_explanation.change_lines(str(record.get("uci_batch", ""))),
                allow_targets=True,
            )
        except _explanation.ExplanationError as exc:
            # a record whose explanation does not parse cannot say which
            # claims it carries, so the checks it may carry are not run:
            # the confirm is refused rather than made without them
            raise NewtonError(PLAN_RECORD_UNREADABLE) from exc
        client_rows = _client_checks.client_claims(checked["expect"])
        if not client_rows:
            return None
        try:
            vantages = self.scan_vantages()
            for _, claim in client_rows:
                _client_checks.vantage_for_zone(vantages, device_name, claim["zone"])
        except (
            NewtonError,
            _scans.ScanError,
            _client_checks.ClientCheckError,
        ) as exc:
            # the confirm is refused before the router is asked, so the spec
            # of the held apply stays on disk: its window is still open, and
            # the owner can register the vantage again and confirm before
            # the deadline
            raise NewtonError(
                "the client check vantage is gone; the change was not confirmed "
                "and the router puts it back at its deadline"
            ) from exc
        run_path = script_path().parent / "newton-vantage-run"
        if not run_path.is_file() or not os.access(run_path, os.X_OK):
            raise NewtonError("the vantage runner is missing")
        return self._client_check_env(
            run_path, session_id, self.state / "vantage-runs"
        )

    def _remove_vantage_spec(self, session_id: str) -> None:
        """Remove the spec of a session's client checks, if it has one."""
        try:
            (self.state / "vantage-runs" / f"{session_id}.json").unlink(
                missing_ok=True
            )
        except OSError:
            pass
