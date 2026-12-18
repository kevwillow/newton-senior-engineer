"""NewtonService's audit and scan tools: the guided audit, scan plans and runs, the Wi-Fi scan.

Moved from server.py unchanged (the four function-local `from . import guided` imports gain a dot, so
they still name newton_mcp.guided from service/); NewtonService inherits these methods.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from typing import Any

from .. import envelope as _envelope
from .. import scans as _scans
from ..openwrt import wifiscan as _wifiscan
from ..audit_log import write_audit
from ..inventory import DeviceTextError, NewtonError, oneline
from .texts import _timeout_text


# The total characters of device text one guided audit returns,
# its reads' stdout and stderr together; the AD audit has its own budget.
# Each read is capped at FIELD_CAP per field, but fourteen of them were not.
GUIDED_AUDIT_BUDGET_CHARS = 60_000

GUIDED_AUDIT_TRUNCATED_NOTE = (
    "the audit's output passed its budget: the reads in state truncated are left out; "
    "read each of them with newton_read"
)


class ScansMixin:
    def guided_audit(self, device_name: str) -> dict[str, Any]:
        """Run the fixed guided audit through the existing read path."""
        from .. import guided as _guided

        # Resolve the device before attempting any item.  In particular, an
        # unknown device stays the ordinary call_tool NewtonError and cannot
        # be mistaken for fourteen independent read failures.
        device = self.device_for("newton_guided_audit", device_name)
        if device.platform != "openwrt":
            raise NewtonError(
                f"newton_guided_audit on platform {device.platform} "
                "needs audit getters, which are not built yet"
            )

        items: list[dict[str, Any]] = []
        budget_left = GUIDED_AUDIT_BUDGET_CHARS
        truncated = False
        # command -> (id of the first item that named it, that read)
        first_reads: dict[str, tuple[str, dict[str, Any]]] = {}
        # the commands whose read failed, each once, in audit order
        not_checked: list[str] = []
        package_command = "apk list -I miniupnpd-nftables"
        package_name = "miniupnpd-nftables"

        for audit_item in _guided.AUDIT_ITEMS:
            item: dict[str, Any] = {
                "id": audit_item["id"],
                "title": audit_item["title"],
                "reads": [],
            }
            if audit_item["id"] == "services":
                item["gap"] = "no closed running/enabled-service read"

            for command in audit_item["commands"]:
                source = f"{device_name}:{command}"
                if command in first_reads:
                    # Named by an earlier item: read once, charged to the
                    # budget once; this item points at that item's read.
                    first_id, first_read = first_reads[command]
                    item["reads"].append({
                        "command": command,
                        "state": first_read["state"],
                        "exit_code": first_read["exit_code"],
                        "output": _envelope.envelope(source, ""),
                        "stderr": "",
                        "same_as": first_id,
                    })
                    continue
                try:
                    read_result = self.read(device_name, command)
                    exit_code = read_result["exit_code"]
                    output = read_result["stdout"]
                    stderr: Any = read_result["stderr"]
                    output_text = output["text"]
                    if exit_code != 0:
                        state = "failed"
                    elif output_text:
                        state = "ok"
                    else:
                        state = "empty"
                except DeviceTextError as exc:
                    exit_code = 1
                    state = "failed"
                    output = _envelope.envelope(source, "")
                    stderr = _envelope.envelope(source, str(exc))
                    output_text = ""
                except NewtonError as exc:
                    exit_code = 1
                    state = "failed"
                    output = _envelope.envelope(source, "")
                    stderr = str(exc)
                    output_text = ""

                size = len(output["text"]) + len(
                    stderr["text"] if isinstance(stderr, dict) else stderr
                )
                if size <= budget_left:
                    budget_left -= size
                    item["reads"].append({
                        "command": command,
                        "state": state,
                        "exit_code": exit_code,
                        "output": output,
                        "stderr": stderr,
                    })
                else:
                    # past the budget: listed, its text left out
                    truncated = True
                    item["reads"].append({
                        "command": command,
                        "state": "truncated",
                        "exit_code": exit_code,
                        "output": _envelope.envelope(source, ""),
                        "stderr": "",
                    })

                first_reads[command] = (audit_item["id"], item["reads"][-1])
                if state == "failed":
                    not_checked.append(command)

                if command == package_command and state != "failed":
                    installed = any(
                        line.startswith(package_name)
                        for line in output_text.splitlines()
                    )
                    item["package_state"] = (
                        "installed" if installed else "not-installed"
                    )

            ssh_read = item["reads"][-1] if audit_item["id"] == "ssh" else None
            if (
                ssh_read is not None
                and ssh_read["state"] == "ok"
                and "same_as" not in ssh_read
            ):
                # the item's one read, as it was given (not cut by the
                # budget, not a same_as stub); None (no verdict) gives no
                # warning
                if _guided.root_password_over_ssh(ssh_read["output"]["text"]) is True:
                    item["warning"] = _guided.ROOT_PASSWORD_SSH_WARNING

            items.append(item)

        if not not_checked:
            result = "ok"
        elif len(not_checked) == len(first_reads):
            result = "failed"
        else:
            result = "partial"
        return {
            "result": result,
            "device": device_name,
            "items": items,
            "not_checked": not_checked,
            "truncated": truncated,
            "truncated_note": GUIDED_AUDIT_TRUNCATED_NOTE if truncated else None,
        }

    def plan_scan(
        self,
        device_name: str,
        kind: Any,
        profile: Any,
        interface: Any,
    ) -> dict[str, Any]:
        """Derive and persist one scan request; never start a scan."""
        device = self.device_for("newton_plan_scan", device_name)
        if device.platform != "openwrt":
            raise NewtonError("scans are available only for OpenWrt devices")
        try:
            kind, profile, supplied_interface = _scans.validate_plan_inputs(
                kind, profile, interface
            )
            if kind == _scans.WIFI_KIND:
                # The Wi-Fi survey runs on the router's own radio over
                # the normal read lane.  There is no vantage and no IP
                # target; the radio has to exist in the router's own
                # wireless configuration.
                assert supplied_interface is not None
                radio = supplied_interface
                wireless = _scans.router_text(
                    self.read(device_name, "uci show wireless"),
                    "wireless configuration",
                )
                if not _wifiscan.has_radio(wireless, radio):
                    raise _scans.ScanError(
                        f"the router has no radio named {radio}"
                    )
                record = _scans.make_request(
                    device=device_name,
                    kind=kind,
                    profile=profile,
                    interface=radio,
                    target=_scans.WIFI_TARGET,
                    vantage=_scans.WIFI_VANTAGE,
                )
            else:
                vantage = _scans.choose_vantage(self.scan_vantages(), device_name, kind)
                dump = _scans.read_json(
                    self.read(device_name, "ubus call network.interface dump"),
                    "interface dump",
                )
                if kind == "inside":
                    assert supplied_interface is not None
                    if supplied_interface not in _scans.interface_names(dump):
                        raise _scans.ScanError("inside interface does not exist on the router")
                    firewall = _scans.read_text(
                        self.read(device_name, "uci show firewall"), "firewall zones"
                    )
                    if supplied_interface in _scans.wan_networks(
                        firewall, device.wan_zones
                    ):
                        raise _scans.ScanError("inside interface belongs to a WAN zone")
                    scan_interface = supplied_interface
                else:
                    scan_interface = _scans.default_route_interface(dump)
                status = _scans.read_json(
                    self.read(
                        device_name,
                        f"ubus call network.interface.{scan_interface} status",
                    ),
                    "interface status",
                )
                address, network = _scans.address_and_network(status)
                if kind == "inside" and network.prefixlen < 24:
                    raise _scans.ScanError("inside subnet is wider than /24")
                target = (
                    str(network)
                    if kind == "inside" and profile == "quick"
                    else str(address)
                )
                # the target came from the router's interface report; a
                # compromised router can steer the scan at any address or /24
                # it likes, so re-check the kind-specific policy here too.
                # ``scans._validate_target`` raises ``ScanError`` for any
                # target that is not allowed; this is the plan-time half of
                # the same check ``scans._validate_request_fields`` runs on
                # load.
                parsed_target = (
                    _scans.ipaddress.ip_network(target, strict=False)
                    if "/" in target
                    else _scans.ipaddress.ip_address(target)
                )
                _scans._validate_target(kind, parsed_target)
                record = _scans.make_request(
                    device=device_name,
                    kind=kind,
                    profile=profile,
                    interface=scan_interface,
                    target=target,
                    vantage=vantage.name,
                )
            _scans.save_request(self.state, record)
        except _scans.ScanError as exc:
            raise NewtonError(str(exc)) from exc
        return {
            "result": "planned",
            "id": record["id"],
            "device": record["device"],
            "kind": record["kind"],
            "profile": record["profile"],
            "interface": record["interface"],
            "target": record["target"],
            "vantage": record["vantage"],
            "duration_cap_s": record["duration_cap_s"],
            "kept": record["kept"],
        }

    def run_scan(self, device_name: str, request_id: Any) -> dict[str, Any]:
        """Consume consent before executing one registered-vantage scan."""
        device = self.device_for("newton_run_scan", device_name)
        if device.platform != "openwrt":
            raise NewtonError("scans are available only for OpenWrt devices")
        if not isinstance(request_id, str):
            raise NewtonError("scan request id must be 32 lowercase hexadecimal characters")
        try:
            request = _scans.load_request(self.state, request_id)
            if request["device"] != device_name:
                raise _scans.ScanError("scan request is for a different device")
            if request["kind"] == _scans.WIFI_KIND:
                # The Wi-Fi survey has no vantage; it runs on the
                # router's own radio over the normal read lane.
                vantage = None
            else:
                vantage = self.scan_vantages().get(str(request["vantage"]))
                if (
                    vantage is None
                    or vantage.role != request["kind"]
                    or device_name not in vantage.devices
                ):
                    raise _scans.ScanError(
                        "scan request vantage no longer matches the inventory; plan it again"
                    )
            if request["kind"] == _scans.WIFI_KIND:
                # The version preflight runs BEFORE the consent is
                # consumed, so an unupgraded router costs the owner no
                # approval.
                self._wifi_version_preflight(device_name)
            consent = _scans.consume_consent(self.state, request, device_name)
        except _scans.ScanError as exc:
            raise NewtonError(str(exc)) from exc

        if request["kind"] == _scans.WIFI_KIND:
            return self._run_wifi_scan(device_name, request, consent)

        command = [
            "scan",
            str(request["profile"]),
            str(request["kind"]),
            str(request["target"]),
        ]
        started = datetime.now(timezone.utc)
        completed: subprocess.CompletedProcess[str] | None = None
        stdout_text = ""
        try:
            completed = _scans.run_vantage(vantage, command)
            stdout_text = completed.stdout or ""
        except subprocess.TimeoutExpired as exc:
            stdout_text = _timeout_text(exc.stdout)
        except _scans.ScanError as exc:
            # run_vantage refuses before it starts ssh (no ssh client, a bad
            # internal command): the vantage was never reached (S2)
            stopped = datetime.now(timezone.utc)
            self._scan_audit(request, consent, started, stopped, 0, 0, "runner-error")
            _scans.restore_consent(self.state, request_id)
            raise NewtonError(str(exc)) from None
        except OSError:
            stopped = datetime.now(timezone.utc)
            self._scan_audit(request, consent, started, stopped, 0, 0, "runner-error")
            # the ssh never started (subprocess raises OSError when it cannot
            # exec; stdin is /dev/null, so no pipe write fails later), so
            # the vantage was never reached and the consent goes back (S2)
            _scans.restore_consent(self.state, request_id)
            raise NewtonError("scan vantage could not be started") from None
        stopped = datetime.now(timezone.utc)
        timed_out_addresses = _scans.parse_timed_out(stdout_text)
        # a host whose open-port list is longer than the line cap cannot
        # be parsed; it must not read as a host with nothing open
        too_long = _scans.oversized_hosts(stdout_text)
        hosts = _scans.parse_grepable(stdout_text)
        port_count = sum(len(host["ports"]) for host in hosts)
        # the result carries at most MAX_SCAN_PORTS ports; the counts
        # above stay whole and the result says when it was cut
        kept_hosts, truncated = _scans.cap_ports(hosts)
        findings = _scans.findings_for(str(request["kind"]), kept_hosts)
        bounds: dict[str, Any] = {
            "truncated": truncated,
            "returned_port_count": len(findings),
        }
        cut_note = (
            f"the result keeps the first {_scans.MAX_SCAN_PORTS} of {port_count} "
            "open ports, in address and port order; host_count and port_count are "
            "the full counts"
        )
        rc = completed.returncode if completed is not None else -1
        unfinished = (
            completed is None
            or rc != 0
            or timed_out_addresses
            or not _scans.scan_complete(stdout_text)
        )
        incomplete = unfinished or too_long
        scan_name = f"nmap_{request['kind']}"
        if incomplete:
            notes: list[str] = []
            if unfinished:
                notes.append("scan did not finish; results are partial")
            if too_long:
                notes.append(
                    "the open-port lists of the hosts in too_long were too long to "
                    "read, so those hosts are missing from the findings and the "
                    "results are partial"
                )
            if truncated:
                notes.append(cut_note)
            note = "; ".join(notes)
            self._scan_audit(
                request,
                consent,
                started,
                stopped,
                len(hosts),
                port_count,
                "incomplete",
                timed_out=len(timed_out_addresses),
            )
            from .. import guided as _guided

            skeleton = _guided._empty_v1_report_skeleton("standard")
            return {
                "result": "incomplete",
                "request_id": request_id,
                "note": note,
                "timed_out": timed_out_addresses,
                "too_long": too_long,
                "findings": findings,
                "host_count": len(hosts),
                "port_count": port_count,
                **bounds,
                "report_update": {
                    "scans_run": skeleton["scans_run"],
                    "scans_not_run": skeleton["scans_not_run"],
                    "scans_incomplete": [scan_name],
                    "findings": skeleton["findings"],
                },
            }
        self._scan_audit(
            request,
            consent,
            started,
            stopped,
            len(hosts),
            port_count,
            "ok",
            timed_out=0,
        )
        from .. import guided as _guided

        report_update = _guided.with_scan_result(
            _guided._empty_v1_report_skeleton("standard"),
            str(request["kind"]),
            findings,
        )
        # the per-port detail (service names) is in the findings; the
        # envelope keeps the addresses and port numbers only
        summary = json.dumps(
            {
                "hosts": [
                    {
                        "address": host["address"],
                        "ports": [port["port"] for port in host["ports"]],
                    }
                    for host in kept_hosts
                ]
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        result: dict[str, Any] = {
            "result": "ok",
            "request_id": request_id,
            "scan": _envelope.envelope(f"{device_name}:scan:{request_id}", summary),
            "findings": findings,
            "host_count": len(hosts),
            "port_count": port_count,
            **bounds,
        }
        if truncated:
            result["note"] = cut_note
        return {
            **result,
            "report_update": {
                "scans_run": report_update["scans_run"],
                "scans_not_run": report_update["scans_not_run"],
                "scans_incomplete": [],
                "findings": report_update["findings"],
            },
        }

    def _router_program_version(
        self, device_name: str
    ) -> tuple[int, int, int] | None:
        """The router program's version, from its hello line, or None.

        None means the version could not be read or understood.  The Wi-Fi
        preflight then fails closed before consent is consumed.
        """
        try:
            result = self.read_hello(device_name)
        except NewtonError:
            return None
        try:
            text = _scans.router_text(result, "hello line")
        except _scans.ScanError:
            return None
        return _scans.parse_program_version(text)

    def _wifi_version_preflight(self, device_name: str) -> None:
        """Refuse the Wi-Fi scan unless the router program is new enough.

        The check runs before the owner's consent is consumed: an
        unreadable or unupgraded router must not burn the single-use
        approval.
        """
        version = self._router_program_version(device_name)
        if version is None:
            raise _scans.ScanError(_scans.WIFI_ERROR_VERSION_UNREADABLE)
        if version < _scans.WIFI_SCAN_MIN_VERSION:
            raise _scans.ScanError(
                _scans.WIFI_ERROR_TOO_OLD.format(device=device_name)
            )

    def _run_wifi_scan(
        self,
        device_name: str,
        request: dict[str, Any],
        consent: dict[str, Any],
    ) -> dict[str, Any]:
        """One Wi-Fi survey with the router's own radio.

        The router's own SSIDs, channel and BSSID are read again here, at
        run time: a request planned minutes ago may sit behind a changed
        configuration.  The scan output is parsed in memory and dropped
        again; what leaves is counts, and the look-alike names inside the
        untrusted envelope.
        """
        radio = str(request["interface"])
        started = datetime.now(timezone.utc)
        try:
            wireless = _scans.router_text(
                self.read(device_name, "uci show wireless"),
                "wireless configuration",
            )
            own_ssids = _wifiscan.own_ssids(wireless, radio)
            own_channel = _wifiscan.own_channel(wireless, radio)
            own_bssids = _wifiscan.own_bssids_from_uci(wireless, radio)
            ifnames = _wifiscan.up_ap_ifnames(wireless, radio)
            try:
                status = _scans.router_text(
                    self.read(device_name, "ubus call network.wireless status"),
                    "wireless status",
                )
            except (_scans.ScanError, NewtonError):
                status = ""
            for ifname in _wifiscan.up_ap_ifnames_from_status(status, radio):
                if ifname not in ifnames:
                    ifnames.append(ifname)
            for ifname in ifnames:
                if not _scans.INTERFACE_RE.fullmatch(ifname):
                    continue
                info = self.read(device_name, f"iwinfo {ifname} info")
                if info.get("exit_code") != 0:
                    continue
                own_bssids |= _wifiscan.bssids_from_iwinfo(
                    _scans.router_text(info, "wireless interface information")
                )
            scan_result = self.read(device_name, f"wifiscan {radio}")
            if scan_result.get("exit_code") != 0:
                raise _scans.ScanError(
                    _scans.wifi_scan_error(scan_result, device=device_name)
                )
            results = _scans.parse_wifi_results(
                _scans.router_text(scan_result, "Wi-Fi scan output")
            )
        except _scans.ScanError as exc:
            raise NewtonError(str(exc)) from exc
        stopped = datetime.now(timezone.utc)
        source = f"{device_name}:wifi-scan:{request['id']}"
        summary = _wifiscan.summarise(
            radio=radio,
            results=results,
            own_ssids=own_ssids,
            own_channel=own_channel,
            own_bssids=own_bssids,
            source=source,
        )
        findings = summary["findings"]
        self._scan_audit(
            request,
            consent,
            started,
            stopped,
            0,
            0,
            "ok",
            timed_out=0,
            networks=summary["networks"],
            channels=summary["channels"],
            findings=len(findings),
        )
        from .. import guided as _guided

        report_update = _guided.with_scan_result(
            _guided._empty_v1_report_skeleton("standard"),
            _scans.WIFI_KIND,
            findings,
        )
        payload = {
            key: value for key, value in summary.items() if key != "findings"
        }
        return {
            "result": "ok",
            "request_id": request["id"],
            "scan": _envelope.envelope(
                source, json.dumps(payload, ensure_ascii=False, sort_keys=True)
            ),
            "findings": findings,
            "network_count": summary["networks"],
            "channel_count": summary["channels"],
            "finding_count": len(findings),
            "report_update": {
                "scans_run": report_update["scans_run"],
                "scans_not_run": report_update["scans_not_run"],
                "scans_incomplete": [],
                "findings": report_update["findings"],
            },
        }

    def _scan_audit(
        self,
        request: dict[str, Any],
        consent: dict[str, Any],
        started: datetime,
        stopped: datetime,
        hosts: int,
        ports: int,
        result: str,
        timed_out: int = 0,
        *,
        networks: int | None = None,
        channels: int | None = None,
        findings: int | None = None,
    ) -> None:
        detail = (
            f"request_hash={request['request_hash']} start={started.isoformat()} "
            f"stop={stopped.isoformat()} hosts={hosts} ports={ports} "
            f"approver={oneline(str(consent.get('approved_by', '')))} "
            f"timed_out={timed_out} outcome={result}"
        )
        if networks is not None:
            # The Wi-Fi survey has no hosts and no ports: it records the
            # counts it has instead.  The nmap line above is unchanged.
            # The approver goes last, so a long one is cut rather than the
            # counts.
            detail = (
                f"request_hash={request['request_hash']} start={started.isoformat()} "
                f"stop={stopped.isoformat()} networks={networks} "
                f"channels={channels} findings={findings} outcome={result} "
                f"approver={oneline(str(consent.get('approved_by', '')))}"
            )
        write_audit("newton_run_scan", str(request["device"]), detail)
