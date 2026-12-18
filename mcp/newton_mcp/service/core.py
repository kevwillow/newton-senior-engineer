"""NewtonService's devices and reads: device lookup, the script runner, the device list and the read lane.

Moved from server.py unchanged (the function-local `from . import noinstall_read` gains a dot, so it
still names newton_mcp.openwrt.noinstall_read from service/); NewtonService inherits these methods.
NO_INSTALL_TOOLS, NO_INSTALL_REVERT and PROG move with them; server.py re-exports each.
__init__, get_state, _field_receipt and list_getters stay in server.py: they use the process-wide
runner state and the load_inventory seam that tests patch there.
"""

from __future__ import annotations

import os
import shlex
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .. import elicit_approval
from .. import envelope as _envelope
from .. import scans as _scans
from .. import ssh_path as _ssh_path
from ..openwrt import tiers as _tiers
from ..adapters import registry
from ..audit_log import write_audit
from ..grant_hold import _live_grant_summary
from ..inventory import (
    SCRIPT_PATH_SETTINGS,
    Device,
    NewtonError,
    inventory_file_path,
    oneline,
    script_path,
)
from ..read_check import scrub_read_text, validate_read
from .texts import SCRIPT_TIMEOUT_S, _timeout_text

# The tools that answer for a no-install device (ADR-021 point 1).  The read
# asks the router's own web API, so it needs nothing installed.
# the plan goes there too (it decides between an auto plan and an
# owner script), and the apply, the status and the abort answer for a
# plan of that device.  The listing of the devices answers too, and the
# end of an easy grant (a grant covers no-install plans).  Every other
# tool is refused at the choke point.
#
# This is the ONE set: the refusal at the choke point and the tool list
# a no-install device advertises are both taken from it, so the listing
# can never promise a tool the refusal would stop.
NO_INSTALL_TOOLS = frozenset(
    {
        "newton_list_devices",
        "newton_read",
        "newton_plan_change",
        "newton_plan_ad_forward",
        "newton_apply_change",
        "newton_change_status",
        "newton_abort_change",
        # a grant covers no-install plans too, so the owner can end it here
        "newton_grant_off",
        # the recipe tools: the listing is a read of the recipes dir (the
        # host's own files), and the plan of a recipe on a router Newton
        # cannot install on is planned by the no-install flow (an auto plan
        # or an owner script), as any other change is.
        "newton_list_recipes",
        "newton_plan_recipe",
    }
)

# The way back for a no-install device, in plain words: OpenWrt's own
# undo timer (the rpcd one), not Newton's guard.  It lives in the
# router's RAM, so a reboot inside the window keeps the change.
NO_INSTALL_REVERT = "openwrt-rpcd-timer"

# The remote router program (design 3.8/7.2): every read the MCP sends is
# `/usr/libexec/newton/newton-router read <tokens>`.
PROG = "/usr/libexec/newton/newton-router"


def _kill_group(process: subprocess.Popen[str]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return


class CoreMixin:
    def scan_vantages(self) -> dict[str, _scans.Vantage]:
        """Load scan-only inventory lazily so unrelated tools keep their seams."""
        try:
            return _scans.load_vantages()
        except _scans.ScanError as exc:
            raise NewtonError(str(exc)) from exc

    def device(
        self, name: str, allow_noinstall: bool = False, tool: str = "this tool"
    ) -> Device:
        """Resolve a device, refusing a no-install one unless asked.

        (ADR-021 point 1) a no-install device is refused here, at
        the one place every tool goes through.  Only the read may pass
        it, and only because the no-install read asks the router's own
        web API instead of ssh.
        """
        if name not in self.devices:
            known = ", ".join(sorted(self.devices)) or "none"
            raise NewtonError(
                f"unknown device: {oneline(name)}: not in the inventory "
                f"{inventory_file_path()} (known: {known}); the owner adds a "
                f"[devices.{oneline(name)}] table to it"
            )
        device = self.devices[name]
        if device.access == "no-install" and not allow_noinstall:
            raise NewtonError(
                f"{tool} is not available for device {oneline(name)}: it uses "
                "no-install access, where Newton reads, plans, applies, shows the "
                "status of and aborts a change, and ends an easy grant. If this tool is needed, the owner "
                "can switch the router to the installed mode: "
                f"{elicit_approval.approve._launcher('newton-router-setup')} "
                f"{oneline(name)} uninstall, then install"
            )
        return device

    def device_for(self, tool: str, name: str) -> Device:
        """Resolve a device only when the tool is in its platform capabilities.

        A no-install device is refused for every tool but the ones the
        no-install set names (NO_INSTALL_TOOLS): the same set the
        listing advertises, so the two can never disagree.
        """
        device = self.device(name, allow_noinstall=(tool in NO_INSTALL_TOOLS), tool=tool)
        try:
            caps = registry.capabilities(device.platform)
        except registry.UnknownPlatform as exc:
            raise NewtonError(
                f"device {oneline(name)}: unsupported platform {oneline(device.platform)!r}"
            ) from exc
        if tool not in caps.tools:
            raise NewtonError(
                f"{tool} is not available for platform {device.platform}"
            )
        if (
            device.platform != "openwrt"
            and tool in registry.VENDOR_WRITE_TOOL_NAMES
            and not device.vendor_write
        ):
            # The platform may write, this device may not: only a device
            # with vendor_write = true in the inventory may be changed.
            raise NewtonError(
                f"device {oneline(name)} is read-only; vendor_write is not enabled"
            )
        return device

    def audit(self, tool: str, device: str, result: str) -> None:
        write_audit(tool, device, result)

    def script_env(self, device: Device) -> dict[str, str]:
        # The script reads its lane, door and target from OWRT_* variables:
        # none may come from whatever shell started this server, or an
        # inherited password file would put a key device on the password
        # lane.  Only the path settings that name where it keeps its log,
        # backups and sources pass through.
        env = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith("OWRT_") or name in SCRIPT_PATH_SETTINGS
        }
        env["OWRT_OPERATOR"] = "mcp"
        if device.auth == "password" and device.password_file:
            env["OWRT_SSH_PASSWORD_FILE"] = str(device.password_file)
        env["OWRT_SSH_PORT"] = str(device.port)
        if device.proxy_command:
            env["OWRT_SSH_PROXY"] = device.proxy_command
        env["OWRT_EXPECT_DEVICE"] = device.name
        env["OWRT_EXPECT_PROFILE"] = device.profile
        if device.key_file:
            env["OWRT_SSH_KEY"] = str(device.key_file)
        if device.known_hosts:
            env["OWRT_KNOWN_HOSTS"] = str(device.known_hosts)
        return env

    def run_script(
        self,
        device: Device,
        *args: str,
        timeout: int = SCRIPT_TIMEOUT_S,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        # every run has a time limit: a router that holds the
        # connection open and never answers must not hold the call forever
        if device.platform != "openwrt":
            raise NewtonError(
                f"OpenWrt change script is not available for platform {device.platform}"
            )
        env = self.script_env(device)
        if extra_env:
            env.update(extra_env)
        argv = [str(script_path()), *args]
        # The script runs in its own process group, so the time limit can
        # end everything it started: subprocess.run would kill only the
        # script and leave its ssh child talking to the router.
        with subprocess.Popen(
            argv,
            text=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        ) as process:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired as expired:
                _kill_group(process)
                stdout, stderr = process.communicate()
                raise subprocess.TimeoutExpired(
                    argv, timeout, output=stdout, stderr=stderr
                ) from expired
            except BaseException:
                _kill_group(process)
                raise
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)

    def device_capabilities(self, device: Device) -> registry.Capabilities:
        """The capabilities of one device, by its access mode.

        A no-install device has nothing of Newton on the router: no
        guard, no installed-only tool.  Its way back is OpenWrt's own
        undo timer (NO_INSTALL_REVERT), and its tools are the ones the
        no-install set names (NO_INSTALL_TOOLS).  An installed device
        keeps the platform's capabilities exactly as they were.
        """
        caps = registry.capabilities(device.platform)
        if device.access != "no-install":
            return caps
        return registry.Capabilities(
            caps.tier, caps.writes, NO_INSTALL_REVERT, NO_INSTALL_TOOLS
        )

    def list_devices(self) -> dict[str, Any]:
        devices: list[dict[str, Any]] = []
        for device in self.devices.values():
            caps = self.device_capabilities(device)
            devices.append(
                {
                    "name": device.name,
                    "platform": device.platform,
                    "host": device.host,
                    "user": device.user,
                    # A no-install router logs in over its web API with the
                    # rpcd password; device.auth is only its unused ssh setting.
                    "auth": (
                        "web-password" if device.access == "no-install" else device.auth
                    ),
                    "profile": device.profile,
                    "tier": caps.tier,
                    "capabilities": {
                        "writes": caps.writes,
                        "native_revert": caps.native_revert,
                        "tools": sorted(caps.tools),
                    },
                    # A non-OpenWrt device says whether IT may write; the
                    # OpenWrt entry keeps exactly the keys it had.  An AD
                    # write entry writes by its platform.
                    **(
                        {
                            "writes": device.vendor_write
                            or device.platform in registry.AD_WRITE_PLATFORMS
                        }
                        if device.platform != "openwrt"
                        else {}
                    ),
                    # A no-install device says so; an installed one keeps
                    # exactly the keys it had (installed is the default).
                    **(
                        {"access": device.access}
                        if device.access != "installed"
                        else {}
                    ),
                    # the answer of the installed-mode offer.  A
                    # no-install device that was asked carries it; one
                    # that was never asked does not (the agent may then
                    # ask the owner once).
                    **(
                        {"installed_offer": device.installed_offer}
                        if device.access == "no-install" and device.installed_offer
                        else {}
                    ),
                    "easy_grant": _live_grant_summary(device.name),
                }
            )
        return {"devices": devices}

    def list_tiers(self) -> dict[str, Any]:
        note = (
            "A tier is a hardening level, not a device profile; a tier is "
            "applied batch by batch in order. Each batch is its own plan / "
            "approval / apply / confirm cycle, so a failed batch rolls back "
            "only itself while earlier batches stay applied. Controls listed "
            "in `skipped` are lab-bound (name a lab-only interface, zone or "
            "address) or conditional (need a package the router does not "
            "have) and are never planned. A tier is written for a router "
            "that has not had a lower tier applied: stepping up (for example "
            "standard to lockdown) does not delete options the lower tier "
            "set, such as dropbear Interface; delete those first. "
            "Resolve the placeholder values "
            "with the existing read tool (e.g. `uci get`) before calling "
            "`newton_plan_tier`."
        )
        return {
            "result": "ok",
            "tiers": _tiers.list_tiers(),
            "note": note,
        }

    def _scrub_read(
        self, tokens: list[str], out_raw: str, err_raw: str, *, redact: bool = True
    ) -> tuple[str, str, bool]:
        """Apply bare-value protection and redaction before either truncation."""
        return scrub_read_text(tokens, out_raw, err_raw, redact=redact)

    def read(self, device_name: str, command: str) -> dict[str, Any]:
        device = self.device_for("newton_read", device_name)
        tokens = validate_read(command)
        if device.access == "no-install":
            # a no-install router is read over its own web API, and
            # only over it: nothing on this path reaches ssh.
            from ..openwrt import noinstall_read as _noinstall_read

            return _noinstall_read.read_noinstall(
                device, command, _noinstall_read.default_client_factory
            )
        return self._ssh_read(
            device, ["read", *tokens], f"{device_name}:{command}", tokens
        )

    def read_hello(self, device_name: str) -> dict[str, Any]:
        """The router program's hello line (its version among other facts).

        The hello verb is not one of the read verbs the model may call.
        The Wi-Fi scan needs the program version before it spends the
        owner's consent, so the hello line has its own path.
        """
        device = self.device_for("newton_read", device_name)
        nonce = os.urandom(8).hex()
        argv = ["hello", nonce]
        # The hello is a fixed line of Newton's own program that holds no
        # secret (approval-key says present or missing), and only Newton's
        # parsers read it.  The secret redactor reads approval-key as a
        # secret option and drops the rest of the line, from= with it, so
        # the hello is sanitised but not redacted.
        return self._ssh_read(device, argv, f"{device_name}:hello", argv, redact=False)

    def _ssh_read(
        self,
        device: Device,
        remote_argv: list[str],
        source: str,
        scrub_tokens: list[str],
        *,
        redact: bool = True,
    ) -> dict[str, Any]:
        """Run one router-program command over SSH; the output is enveloped."""
        try:
            ssh_binary = _ssh_path.resolve_ssh()
        except _ssh_path.SshNotFound as exc:
            raise NewtonError(str(exc)) from exc
        args = [ssh_binary, *_ssh_path.SSH_HARDENING, "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=8", "-p", str(device.port)]
        if device.proxy_command:
            args += ["-o", f"ProxyCommand={device.proxy_command}"]
        # The host key is pinned in both auth modes.
        if device.known_hosts:
            args += ["-o", "StrictHostKeyChecking=yes",
                     "-o", f"UserKnownHostsFile={device.known_hosts}"]
        env = os.environ.copy()
        # A password or a key file never needs the operator's agent; with
        # no key file the agent may hold the only key, so it stays.
        if device.auth == "password" or device.key_file:
            env.pop("SSH_AUTH_SOCK", None)
        askpass: str | None = None
        if device.auth == "password":
            with tempfile.NamedTemporaryFile("w", prefix="newton-askpass-", delete=False) as f:
                askpass = f.name
                f.write("#!/bin/sh\ncat -- " + shlex.quote(str(device.password_file)) + "\n")
            os.chmod(askpass, 0o700)
            env.update({"SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "x"})
            args += ["-o", "BatchMode=no", "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "NumberOfPasswordPrompts=1"]
        else:
            args += ["-o", "BatchMode=yes"]
            if device.key_file:
                args += ["-i", str(device.key_file), "-o", "IdentitiesOnly=yes"]
        # design 7.2: key mode sends the tokens unquoted (the router refuses
        # quotes and every token is inside its request charset); password
        # mode goes through root's shell, which must not glob `[0]`.
        if device.auth == "password":
            remote = shlex.join([PROG, *remote_argv])
        else:
            remote = " ".join([PROG, *remote_argv])
        try:
            # the ``--`` ends ssh's option list, so the destination
            # can never be read as an option.
            cp = subprocess.run(args + ["--", device.destination, remote], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=30, env=env, check=False)
        except subprocess.TimeoutExpired as exc:
            out_raw = _timeout_text(exc.stdout)
            err_raw = _timeout_text(exc.stderr)
            out_text, err_text, truncated = self._scrub_read(scrub_tokens, out_raw, err_raw, redact=redact)
            err_msg = err_text or "read command timed out"
            return {
                "exit_code": 124,
                "stdout": _envelope.envelope(source, out_text),
                "stderr": _envelope.envelope(source, err_msg),
                "truncated": truncated,
            }
        finally:
            if askpass:
                try:
                    Path(askpass).unlink()
                except OSError:
                    pass
        out, err, truncated = self._scrub_read(scrub_tokens, cp.stdout or "", cp.stderr or "", redact=redact)
        return {
            "exit_code": cp.returncode,
            "stdout": _envelope.envelope(source, out),
            "stderr": _envelope.envelope(source, err),
            "truncated": truncated,
        }
