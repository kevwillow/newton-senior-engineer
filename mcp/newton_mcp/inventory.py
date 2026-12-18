"""The device model and the inventory loader of the MCP server.

Moved verbatim from server.py (refactor PR 1); server.py re-exports every
name here, so ``server.<name>`` and ``from .server import <name>`` keep
working.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from . import credential_file as _credential_file
from . import inventory_file as _inventory_file
from .ad.setupgen import DOMAIN_RE as AD_DNS_DOMAIN_RE
from .adapters import registry
from .adapters.openwrt_rpcd import is_valid_pin as _is_valid_pin
from .adapters.ssh_cli import HOST_RE, PROXY_COMMAND_RE, user_grammar

# HOST_RE in words, for the inventory refusals.
HOST_RULE = (
    "a hostname or IP address of letters, digits, '.', ':' and '-', starting with a "
    "letter or digit, at most 253 characters; no URL scheme (https://), path, spaces "
    "or user@ (the login goes in user)"
)
# The only device names that may be looked up or logged.
DEVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
# The objectGUID of the domain head, as the inventory of a write entry
# holds it (SPEC-1.4, the maq plan).
AD_GUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
# setup's inventory rules (scripts/newton-router-setup load_inventory).
INVENTORY_PATH_RE = re.compile(r"[A-Za-z0-9_./-]+")
INVENTORY_ZONE_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
# the probe rules of probes.py (a host starts with a letter or digit, and a
# probe field is at most 128 bytes) bound both: no-install routers run them
# as probes
CHECK_PING_RE = re.compile(r"[0-9A-Fa-f][0-9A-Fa-f.:]{1,44}")
CHECK_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,99}")
# The owner's console note: 1 to 200 printable ASCII characters (0x20 to
# 0x7E) without the double quote and the backslash (the setup writes the
# value inside double quotes).  A leading or trailing space is refused
# separately, by the loader.
CONSOLE_NOTE_RE = re.compile(r"[ -!#-\[\]-~]{1,200}")


class NewtonError(Exception):
    """A client-safe operational or validation error."""


class DeviceTextError(NewtonError):
    """A NewtonError whose message embeds router output.

    Raised by ``backup()`` and ``plan()`` only when the underlying subprocess
    produced text we could not parse — the message comes from the device and
    must reach the model inside an ``untrusted-device-data`` envelope.  Plain
    NewtonErrors stay bare strings because they are server-side messages
    (validation, "unknown device", "timeout_s must be an integer...").
    """


# SW2 (design Item 2): a record without the integer window fields the v2
# token binds, or with fields that disagree with its own created_at /
# expires_at, is an old newton-approve record or an edited one.  One
# message for both, raised before the expiry test so the operator is told
# to approve again rather than that the approval expired.
OLD_APPROVAL_MSG = "approval was made by an older newton-approve or edited; approve the plan again"


@dataclass(frozen=True)
class ApprovalGrant:
    """What consume_approval hands back: the token and the window it was
    minted over (UNIX seconds), both passed to the wrapper for ``apply``."""

    token: str
    not_before: int
    not_after: int


@dataclass(frozen=True)
class Device:
    name: str
    platform: str
    host: str
    user: str
    auth: str = "key"
    port: int = 22
    password_file: Path | None = None
    proxy_command: str | None = None          # e.g. "ssh -i ~/.ssh/key -o BatchMode=yes -W %h:%p root@jump"
    profile: str = "prod"                     # "lab" | "prod"; missing in the inventory means "prod" (fail safe)
    mgmt_interface: str = "lan"               # leash: changes to network.<mgmt_interface> are CRITICAL
    mgmt_zone: str = "lan"                    # leash: changes to the firewall zone named <mgmt_zone> are CRITICAL
    key_file: Path | None = None              # key-mode ssh identity (0600, owned by the server user)
    known_hosts: Path | None = None           # ssh known-hosts file, pinned in both auth modes (syntax-checked only)
    wan_zones: tuple[str, ...] = ("wan",)     # the device's WAN zones (policy/leash facts)
    check_ping: str = "1.1.1.1"               # the after-change check pings this address
    check_name: str = "openwrt.org"           # and resolves this name through the router
    experimental_readonly: bool = False
    vendor_write: bool = False                # a non-OpenWrt device may write
    lab: bool = False
    # An AD write entry (SPEC-1.4) names its domain with ``ad_domain``:
    # the device that stands for the domain.  ``ad_domain_guid`` is the
    # objectGUID of the domain head, which the maq plan needs, and
    # ``ad_dns_domain`` is the DNS name of the domain, which the setup
    # prints in the entry.
    ad_domain: str | None = None
    ad_domain_guid: str | None = None
    ad_dns_domain: str | None = None
    # The objectGUIDs of the OUs this write entry delegated (1.6.2).  Only
    # an ``ou`` param of an AD recipe is checked against them, and the
    # setup prints them in the inventory entry of the controller.
    delegated_ous: tuple[str, ...] = ()
    # (ADR-021 point 1) the access mode of an OpenWrt device.
    # "installed" is today's mode (Newton's program on the router) and
    # the default, so an inventory without the field keeps working
    # unchanged.  "no-install" is the router's own web API; Newton
    # cannot manage such a device yet in this version, so every tool
    # refuses it at the one choke point (NewtonService.device).
    access: str = "installed"
    rpcd_password_file: Path | None = None    # no-install: the rpcd user's password file
    https_spki: str | None = None             # no-install: the pinned SPKI (base64 sha256)
    https_host: str | None = None             # no-install: the host of the web API (default: host)
    https_port: int = 443                     # no-install: the HTTPS port of the web API
    # (ADR-021 point 1) the answer of the installed-mode offer.  It
    # is set only on a no-install device and holds one value, "declined"
    # (the owner said no).  None means the owner was never asked.
    installed_offer: str | None = None
    # owner-written note, never set by a tool
    console: str | None = None

    @property
    def destination(self) -> str:
        return f"{self.user}@{self.host}"


def state_dir() -> Path:
    return Path(os.environ.get("NEWTON_STATE_DIR", "~/.local/state/newton")).expanduser()


ONELINE_LIMIT = 240


def oneline(value: str, limit: int = ONELINE_LIMIT) -> str:
    """Make any text safe as one audit/log field.

    Every control character (C0, DEL, U+0085, U+2028, U+2029) becomes a
    space, so caller or device text can never start a new log line, and
    the field is capped at `limit` characters.
    """
    if not isinstance(value, str):
        value = str(value)
    cleaned = "".join(
        " " if (ord(ch) < 0x20 or ord(ch) == 0x7F or ch in "\u0085\u2028\u2029") else ch
        for ch in value
    )
    return cleaned[:limit]


SCRIPT_PATH_SETTINGS = frozenset({"OWRT_AUDIT_LOG", "OWRT_BACKUP_DIR", "OWRT_SRC_ROOT"})


def script_path() -> Path:
    root = os.environ.get("NEWTON_HOME")
    path = Path(root).expanduser() / "scripts/owrt-change.sh" if root else Path(__file__).resolve().parents[2] / "scripts/owrt-change.sh"
    if not path.is_file():
        raise NewtonError(f"OpenWrt change script not found: {path}")
    return path


def _expanded(text: str | Path) -> Path:
    """``Path(text).expanduser()``; an unknown ``~user`` is a refusal, not a RuntimeError."""
    try:
        return Path(text).expanduser()
    except RuntimeError:
        raise NewtonError(f"cannot expand the home directory in: {text}") from None


def _expanded_field(name: str, field: str, text: str) -> Path:
    """A path field of a device with ``~`` expanded; a bad ``~user`` names the device."""
    try:
        return Path(text).expanduser()
    except RuntimeError:
        raise NewtonError(f"device {name}: {field} names a home directory that does not exist") from None


def inventory_file_path() -> Path:
    """The inventory file the server reads (NEWTON_INVENTORY, else the default)."""
    return _expanded(os.environ.get("NEWTON_INVENTORY", "~/.config/newton/devices.toml"))


def load_inventory(path: Path | None = None) -> dict[str, Device]:
    """Load the devices of the inventory.

    ``path`` is the inventory to read.  ``None`` (the default) keeps the
    behaviour of always: the inventory of ``NEWTON_INVENTORY``, or
    ``~/.config/newton/devices.toml``.  A caller that holds an
    inventory of its own (the doctor reads the one it checks) passes it
    here, so the loader judges that file and not another one.
    """
    if path is None:
        path = inventory_file_path()
    else:
        path = _expanded(path)
    try:
        path.lstat()
    except (OSError, ValueError):
        raise NewtonError(f"inventory file not found: {path}")
    message = _inventory_file.check(path)
    if message is not None:
        raise NewtonError(message)
    try:
        import tomllib
        data = tomllib.loads(path.read_text())
        entries = data.get("devices", {})
        if not isinstance(entries, dict):
            raise ValueError("[devices] must be a table")
    except (OSError, ValueError, RecursionError, tomllib.TOMLDecodeError) as exc:
        raise NewtonError(f"invalid inventory: {exc}") from exc
    devices: dict[str, Device] = {}
    for name, raw in entries.items():
        if not isinstance(name, str) or not DEVICE_NAME_RE.fullmatch(name):
            raise NewtonError(
                f"invalid device name in inventory: {oneline(str(name))}: a device "
                "name is lowercase letters, digits and hyphens, starts with a letter "
                "and has at most 32 characters; Newton loads no device until that "
                "entry is fixed or removed"
            )
        if not isinstance(raw, dict):
            raise NewtonError(f"invalid device entry: {oneline(name)}")
        platform = raw.get("platform")
        if not isinstance(platform, str) or platform not in registry.PLATFORMS:
            raise NewtonError(
                f"device {name}: unsupported platform {oneline(str(platform))!r}; "
                f"supported: {', '.join(sorted(registry.PLATFORMS))}"
            )
        host, user = raw.get("host"), raw.get("user")
        if not isinstance(host, str) or not host or not isinstance(user, str) or not user:
            raise NewtonError(f"device {name}: host and user are required")
        # the host and the user are pasted into the ssh argv as
        # ``<user>@<host>``, so they must match the same grammar the getter
        # lane uses; a user of ``-oProxyCommand=...`` would otherwise make
        # ssh read the destination as an option.
        if HOST_RE.fullmatch(host) is None:
            raise NewtonError(f"device {name}: host fails the hostname grammar: {HOST_RULE}")
        if user_grammar(platform).fullmatch(user) is None:
            raise NewtonError(f"device {name}: user fails the username grammar")
        auth = raw.get("auth", "key")
        if auth not in {"key", "password"}:
            raise NewtonError(f"device {name}: auth must be 'key' or 'password'")
        port = raw.get("port", 22)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise NewtonError(f"device {name}: port must be 1..65535")
        password_file: Path | None = None
        if auth == "password":
            password = raw.get("password_file")
            if not isinstance(password, str) or not password:
                raise NewtonError(f"device {name}: password_file is required for password auth")
            password_file = _expanded_field(name, "password_file", password)
            # the password file is a credential.  The rule is the
            # key_file rule: lstat (a symlink is not followed), a regular
            # file, mode 0600 and owned by the user running the MCP server.
            problem = _credential_file.check(password_file)
            if problem is not None:
                raise NewtonError(f"device {name}: {problem}")
        proxy = raw.get("proxy_command")
        if proxy is not None:
            if not isinstance(proxy, str) or "%h" not in proxy or "\n" in proxy:
                raise NewtonError(f"device {name}: proxy_command must be a single-line string containing %h")
            if PROXY_COMMAND_RE.fullmatch(proxy) is None:
                raise NewtonError(f"device {name}: proxy_command contains characters outside [A-Za-z0-9 _./:@%~=,+-]")
        profile = raw.get("profile", "prod")
        if not isinstance(profile, str) or profile not in {"lab", "prod"}:
            raise NewtonError(f"device {name}: profile must be 'lab' or 'prod'")
        mgmt_interface = raw.get("mgmt_interface", "lan")
        mgmt_zone = raw.get("mgmt_zone", "lan")
        for label, value in (("mgmt_interface", mgmt_interface), ("mgmt_zone", mgmt_zone)):
            if not isinstance(value, str) or not INVENTORY_ZONE_RE.fullmatch(value):
                raise NewtonError(f"device {name}: {label} must be 1 to 32 characters of [A-Za-z0-9_-]")
        wan_raw = raw.get("wan_zones", ["wan"])
        if not isinstance(wan_raw, list) or not 1 <= len(wan_raw) <= 4:
            raise NewtonError(f"device {name}: wan_zones must be a list of 1 to 4 zone names")
        for zone in wan_raw:
            if not isinstance(zone, str) or not INVENTORY_ZONE_RE.fullmatch(zone):
                raise NewtonError(f"device {name}: each wan zone must be 1 to 32 characters of [A-Za-z0-9_-]")
        wan_zones = tuple(wan_raw)
        # the after-change check targets: the router program's own rule
        # (check_targets_value of newton-router)
        check_ping = raw.get("check_ping", "1.1.1.1")
        if (not isinstance(check_ping, str) or not CHECK_PING_RE.fullmatch(check_ping)
                or not ("." in check_ping or ":" in check_ping)):
            raise NewtonError(f"device {name}: check_ping must be an IPv4 or IPv6 address")
        check_name = raw.get("check_name", "openwrt.org")
        if not isinstance(check_name, str) or not CHECK_NAME_RE.fullmatch(check_name):
            raise NewtonError(f"device {name}: check_name must be a host name")

        def inventory_path(field: str) -> Path | None:
            """setup's rule: an optional path string of [A-Za-z0-9_./-] (or empty = absent)."""
            value = raw.get(field, "")
            if value is None or value == "":
                return None
            if not isinstance(value, str) or not INVENTORY_PATH_RE.fullmatch(value):
                raise NewtonError(f"device {name}: {field} must be a path of [A-Za-z0-9_./-] or empty")
            return Path(value)

        key_file = inventory_path("key_file")
        if key_file is not None:
            try:
                key_stat = key_file.lstat()
            except OSError:
                raise NewtonError(
                    f"device {name}: key_file must be an existing regular file (not a symlink) "
                    "owned by the server user with mode 0600"
                ) from None
            if stat.S_ISLNK(key_stat.st_mode) or not stat.S_ISREG(key_stat.st_mode):
                raise NewtonError(f"device {name}: key_file must be a regular file, not a symlink")
            if stat.S_IMODE(key_stat.st_mode) != 0o600:
                raise NewtonError(f"device {name}: key_file must have mode 0600")
            if key_stat.st_uid != os.geteuid():
                raise NewtonError(f"device {name}: key_file must be owned by the user running the MCP server")
        known_hosts = inventory_path("known_hosts")
        experimental_readonly = False
        vendor_write = False
        # an OpenWrt device may say ``lab = true``; that is one of the two
        # conditions of the approval carve-out (approval_gate).  The shared
        # inventory contract still lets OpenWrt ignore a malformed ``lab``
        # (inventory_cases.json), so anything but the boolean true reads as
        # False, which is the fail-safe side (the device then needs approval).
        lab = raw.get("lab") is True if platform == "openwrt" else False
        if platform != "openwrt":
            # A non-OpenWrt device is either read-only (experimental_readonly)
            # or a vendor write device (vendor_write).  The two flags are
            # mutually exclusive: one says the device may only be read, the
            # other says it may be changed.
            vendor_write_raw = raw.get("vendor_write", False)
            if not isinstance(vendor_write_raw, bool):
                raise NewtonError(f"device {name}: vendor_write must be true or false")
            wants_write = vendor_write_raw is True
            wants_readonly = raw.get("experimental_readonly") is True
            if wants_write and wants_readonly:
                raise NewtonError(
                    f"device {name}: vendor_write and experimental_readonly are "
                    "mutually exclusive"
                )
            if wants_write and platform not in registry.VENDOR_WRITE_PLATFORMS:
                raise NewtonError(
                    f"device {name}: vendor_write is not available yet for "
                    f"platform {platform}"
                )
            if (
                not wants_write
                and not wants_readonly
                and platform not in registry.AD_PLATFORMS
                and platform not in registry.AD_WRITE_PLATFORMS
            ):
                raise NewtonError(
                    f"device {name}: platform {platform} is experimental and "
                    "read-only; set experimental_readonly = true, or set "
                    "vendor_write = true for vendor writes (VyOS, RouterOS "
                    "and Junos only in this release)"
                )
            if known_hosts is None:
                raise NewtonError(
                    f"device {name}: known_hosts is required for platform "
                    f"{platform} and must be an existing regular file"
                )
            try:
                known_hosts_stat = known_hosts.lstat()
            except OSError:
                raise NewtonError(
                    f"device {name}: known_hosts is required for platform "
                    f"{platform} and must be an existing regular file"
                ) from None
            if stat.S_ISLNK(known_hosts_stat.st_mode) or not stat.S_ISREG(known_hosts_stat.st_mode):
                raise NewtonError(
                    f"device {name}: known_hosts is required for platform "
                    f"{platform} and must be an existing regular file"
                )
            lab = raw.get("lab", False)
            if not isinstance(lab, bool):
                raise NewtonError(f"device {name}: lab must be true or false")
            if platform == "vyos" and not lab:
                raise NewtonError(
                    f"device {name}: vyos devices are lab-only in this release; "
                    "set lab = true"
                )
            if wants_write and not lab:
                # A write on a platform whose revert is disruptive stays in
                # the lab until the operator says otherwise.
                raise NewtonError(
                    f"device {name}: {platform} devices are lab-only in this "
                    "release; set lab = true"
                )
            if wants_write:
                # A vendor write runs as a non-interactive session with the
                # inventory key: no password prompt may reach the device.
                if auth != "key":
                    raise NewtonError(
                        f"device {name}: vendor_write requires auth = 'key'"
                    )
                if key_file is None:
                    raise NewtonError(
                        f"device {name}: vendor_write requires key_file"
                    )
            experimental_readonly = (
                wants_readonly or platform in registry.AD_PLATFORMS
            )
            vendor_write = wants_write
            if platform in registry.AD_WRITE_PLATFORMS:
                # An AD write entry writes by its platform: the helper runs
                # as a forced command and the undo is armed on the DC.
                # It is never a read-only device and it never carries the
                # vendor write flag.
                if wants_write or wants_readonly:
                    raise NewtonError(
                        f"device {name}: an AD write device writes by its "
                        "platform; do not set vendor_write or "
                        "experimental_readonly"
                    )
                if auth != "key":
                    raise NewtonError(
                        f"device {name}: an AD write device requires auth = 'key'"
                    )
                if key_file is None:
                    raise NewtonError(
                        f"device {name}: an AD write device requires key_file"
                    )
        # (SPEC-1.4 section 7) the write entries name their domain.
        ad_domain: str | None = None
        ad_domain_guid: str | None = None
        ad_dns_domain: str | None = None
        if platform in registry.AD_WRITE_PLATFORMS:
            raw_domain = raw.get("ad_domain")
            if not isinstance(raw_domain, str) or not DEVICE_NAME_RE.fullmatch(raw_domain):
                raise NewtonError(
                    f"device {name}: ad_domain is required for an AD write device"
                )
            ad_domain = raw_domain
            raw_guid = raw.get("ad_domain_guid")
            if raw_guid is not None:
                if not isinstance(raw_guid, str) or AD_GUID_RE.fullmatch(raw_guid) is None:
                    raise NewtonError(
                        f"device {name}: ad_domain_guid must be a guid"
                    )
                ad_domain_guid = raw_guid
            raw_dns = raw.get("domain")
            if raw_dns is None:
                # The DNS name of the domain is what tells the entries of
                # two domains apart, and the setup prints it: an entry
                # without it is refused.
                raise NewtonError(
                    f"device {name}: domain (the DNS name of the AD domain, "
                    "which the setup prints) is required for an AD write device"
                )
            if (
                not isinstance(raw_dns, str)
                or AD_DNS_DOMAIN_RE.fullmatch(raw_dns) is None
            ):
                raise NewtonError(
                    f"device {name}: domain must be the DNS name of the "
                    "AD domain"
                )
            ad_dns_domain = raw_dns
        # (1.6.2) the delegated OUs of a write entry.  The setup prints
        # the objectGUID of every delegated location in the entry, and
        # only an ``ou`` param of a recipe is checked against them.
        delegated_ous: tuple[str, ...] = ()
        if platform in registry.AD_WRITE_PLATFORMS:
            raw_ous = raw.get("delegated_ous")
            if raw_ous is not None:
                if (
                    not isinstance(raw_ous, list)
                    or not 1 <= len(raw_ous) <= 32
                    or not all(
                        isinstance(guid, str)
                        and AD_GUID_RE.fullmatch(guid.lower()) is not None
                        for guid in raw_ous
                    )
                ):
                    raise NewtonError(
                        f"device {name}: delegated_ous must be a list of guids"
                    )
                delegated_ous = tuple(guid.lower() for guid in raw_ous)
        elif "delegated_ous" in raw:
            raise NewtonError(
                f"device {name}: delegated_ous is only for AD write devices"
            )
        elif "ad_domain" in raw or "ad_domain_guid" in raw:
            raise NewtonError(
                f"device {name}: ad_domain is only for AD write devices"
            )
        # (ADR-021 point 1) the access mode.  Only an OpenWrt
        # device has one, and only a no-install device needs the rpcd
        # credentials and the pinned certificate.
        if "access" in raw and platform != "openwrt":
            raise NewtonError(
                f"device {name}: access is only for OpenWrt devices"
            )
        access = raw.get("access", "installed")
        if access not in ("installed", "no-install"):
            raise NewtonError(
                f"device {name}: access must be 'installed' or 'no-install'"
            )
        # (ADR-021 point 1) the answer of the installed-mode offer.
        # The field belongs to a no-install device and holds one value,
        # "declined".  Anything else is refused the way a bad access is
        # refused: it is the owner's own answer and nothing else may
        # stand in its place.
        installed_offer = raw.get("installed_offer")
        if installed_offer is not None:
            if not isinstance(installed_offer, str) or installed_offer != "declined":
                raise NewtonError("device %s: installed_offer must be 'declined'" % name)
            if access != "no-install":
                raise NewtonError(
                    "device %s: installed_offer is only for a no-install device" % name
                )
        rpcd_password_file: Path | None = None
        https_spki: str | None = None
        https_host: str | None = None
        https_port = 443
        if access == "no-install":
            rpcd_password = raw.get("rpcd_password_file")
            if not isinstance(rpcd_password, str) or not rpcd_password:
                raise NewtonError(
                    f"device {name}: rpcd_password_file is required for "
                    "no-install access"
                )
            rpcd_password_file = _expanded_field(name, "rpcd_password_file", rpcd_password)
            problem = _credential_file.check(
                rpcd_password_file, what="rpcd_password_file"
            )
            if problem is not None:
                raise NewtonError(f"device {name}: {problem}")
            pin = raw.get("https_spki")
            if not _is_valid_pin(pin):
                raise NewtonError(
                    f"device {name}: https_spki is required for no-install "
                    "access and must be the base64 sha256 of the "
                    "certificate's SPKI (44 characters)"
                )
            https_spki = pin
            https_host = raw.get("https_host", host)
            if not isinstance(https_host, str) or HOST_RE.fullmatch(https_host) is None:
                raise NewtonError(
                    f"device {name}: https_host fails the hostname grammar: {HOST_RULE}"
                )
            https_port = raw.get("https_port", 443)
            if (
                isinstance(https_port, bool)
                or not isinstance(https_port, int)
                or not 1 <= https_port <= 65535
            ):
                raise NewtonError(f"device {name}: https_port must be 1..65535")
        # The owner's own note about this router's console.  It is read
        # and kept as written; nothing else in Newton writes it.
        console = raw.get("console")
        if console is not None:
            if (
                not isinstance(console, str)
                or CONSOLE_NOTE_RE.fullmatch(console) is None
                or console != console.strip(" ")
            ):
                raise NewtonError(
                    f"device {name}: console must be 1 to 200 printable ASCII "
                    "characters, with no quote or backslash, and no leading or "
                    "trailing space"
                )
        devices[name] = Device(
            name, platform, host, user, auth, port, password_file,
            os.path.expanduser(proxy) if proxy else None,
            profile, mgmt_interface, mgmt_zone,
            key_file=key_file, known_hosts=known_hosts, wan_zones=wan_zones,
            check_ping=check_ping, check_name=check_name,
            experimental_readonly=experimental_readonly,
            vendor_write=vendor_write, lab=lab,
            ad_domain=ad_domain, ad_domain_guid=ad_domain_guid,
            ad_dns_domain=ad_dns_domain,
            delegated_ous=delegated_ous,
            access=access, rpcd_password_file=rpcd_password_file,
            https_spki=https_spki, https_host=https_host,
            https_port=https_port,
            installed_offer=installed_offer,
            console=console,
        )
    # (SPEC-1.4 section 7) the write entries of one domain name the
    # device that stands for it, and that device names itself.
    for name, device in devices.items():
        if device.platform not in registry.AD_WRITE_PLATFORMS:
            continue
        domain = devices.get(device.ad_domain or "")
        if domain is None or domain.platform not in registry.AD_WRITE_PLATFORMS:
            raise NewtonError(
                f"device {name}: ad_domain must name an AD write device"
            )
        if domain.ad_domain != domain.name:
            raise NewtonError(
                f"device {name}: ad_domain must name the device of the domain"
            )
        # The DNS name of the entry is the DNS name of the domain it
        # belongs to: an entry that carries the name of another domain
        # may not join this one, or a controller of that other domain
        # would answer for it.
        if (
            device.ad_dns_domain
            and domain.ad_dns_domain
            and device.ad_dns_domain.lower() != domain.ad_dns_domain.lower()
        ):
            raise NewtonError(
                f"device {name}: domain {device.ad_dns_domain} is not the "
                f"domain of {domain.name} ({domain.ad_dns_domain})"
            )
        # The guid of the entry is the guid of the head of the domain it
        # names: every DC of a domain prints the objectGUID of that
        # head, and it is the same on every DC of the domain.  An entry
        # that carries the guid of another domain would answer for a
        # domain it does not belong to.
        if (
            device.ad_domain_guid
            and domain.ad_domain_guid
            and device.ad_domain_guid != domain.ad_domain_guid
        ):
            raise NewtonError(
                f"device {name}: ad_domain_guid {device.ad_domain_guid} is "
                f"not the guid of the domain of {domain.name} "
                f"({domain.ad_domain_guid})"
            )
    # (SPEC-1.4 section 1) ``device`` names the domain and every DC of
    # the domain holds the same approval key, so one domain has ONE
    # device that stands for it.  The setup of every other DC names the
    # domain device with --domain-device; a second DC that names itself
    # is a second device standing for the same domain, and every write
    # of that domain would depend on which one answered.  The DNS name
    # of the domain is what tells the two entries apart from two honest
    # one-DC domains.  A DNS name is not case sensitive, so the name is
    # folded before it is looked up.
    standing: dict[str, list[str]] = {}
    for name, device in devices.items():
        if device.platform not in registry.AD_WRITE_PLATFORMS:
            continue
        if device.ad_domain != name or not device.ad_dns_domain:
            continue
        key = device.ad_dns_domain.lower()
        others = standing.setdefault(key, [])
        for other in others:
            # Two one-DC domains of different forests may answer to the
            # same DNS name.  Every DC of a domain prints the
            # objectGUID of the head of that domain, so two entries
            # with different guids are two domains and the inventory
            # loads; two entries with the same guid are two devices of
            # one domain, and the second one is refused.
            other_device = devices[other]
            if (
                other_device.ad_domain_guid
                and device.ad_domain_guid
                and other_device.ad_domain_guid != device.ad_domain_guid
            ):
                continue
            message = (
                f"devices {other} and {name}: two AD write devices stand "
                f"for the domain {device.ad_dns_domain}; run the setup of "
                f"{name} with --domain-device naming {other}"
            )
            if not (other_device.ad_domain_guid and device.ad_domain_guid):
                # Without the guid of the head of the domain the two
                # entries may be two honest one-DC domains of two
                # forests: the owner tells them apart with the guid
                # their setups printed.
                message += (
                    "; if they are two domains, give both entries the "
                    "ad_domain_guid their setups printed"
                )
            raise NewtonError(message)
        others.append(name)
    return devices
