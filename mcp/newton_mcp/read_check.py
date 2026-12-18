"""The read grammar of the MCP server: what newton_read accepts, and the
scrub every read's output goes through.

Moved verbatim from server.py (refactor PR 2); server.py re-exports every
name here, so ``server.<name>`` and ``from .server import <name>`` keep
working.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from . import envelope as _envelope
from . import redact as _redact
from .inventory import NewtonError, oneline

FORBIDDEN_READ = set(";&|`$<>(){}\\\n\r")
# A token the router's request filter (design 3.2) accepts unquoted.
READ_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/@+[\]-]+$")
IP_OPTIONS = {"-4", "-6", "-s", "-d"}
IP_OBJECTS = {"addr", "address", "route", "link", "neigh", "rule"}
IP_ACTIONS = {"show", "list"}
IP_DEV_OBJECTS = {"addr", "address", "route", "link", "neigh"}
IP_TABLE_OBJECTS = {"route", "rule"}
IP_READ_ERROR = ("read command is not allowed: ip (use full words: ip [-4|-6] [-s] [-d] "
                 "addr|route|link|neigh|rule [show|list] [dev X] [table T], or ip route get X)")
UBUS_CALLS = {
    ("system", "board"), ("system", "info"),
    ("network.interface", "dump"), ("network.device", "status"),
    ("network.wireless", "status"),
}
KNOWN_UCI_CONFIGS = frozenset({
    "network", "wireless", "dhcp", "firewall", "system", "dropbear",
    "uhttpd", "rpcd", "ubootenv", "ucitrack", "luci", "fstab", "qos",
    "sqm", "ddns", "acme", "adblock", "banip", "mwan3", "openvpn",
    "upnpd", "samba4", "nlbwmon", "statistics", "vnstat2",
    "https-dns-proxy", "travelmate", "unbound", "snmpd", "mosquitto",
    "tor", "dockerd", "attendedsysupgrade", "watchcat", "usteer",
    "newton_wanhealth",
})


# ---- the read grammar (design 3.8 and 3.3, mirrored table-driven) ----
# grammar.tsv holds only the subcommand rows, so the per-verb read forms
# and the argument classes live here as data and are pinned to the router
# program by the shared vectors in device/openwrt/newton-router/tests/read_cases.json.

# 3.3 argument classes (whole token), plus the small composed classes the
# 3.8 rows need (a flag bundle, a fixed word set, or CFG.SECTION[.OPTION]).
_ARG_CLASS_PATTERN = {
    "CFG": r"[a-z0-9_-]{1,32}",
    "SECTION": r"(?:[A-Za-z0-9_]{1,64}|@[A-Za-z0-9_-]{1,32}\[-?[0-9]{1,3}\])",
    "OPTION": r"[A-Za-z0-9_]{1,64}",
    "IFACE": r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}",
    "HOST": r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}",
    "OBJ": r"[a-z][a-z0-9_.-]{0,63}",
    "NFTFAM": r"(?:inet|ip|ip6|arp|bridge|netdev)",
    "NFTNAME": r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}",
    "APKNAME": r"[a-z0-9][a-z0-9_.+-]{0,63}",
    "LOGPAT": r"[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,63}",
    "LINES": r"[1-9][0-9]{0,4}",
    "COUNT": r"[1-5]",
    "TABLE": r"(?:main|local|default|all|[0-9]{1,10}|[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,63})",
    # The Wi-Fi survey verb takes the radio's name, radio0..radio99.
    "RADIO": r"radio[0-9]{1,2}",
}
ARG_CLASSES = {
    name: re.compile(pattern) for name, pattern in {
        **_ARG_CLASS_PATTERN,
        "UCIPATH": r"{CFG}\.{SECTION}(?:\.{OPTION})?".format(**_ARG_CLASS_PATTERN),
        "CFG_OR_PATH": r"(?:{CFG}\.{SECTION}(?:\.{OPTION})?|{CFG})".format(**_ARG_CLASS_PATTERN),
        "UBUSIFC": r"network\.interface\.{IFACE}".format(**_ARG_CLASS_PATTERN),
        # read_cat refuses a config name that starts with '-' (3.8 preamble)
        "CAT_CONFIG": r"/etc/config/[a-z0-9_][a-z0-9_-]{0,31}",
        "NETSTAT_OPTS": r"-[alnptuwxr]{1,8}",
        "DF_OPTS": r"-[hkPT]{1,4}",
        "FREE_OPTS": r"-(?:b|k|m|g|h)",
        "UNAME_OPTS": r"-[asnrvmpio]{1,9}",
        "APK_LIST_FLAG": r"-(?:I|u|a)",
        "APK_INFO_FLAG": r"-(?:L|d|s|R|r)",
        "IWINFO_WORD": r"(?:info|assoclist|txpowerlist|freqlist|countrylist|htmodelist)",
        "NFT_KIND": r"(?:chain|set|map|counter|quota|limit|flowtable)",
    }.items()
}

CAT_FIXED_PATHS = (
    "/etc/openwrt_release", "/tmp/dhcp.leases", "/proc/uptime",
    "/proc/loadavg", "/proc/meminfo",
)

# 3.8 read verbs: each row lists the accepted forms exactly; a form is a
# tuple of slots, a slot is a class name (in ARG_CLASSES) or a literal word.
# `ip` has the fix-read-ip grammar (options/selectors with cross-slot rules)
# and gets its own small matcher below.
READ_FORMS: dict[str, tuple[tuple[str, ...], ...]] = {
    "uci": (
        ("show",), ("show", "CFG_OR_PATH"),
        ("export",), ("export", "CFG"),
        ("changes",), ("changes", "CFG"),
        ("get", "UCIPATH"),
    ),
    "ubus": (
        ("list",), ("list", "OBJ"),
        *[("call", obj, method) for obj, method in sorted(UBUS_CALLS)],
        ("call", "UBUSIFC", "status"),
    ),
    "ifstatus": (("IFACE",),),
    "fw4": (("check",), ("print",)),
    "nft": (
        ("list", "ruleset"), ("list", "tables"),
        ("list", "table", "NFTFAM", "NFTNAME"),
        ("list", "NFT_KIND", "NFTFAM", "NFTNAME", "NFTNAME"),
    ),
    "cat": tuple((path,) for path in CAT_FIXED_PATHS) + (("CAT_CONFIG",),),
    "iwinfo": ((), ("IFACE",), ("IFACE", "IWINFO_WORD")),
    "netstat": ((), ("NETSTAT_OPTS",)),
    "df": ((), ("DF_OPTS",)),
    "free": ((), ("FREE_OPTS",)),
    "uptime": ((),),
    "uname": ((), ("UNAME_OPTS",)),
    "wifi": (("status",),),
    "logread": (
        (), ("-e", "LOGPAT"), ("-l", "LINES"),
        ("-e", "LOGPAT", "-l", "LINES"), ("-l", "LINES", "-e", "LOGPAT"),
    ),
    "apk": (
        ("list",), ("list", "APK_LIST_FLAG"), ("list", "APKNAME"),
        ("list", "APK_LIST_FLAG", "APKNAME"),
        ("info", "APKNAME"), ("info", "APK_INFO_FLAG", "APKNAME"),
        ("search", "APKNAME"),
    ),
    "ping": (("-c", "COUNT", "HOST"),),
    "traceroute": (("HOST",),),
    "nslookup": (("HOST",), ("HOST", "HOST")),
    # One Wi-Fi scan with the router's own radio.
    "wifiscan": (("RADIO",),),
}


# slots whose value is allowed to start with '-' (the 3.8 flags); every
# other argument must not start with '-' even when its class charset would
# allow it (CFG contains '-')
READ_FLAG_SLOTS = frozenset({
    "NETSTAT_OPTS", "DF_OPTS", "FREE_OPTS", "UNAME_OPTS",
    "APK_LIST_FLAG", "APK_INFO_FLAG",
})


def _form_matches(args: list[str], form: tuple[str, ...]) -> bool:
    if len(args) != len(form):
        return False
    for value, slot in zip(args, form):
        matcher = ARG_CLASSES.get(slot)
        if matcher is not None:
            if not matcher.fullmatch(value):
                return False
            if value.startswith("-") and slot not in READ_FLAG_SLOTS:
                return False
        elif value != slot:
            return False
    return True


def _validate_ip(args: list[str]) -> None:
    """The fix-read-ip grammar (design 3.8 row ip): full words only, all
    options before the OBJECT, each option and selector at most once, dev
    only for addr/address/link/neigh/route, table only for route and rule;
    or `[-4|-6] route get HOST` (no -s/-d with get)."""
    position = 0
    options: set[str] = set()
    family: str | None = None
    while position < len(args) and args[position] in IP_OPTIONS:
        option = args[position]
        if option in options or (option in {"-4", "-6"} and family is not None):
            raise NewtonError(IP_READ_ERROR)
        options.add(option)
        if option in {"-4", "-6"}:
            family = option
        position += 1
    if position >= len(args):
        raise NewtonError(IP_READ_ERROR)
    ip_object = args[position]
    position += 1
    if ip_object not in IP_OBJECTS:
        raise NewtonError(IP_READ_ERROR)
    if position < len(args) and args[position] == "get":
        rest = args[position + 1:]
        if (ip_object != "route" or options & {"-s", "-d"} or len(rest) != 1
                or not ARG_CLASSES["HOST"].fullmatch(rest[0])):
            raise NewtonError(IP_READ_ERROR)
        return
    if position < len(args) and args[position] in IP_ACTIONS:
        position += 1
    selectors: set[str] = set()
    while position < len(args):
        selector = args[position]
        if selector not in {"dev", "table"} or selector in selectors or position + 1 >= len(args):
            raise NewtonError(IP_READ_ERROR)
        value = args[position + 1]
        value_class = "IFACE" if selector == "dev" else "TABLE"
        if not ARG_CLASSES[value_class].fullmatch(value):
            raise NewtonError(IP_READ_ERROR)
        if selector == "dev" and ip_object not in IP_DEV_OBJECTS:
            raise NewtonError(IP_READ_ERROR)
        if selector == "table" and ip_object not in IP_TABLE_OBJECTS:
            raise NewtonError(IP_READ_ERROR)
        selectors.add(selector)
        position += 2


MAX_READ_COMMAND = 1024


def validate_read(command: str) -> list[str]:
    if not isinstance(command, str) or not command.strip():
        raise NewtonError("command must be a non-empty string")
    if len(command) > MAX_READ_COMMAND:
        # the longest read Newton accepts is under 200 characters; shlex.split
        # of a longer string costs time quadratic in its length
        raise NewtonError(f"read command is too long (over {MAX_READ_COMMAND} characters)")
    if any(c in command for c in FORBIDDEN_READ):
        raise NewtonError("read command contains forbidden shell syntax")
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        raise NewtonError(f"invalid command quoting: {exc}") from exc
    if not tokens:
        raise NewtonError("command must be a non-empty string")
    cmd, args = tokens[0], tokens[1:]
    if cmd == "ip":
        _validate_ip(args)
    else:
        forms = READ_FORMS.get(cmd)
        if forms is None:
            raise NewtonError(f"read command is not allowed: {oneline(tokens[0])}")
        if not any(_form_matches(args, form) for form in forms):
            # the verb is a read; its arguments are what no form accepts
            raise NewtonError(
                f"read command {oneline(cmd)!r} does not accept these arguments: "
                f"{oneline(' '.join(args))} (newton_read's description lists the "
                "accepted forms)"
            )
    # last line of defence: every token must be safe to send unquoted in
    # key mode (the router's request charset, design 3.2)
    if not all(READ_TOKEN_RE.fullmatch(token) for token in tokens):
        raise NewtonError("read command contains a token the router would refuse")
    return tokens


def _read_text(value: Any) -> str:
    """The text of one read's output.

    A read returns its output in an untrusted-data envelope; a stand-in
    (in a test) may return the plain text.  Both are read the same way,
    and nothing else of the read is ever used.
    """
    if isinstance(value, dict):
        text = value.get("text")
        return text if isinstance(text, str) else ""
    if isinstance(value, str):
        return value
    return ""


def truncate(value: str | None, limit: int = 64 * 1024) -> tuple[str, bool]:
    value = value or ""
    return (value[:limit], len(value) > limit)


def _no_redaction(text: str) -> str:
    return text


def scrub_read_text(
    tokens: list[str],
    out_raw: str,
    err_raw: str,
    *,
    redact: bool = True,
) -> tuple[str, str, bool]:
    """Apply bare-value protection and redaction before either truncation.

    Every read's output goes through here, the one over ssh and the one
    over the router's own web API alike: a value of a secret-looking
    option is replaced by its fingerprint, and both fields are
    sanitised and capped.
    """
    if out_raw and tokens[0] == "uci" and len(tokens) >= 3 and tokens[1] == "get":
        get_path = tokens[2]
        last = get_path.rsplit(".", 1)[-1] if "." in get_path else get_path
        if _redact._looks_like_secret_option(last):
            has_nl = out_raw.endswith("\n")
            get_value = out_raw[:-1] if has_nl else out_raw
            fp = _redact.fingerprint(get_path, get_value)
            out_raw = f"<redacted:{fp}>\n" if has_nl else f"<redacted:{fp}>"
    redactor = _redact.redact_text if redact else _no_redaction
    out_san = _envelope.sanitise_text(out_raw, redact=redactor, line_cap=_envelope.FIELD_CAP)
    # stderr is never parsed, so it stays redacted even for the hello
    err_san = _envelope.sanitise_text(err_raw, redact=_redact.redact_text, line_cap=_envelope.FIELD_CAP)
    return out_san.text, err_san.text, out_san.truncated or err_san.truncated
