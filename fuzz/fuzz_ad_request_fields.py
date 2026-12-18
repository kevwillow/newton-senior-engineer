#!/usr/bin/python3
"""Differential fuzz target: the AD write request parser, field by field.

One real request of each mode and verb (taken from the test suite) has one
to three of its fields changed, deleted, added or doubled, and the bytes go
to the host's parser and to the Samba DC helper's parser, as in
fuzz_ad_request_diff.  Both must accept or refuse with the same code, and
read the same request when they accept.
"""

import copy
import json
import shutil
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    import newton_mcp
    from newton_mcp.ad.write import request as host

# a PyInstaller bundle (ClusterFuzzLite) carries the helper beside itself:
# .clusterfuzzlite/build.sh adds it with --add-data
_BUNDLE = getattr(sys, "_MEIPASS", None)
_HELPER_PATH = (
    Path(_BUNDLE) / "newton-ad-samba-write"
    if _BUNDLE
    else Path(newton_mcp.__file__).parent / "ad" / "collector" / "newton-ad-samba-write"
)

_BASES = [{'device': 'lab-win', 'mode': 'abort', 'txid': '0123456789abcdef0123456789abcdef', 'v': 1},
 {'after': {'uac': 514},
  'before': {'uac': 512},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'LOW',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff',
             'sam': 'seed-asrep',
             'sid': 'S-1-5-21-1-2-3-1105'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'disable',
  'window': 600},
 {'after': {'uac': 512},
  'before': {'uac': 514},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'LOW',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff',
             'sam': 'seed-asrep',
             'sid': 'S-1-5-21-1-2-3-1105'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'enable',
  'window': 600},
 {'after': {'etypes': 16},
  'before': {'etypes': 0},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'MED',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff',
             'sam': 'seed-asrep',
             'sid': 'S-1-5-21-1-2-3-1105'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'enc-types',
  'window': 600},
 {'after': {'maq': 20},
  'before': {'maq': 10},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'MED',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'maq',
  'window': 600},
 {'after': {'member': 'present'},
  'before': {'member': 'absent'},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'MED',
  'target': {'group_guid': '8f9619ff-8b86-d011-b42d-00c04fc964ff',
             'group_sam': 'seed-group',
             'group_sid': 'S-1-5-21-1-2-3-1106',
             'member_guid': '9f9619ff-8b86-d011-b42d-00c04fc964ff',
             'member_sam': 'other-user',
             'member_sid': 'S-1-5-21-1-2-3-1107'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'member-add',
  'window': 600},
 {'after': {'member': 'absent'},
  'before': {'member': 'present'},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'MED',
  'target': {'group_guid': '8f9619ff-8b86-d011-b42d-00c04fc964ff',
             'group_sam': 'seed-group',
             'group_sid': 'S-1-5-21-1-2-3-1106',
             'member_guid': '9f9619ff-8b86-d011-b42d-00c04fc964ff',
             'member_sam': 'other-user',
             'member_sid': 'S-1-5-21-1-2-3-1107'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'member-remove',
  'window': 600},
 {'after': {'parent': 'bf9619ff-8b86-d011-b42d-00c04fc964ff'},
  'before': {'parent': 'af9619ff-8b86-d011-b42d-00c04fc964ff'},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'MED',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff',
             'sam': 'seed-asrep',
             'sid': 'S-1-5-21-1-2-3-1105'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'move',
  'window': 600},
 {'after': {'uac': 66048},
  'before': {'uac': 4260352},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'MED',
  'target': {'bit': 2,
             'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff',
             'sam': 'seed-asrep',
             'sid': 'S-1-5-21-1-2-3-1105'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'uac-clear',
  'window': 600},
 {'after': {'lockout': 0},
  'before': {'lockout': 1000},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'LOW',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff',
             'sam': 'seed-asrep',
             'sid': 'S-1-5-21-1-2-3-1105'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'unlock',
  'window': 120},
 {'after': {'object': 'present'},
  'before': {'object': 'absent'},
  'device': 'lab-win',
  'exp': 1800000600,
  'mode': 'apply',
  'nbf': 1800000000,
  'risk': 'LOW',
  'target': {'parent_guid': 'af9619ff-8b86-d011-b42d-00c04fc964ff', 'sam': 'new.user'},
  'token': '0000000000000000000000000000000000000000000000000000000000000000',
  'txid': '0123456789abcdef0123456789abcdef',
  'v': 1,
  'verb': 'user-create',
  'window': 600},
 {'device': 'lab-win', 'mode': 'confirm', 'txid': '0123456789abcdef0123456789abcdef', 'v': 1},
 {'device': 'lab-win', 'mode': 'read', 'target': {'sam': 'seed-asrep'}, 'v': 1, 'verb': 'disable'},
 {'device': 'lab-win', 'mode': 'read', 'target': {'sam': 'seed-asrep'}, 'v': 1, 'verb': 'enable'},
 {'device': 'lab-win',
  'mode': 'read',
  'target': {'sam': 'seed-asrep'},
  'v': 1,
  'verb': 'enc-types'},
 {'device': 'lab-win',
  'mode': 'read',
  'target': {'guid': '6f9619ff-8b86-d011-b42d-00c04fc964ff'},
  'v': 1,
  'verb': 'maq'},
 {'device': 'lab-win',
  'mode': 'read',
  'target': {'group_sam': 'seed-group', 'member_sam': 'other-user'},
  'v': 1,
  'verb': 'member-add'},
 {'device': 'lab-win',
  'mode': 'read',
  'target': {'group_sam': 'seed-group', 'member_sam': 'other-user'},
  'v': 1,
  'verb': 'member-remove'},
 {'device': 'lab-win', 'mode': 'read', 'target': {'sam': 'seed-asrep'}, 'v': 1, 'verb': 'move'},
 {'device': 'lab-samba', 'mode': 'read', 'target': {'sam': 'alice'}, 'v': 1, 'verb': 'uac-clear'},
 {'device': 'lab-win', 'mode': 'read', 'target': {'sam': 'seed-asrep'}, 'v': 1, 'verb': 'unlock'},
 {'device': 'lab-win',
  'mode': 'read',
  'target': {'parent_guid': 'af9619ff-8b86-d011-b42d-00c04fc964ff', 'sam': 'new.user'},
  'v': 1,
  'verb': 'user-create'},
 {'device': 'lab-win', 'mode': 'status', 'txid': '0123456789abcdef0123456789abcdef', 'v': 1}]

_WORDS = ["", "a", "A" * 65, "uac-clear", "user-create", "apply", "read", "S-1-5-21-1-2-3-500",
          "OU=x,DC=lab,DC=test", "lab-win", "0" * 32, "f" * 64, "secret", "nt_hash", "\u00e9", "\u0000", "\n", "LOW", "low"]
_NUMBERS = [0, 1, -1, 2**31 - 1, 2**31, 2**63, -(2**63), 600, 1800, 119, 120, 1801, 4194304, 66048]


def _value(fdp):
    kind = fdp.ConsumeIntInRange(0, 7)
    if kind == 0:
        return fdp.PickValueInList(_NUMBERS)
    if kind == 1:
        return fdp.ConsumeInt(8)
    if kind == 2:
        return fdp.PickValueInList(_WORDS)
    if kind == 3:
        return fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 80))
    if kind == 4:
        return fdp.PickValueInList([True, False, None, 1.5, 1e300])
    if kind == 5:
        return [_value(fdp) for _ in range(fdp.ConsumeIntInRange(0, 3))]
    if kind == 6:
        return {fdp.PickValueInList(_WORDS): _value(fdp)}
    return copy.deepcopy(fdp.PickValueInList(_BASES))


def _containers(node, out):
    if isinstance(node, dict):
        out.append(node)
        for value in node.values():
            _containers(value, out)
    elif isinstance(node, list):
        out.append(node)
        for value in node:
            _containers(value, out)


def _mutate(fdp, req):
    places = []
    _containers(req, places)
    place = fdp.PickValueInList(places)
    action = fdp.ConsumeIntInRange(0, 3)
    if isinstance(place, list):
        if place and action == 0:
            del place[fdp.ConsumeIntInRange(0, len(place) - 1)]
        elif place and action == 1:
            place[fdp.ConsumeIntInRange(0, len(place) - 1)] = _value(fdp)
        else:
            place.append(_value(fdp))
        return
    keys = list(place)
    if keys and action == 0:
        del place[fdp.PickValueInList(keys)]
    elif keys and action == 1:
        place[fdp.PickValueInList(keys)] = _value(fdp)
    elif keys and action == 2:
        key = fdp.PickValueInList(keys)
        place[key.upper() if key != key.upper() else key.lower()] = place.pop(key)
    else:
        place[fdp.PickValueInList([*keys, *_WORDS])] = _value(fdp)


def _load_helper():
    """Import a .py copy of the helper, so the import hook instruments it."""
    folder = Path(tempfile.mkdtemp(prefix="newton-fuzz-"))
    shutil.copyfile(_HELPER_PATH, folder / "newton_ad_samba_write.py")
    sys.path.insert(0, str(folder))
    sys.dont_write_bytecode = True
    with atheris.instrument_imports():
        import newton_ad_samba_write
    return newton_ad_samba_write


helper = _load_helper()


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    req = copy.deepcopy(fdp.PickValueInList(_BASES))
    for _ in range(fdp.ConsumeIntInRange(1, 3)):
        _mutate(fdp, req)
    text = json.dumps(req, ensure_ascii=fdp.ConsumeBool())
    if fdp.ConsumeBool() and text.startswith("{") and len(text) > 2:
        # the same key twice, which json.dumps never writes
        key = fdp.PickValueInList(list(req) or ["v"])
        text = "{" + json.dumps(key) + ": " + json.dumps(_value(fdp)) + ", " + text[1:]
    data = text.encode("utf-8", "surrogatepass")
    try:
        host_req = host.parse_request(data)
        host_err = None
    except host.RequestRefused as exc:
        host_req, host_err = None, exc.code
    try:
        helper_req = helper.parse_request(data)
        helper_err = None
    except helper.Refused as exc:
        helper_req, helper_err = None, exc.code
    if (host_err is None) != (helper_err is None):
        raise AssertionError(
            f"host {'accepts' if host_err is None else 'refuses ' + host_err}, "
            f"helper {'accepts' if helper_err is None else 'refuses ' + helper_err}"
        )
    if host_err != helper_err:
        raise AssertionError(f"host refuses {host_err}, helper refuses {helper_err}")
    if host_err is None and host_req != helper_req:
        raise AssertionError("host and helper read the request differently")



def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
