#!/usr/bin/python3
"""Differential fuzz target: the AD write request parser.

The same request bytes go to the host's parser
(newton_mcp.ad.write.request.parse_request) and to the Samba DC helper's
parser (newton-ad-samba-write parse_request).  Both must accept or both
must refuse with the same code; when both accept, they must read the
same request.  A
refusal other than the contract's own exception is a bug.
"""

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
