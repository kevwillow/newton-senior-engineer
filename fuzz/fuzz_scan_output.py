#!/usr/bin/python3
"""Fuzz target: the nmap output parsers (newton_mcp.scans).

The scan output comes from a vantage host over ssh.  The parsers answer
for any text and never raise.
"""

import sys

import atheris

with atheris.instrument_imports():
    from newton_mcp import scans


def TestOneInput(data: bytes) -> None:
    text = atheris.FuzzedDataProvider(data).ConsumeUnicodeNoSurrogates(len(data))
    hosts = scans.parse_grepable(text)
    if not isinstance(hosts, list):
        raise AssertionError("parse_grepable did not answer a list")
    scans.oversized_hosts(text)
    scans.parse_timed_out(text)
    scans.scan_complete(text)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
