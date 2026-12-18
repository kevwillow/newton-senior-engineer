#!/usr/bin/python3
"""Fuzz target: the parsers of router change output.

policy.parse_diff_line, policy.parse_section_fact_line and the
router_output parsers read text the router sends back.  They answer None
or a value for any text; they never raise.  policy.classify reads the
staged batch and diff and may raise ValueError only.
"""

import sys
from types import SimpleNamespace

import atheris

with atheris.instrument_imports():
    from newton_mcp import policy, router_output

_SESSION = "0123456789abcdef0123456789abcdef"
_DEVICES = [
    SimpleNamespace(profile="lab", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",)),
    SimpleNamespace(profile="prod", mgmt_interface="lan", mgmt_zone="lan", wan_zones=("wan",)),
]


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    device = fdp.PickValueInList(_DEVICES)
    returncode = fdp.ConsumeIntInRange(-1, 256)
    batch = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 1024))
    text = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    facts = {}
    for line in text.splitlines():
        policy.parse_diff_line(line)
        fact = policy.parse_section_fact_line(line)
        if fact is not None:
            facts[fact[0]] = fact[1]
        router_output.parse_section_was_line(line)
    router_output.classify_apply(returncode, text, _SESSION)
    router_output.held_until_of(text, _SESSION)
    router_output.parse_backup(text)
    router_output.parse_plan(text)
    try:
        verdict = policy.classify(device, batch, text, section_facts=facts)
    except ValueError:
        return
    if not isinstance(verdict.get("requires_approval"), bool):
        raise AssertionError("requires_approval is not a bool")
    if verdict.get("risk") not in ("critical", "low"):
        raise AssertionError("risk is not critical or low")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
