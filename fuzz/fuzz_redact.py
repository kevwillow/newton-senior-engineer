#!/usr/bin/python3
"""Fuzz target: secret redaction (newton_mcp.redact.redact_text).

A secret line in one of the forms Newton reads (uci dotted, uci file,
name=value, JSON) is put between two runs of fuzzed text.  The secret
value must not survive redaction, and a second pass must not change the
text (the module promises idempotent passes).
"""

import sys

import atheris

with atheris.instrument_imports():
    from newton_mcp.redact import redact_text

_KEY = b"\x07" * 32
_NAMES = ["key", "password", "psk", "sae_password", "private_key", "secret", "token",
          "wpa_psk", "admin_password", "api_token", "preshared_key", "auth_secret"]
_FORMS = [
    "wireless.wifinet0.{name}='{value}'",
    "network.wg0.{name}={value}",
    "\toption {name} '{value}'",
    "\toption {name} \"{value}\"",
    "{name}={value}",
    "\"{name}\": \"{value}\"",
    "{name}: {value}",
]


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    name = fdp.PickValueInList(_NAMES)
    form = fdp.PickValueInList(_FORMS)
    # letters and digits only, so the value never breaks its own quoting
    raw = fdp.ConsumeBytes(fdp.ConsumeIntInRange(8, 40))
    value = "Zq" + "".join("abcdefghijkmnopqrstuvwxyz23456789"[b % 33] for b in raw)
    before = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 512))
    after = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    if value in before or value in after:
        return
    text = before + "\n" + form.format(name=name, value=value) + "\n" + after
    once = redact_text(text, _KEY)
    if value in once:
        raise AssertionError(f"secret survived redaction in form {form!r}")
    if redact_text(once, _KEY) != once:
        raise AssertionError("a second redaction pass changed the text")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
