"""Planted defects for the AD write helpers' PDC and expiry checks."""

S = "mcp/newton_mcp/ad/collector/newton-ad-samba-write"

MUTANTS = [
    (
        "TP07-08",
        "the Samba AD helper writes on a DC that is not the PDC",
        S,
        "    if not pdc:\n"
        "        raise Refused(\"not_pdc\", \"this dc does not hold the pdc emulator role\")\n",
        "    if False:\n"
        "        raise Refused(\"not_pdc\", \"this dc does not hold the pdc emulator role\")\n",
        ["mcp/tests/ad/test_samba_write_helper.py::test_a_dc_that_is_not_the_pdc_refuses_an_apply"],
    ),
    (
        "TP07-09",
        "the Samba AD helper accepts an approval outside its expiry window",
        S,
        "    if not int(request[\"nbf\"]) - 60 <= now <= int(request[\"exp\"]):\n"
        "        raise Refused(\"expired\", \"the approval is outside the window\")\n",
        "    if False:\n"
        "        raise Refused(\"expired\", \"the approval is outside the window\")\n",
        ["mcp/tests/ad/test_samba_write_helper.py::test_an_expired_approval_is_refused"],
    ),
]
