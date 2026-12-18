"""The domain checks over the measured documents.

Every check is tested three times: on the measured document of the lab
(the file is named in the helper ``measured``), on a variant that
passes, and on a variant that cannot prove anything.  The variants are
made by editing the measured document in the helper, so every test says
which measurement it builds on.

The fix of a finding is rendered with ``render.render`` and every
command is checked with ``render.assert_no_directory_text``: a
directory-originated string never ends up inside a command.
"""

from __future__ import annotations

from typing import Any

import pytest

from newton_mcp.ad import catalogue, model, render, runner, values

import measured


def check_of(check_id: str) -> catalogue.Check:
    """The check of the catalogue with that id."""
    for check in catalogue.CHECKS:
        if check.id == check_id:
            return check
    raise KeyError("the catalogue does not hold the check")


def run_check(check_id: str, document: Any) -> model.CheckResult:
    """The result of one check over a document, through the runner.

    The runner proves that the audit was allowed to see the data before
    the check runs: a query that did not complete, a sentinel that
    failed or a missing attribute make the check UNKNOWN.
    """
    report = runner.run(document, "ad-windows", checks=[check_of(check_id)])
    return report.results[0]


def evaluate_check(check_id: str, document: Any) -> model.CheckResult:
    """The result of one check, without the runner.

    The Administrator's document does not go through the runner: the
    identity guard refuses a privileged key, and that is what the guard
    is for.
    """
    return check_of(check_id).evaluate(document)


def directory_strings(report: runner.AuditReport) -> list[str]:
    """Every directory-originated string the report holds."""
    strings: list[str] = []
    for result in report.results:
        for finding in result.findings:
            for affected in finding.objects:
                for text in (affected.name, affected.dn, affected.evidence):
                    if text:
                        strings.append(text)
    return strings


def assert_the_fix_is_clean(check_id: str, document: Any) -> model.CheckResult:
    """The result of a check, with its fix rendered and proven clean."""
    report = runner.run(document, "ad-windows", checks=[check_of(check_id)])
    payload = render.render(report)
    strings = directory_strings(report)
    for result in payload["results"]:
        for finding in result["findings"]:
            if not finding["fix"]:
                continue
            for step in (finding["fix"]["windows"], finding["fix"]["samba"]):
                for command in step["commands"]:
                    render.assert_no_directory_text(command, strings)
    return report.results[0]


def assert_the_result_is_clean(result: model.CheckResult) -> model.CheckResult:
    """The result of a check, with its fix rendered and proven clean.

    The Administrator's document does not go through the runner: the
    identity guard refuses a privileged key.  The result of the check
    is rendered on its own.
    """
    report = model.AuditReport(
        domain="win.newton.test",
        collector="windows",
        counts={},
        results=(result,),
        generated="2026-11-08T00:00:00Z",
        scope_note="",
    )
    payload = render.render(report)
    strings = directory_strings(report)
    for entry in payload["results"]:
        for finding in entry["findings"]:
            if not finding["fix"]:
                continue
            for step in (finding["fix"]["windows"], finding["fix"]["samba"]):
                for command in step["commands"]:
                    render.assert_no_directory_text(command, strings)
    return result


# ---- the constants ----------------------------------------------------------


def test_constants() -> None:
    """The trust attributes, the heuristics and the limits are the documented ones."""
    assert values.TRUST_ATTRIBUTE_NON_TRANSITIVE == 0x1
    assert values.TRUST_ATTRIBUTE_UPLEVEL_ONLY == 0x2
    assert values.TRUST_ATTRIBUTE_QUARANTINED_DOMAIN == 0x4
    assert values.TRUST_ATTRIBUTE_FOREST_TRANSITIVE == 0x8
    assert values.TRUST_ATTRIBUTE_CROSS_ORGANIZATION == 0x10
    assert values.TRUST_ATTRIBUTE_WITHIN_FOREST == 0x20
    assert values.TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL == 0x40
    assert values.TRUST_ATTRIBUTE_USES_RC4_ENCRYPTION == 0x80
    assert values.TRUST_ATTRIBUTE_TRUST_USES_AES_KEYS == 0x100
    assert values.TRUST_ATTRIBUTE_CROSS_ORGANIZATION_NO_TGT_DELEGATION == 0x200
    assert values.TRUST_ATTRIBUTE_PIM_TRUST == 0x400
    assert values.TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION == 0x800
    assert values.TRUST_ATTRIBUTE_DISABLE_AUTH_TARGET_VALIDATION == 0x1000
    assert values.TRUST_ATTRIBUTE_OBSOLETE == 0x00C00000
    # [MS-ADTS] 6.1.6.7.9 trustAttributes (read 2026-12-11, the rest of the
    # table 2026-12-18, page updated 2025-11-12): TANT 0x1, TAUO 0x2, TAQD 0x4,
    # TAFT 0x8, TACO 0x10, TAWF 0x20, TATE 0x40, TARC 0x80,
    # TRUST_USES_AES_KEYS 0x100, TANC 0x200, TAPT 0x400, TAEC 0x800,
    # TDAV 0x1000; 0x00400000-0x00800000 obsolete; the rest reserved.
    assert values.TRUST_ATTRIBUTE_FLAGS == {
        0x00000001: "NON_TRANSITIVE",
        0x00000002: "UPLEVEL_ONLY",
        0x00000004: "QUARANTINED_DOMAIN",
        0x00000008: "FOREST_TRANSITIVE",
        0x00000010: "CROSS_ORGANIZATION",
        0x00000020: "WITHIN_FOREST",
        0x00000040: "TREAT_AS_EXTERNAL",
        0x00000080: "USES_RC4_ENCRYPTION",
        0x00000100: "TRUST_USES_AES_KEYS",
        0x00000200: "CROSS_ORGANIZATION_NO_TGT_DELEGATION",
        0x00000400: "PIM_TRUST",
        0x00000800: "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION",
        0x00001000: "DISABLE_AUTH_TARGET_VALIDATION",
    }
    # [MS-ADTS] 6.1.1.2.4.1.2 dSHeuristics (read 2026-12-11), 1-based
    # character positions: 3 fDoListObject, 7 fLDAPBlockAnonOps,
    # 10 tenthChar (must be "1"), 16 dwAdminSDExMask, 20 twentiethChar
    # (must be "2").
    assert values.DS_HEURISTICS_LIST_OBJECT == 3
    assert values.DS_HEURISTICS_BLOCK_ANONYMOUS_OPS == 7
    assert values.DS_HEURISTICS_TENTH_CHAR == 10
    assert values.DS_HEURISTICS_ADMINSD_EXCLUSION_MASK == 16
    assert values.DS_HEURISTICS_TWENTIETH_CHAR == 20
    # 30 thirtiethChar (must be "3").
    assert values.DS_HEURISTICS_THIRTIETH_CHAR == 30
    assert values.ds_heuristics_positions("0010001001") == {
        1: 0,
        2: 0,
        3: 1,
        4: 0,
        5: 0,
        6: 0,
        7: 1,
        8: 0,
        9: 0,
        10: 1,
    }


# ---- AD-A-33: the domain password and lockout policy -----------------------


def test_ad_a_33_finds_the_weak_password_policy_of_the_measured_domain() -> None:
    """The measured domain takes a password of seven characters."""
    result = assert_the_fix_is_clean("AD-A-33", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 2
    assert result.findings[0].title == (
        "The domain policy accepts passwords shorter than 14 characters, "
        "which are easier to guess or crack"
    )
    assert result.findings[1].title == LOCKOUT_33_TITLE


#: The lockout finding of AD-A-33.  A threshold of 1 to 10 passes: 0 never
#: locks, more than 10 allows too many tries (10 is the Windows security
#: baseline value the AD build sets, baseline-2026.11.toml lockout-threshold).
LOCKOUT_33_TITLE = (
    "The domain policy never locks accounts out, allows more than 10 wrong "
    "passwords before it does, or its lockout threshold could not be read"
)


def _policy_33(threshold: str) -> model.CheckResult:
    raw = measured.audit_json()
    row = raw["queries"]["domain_head"]["rows"][0]
    row["a"]["minPwdLength"] = ["14"]
    row["a"]["lockoutThreshold"] = [threshold]
    return run_check("AD-A-33", measured.parse(raw))


@pytest.mark.parametrize("threshold", ["1", "3", "5", "10"])
def test_ad_a_33_passes_a_lockout_of_one_to_ten(threshold: str) -> None:
    """A stricter lockout (fewer tries) is never a weakness."""
    result = _policy_33(threshold)

    assert result.status == model.Status.PASS, threshold
    assert result.findings == ()


@pytest.mark.parametrize("threshold", ["\u0665", "1_0", "+5", " 5", "5.0", pytest.param("5" * 5000, id="5000-digits")])
def test_ad_a_33_reads_only_plain_ascii_digits(threshold: str) -> None:
    """int() reads "٥" as 5 and "1_0" as 10; a directory value written so
    is not a number Newton judges, so it is the unread-threshold finding,
    never a pass (a cross-model review, 2026-12-10).  Neither is a run of
    5000 digits, which int() refuses with a ValueError (no directory
    number has more than 20 digits)."""
    result = _policy_33(threshold)

    assert result.status == model.Status.FINDING, threshold
    assert [one.title for one in result.findings] == [LOCKOUT_33_TITLE]


@pytest.mark.parametrize("threshold", ["0", "11", "50", "999"])
def test_ad_a_33_finds_no_lockout_or_too_many_tries(threshold: str) -> None:
    result = _policy_33(threshold)

    assert result.status == model.Status.FINDING, threshold
    assert [one.title for one in result.findings] == [LOCKOUT_33_TITLE]
    assert f"is {threshold}" in (result.findings[0].objects[0].evidence or "")


@pytest.mark.parametrize("max_age", ["0", "-9223372036854775808"])
def test_ad_a_33_says_a_password_that_never_expires_never_expires(max_age: str) -> None:
    """0 and the lowest 64-bit value both mean "never expires" in the
    directory; the note said "0 days" or "10675199 days".  No expiry is
    not a finding (current guidance asks for none)."""
    raw = measured.audit_json()
    row = raw["queries"]["domain_head"]["rows"][0]
    row["a"]["minPwdLength"] = ["14"]
    row["a"]["lockoutThreshold"] = ["5"]
    row["a"]["maxPwdAge"] = [max_age]
    result = run_check("AD-A-33", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "the password never expires" in (result.note or "")
    assert " days and may be changed" not in (result.note or "")


def test_ad_a_33_passes_when_the_policy_is_strong() -> None:
    """A policy of fourteen characters with a lockout passes."""
    raw = measured.audit_json()
    row = raw["queries"]["domain_head"]["rows"][0]
    row["a"]["minPwdLength"] = ["14"]
    row["a"]["lockoutThreshold"] = ["5"]

    result = run_check("AD-A-33", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_33_is_unknown_without_the_policy() -> None:
    """A domain head without the policy is UNKNOWN, never PASS."""
    raw = measured.audit_json()
    measured.drop_attribute(raw["queries"]["domain_head"]["rows"][0], "minPwdLength")

    result = run_check("AD-A-33", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


def test_the_domain_object_of_the_report_has_a_display_name() -> None:
    """The domain object reads as the name of the domain.

    The directory gives the domain no name of its own: the name is
    derived from its distinguished name, so the report shows what the
    object is.
    """
    report = runner.run(
        measured.audit_document(),
        "ad-windows",
        checks=[check_of("AD-A-33")],
    )
    payload = render.render(report)

    obj = payload["results"][0]["findings"][0]["objects"][0]
    assert "win.newton.test" in obj["name"]["text"]


def test_the_fix_of_ad_a_33_explains_the_change() -> None:
    """The fix of the domain policy is an explanation, not a command.

    The cmdlet takes the two lockout values as TimeSpans: a plain
    number would be read as days, so the summary names the TimeSpan
    form.  The Samba step names the command of the Samba tools and the
    values to choose, and runs nothing.
    """
    report = runner.run(
        measured.audit_document(),
        "ad-windows",
        checks=[check_of("AD-A-33")],
    )
    payload = render.render(report)
    fix = payload["results"][0]["findings"][0]["fix"]

    assert fix["windows"]["commands"] == ()
    assert fix["samba"]["commands"] == ()
    assert "Set-ADDefaultDomainPasswordPolicy" in fix["windows"]["summary"]
    assert "00:30:00" in fix["windows"]["summary"]
    assert "LockoutDuration 30" not in fix["windows"]["summary"]
    assert (
        "samba-tool domain passwordsettings set" in fix["samba"]["summary"]
    )
    assert fix["windows"]["changes"]
    assert fix["windows"]["revert"]
    assert fix["samba"]["changes"]
    assert fix["samba"]["revert"]


# ---- AD-A-34: the Kerberos policy -------------------------------------------


def test_ad_a_34_reads_the_kerberos_policy_of_the_linked_gpo() -> None:
    """The GPO linked at the domain head carries the Kerberos policy."""
    result = run_check("AD-A-34", measured.audit_document())

    assert result.status == model.Status.PASS
    assert "MaxTicketAge 10" in result.note
    assert "MaxClockSkew 5" in result.note


def test_ad_a_34_passes_with_the_edited_policy() -> None:
    """The policy of the edited document is read as it is."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
            item["value"] = "4"

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "MaxTicketAge 4" in result.note


def test_ad_a_34_finds_a_ticket_that_lives_too_long() -> None:
    """A ticket age of more than ten hours is a finding."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
            item["value"] = "11"

    result = assert_the_fix_is_clean("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "MaxTicketAge" in (result.findings[0].objects[0].evidence or "")


@pytest.mark.parametrize("key", ["MaxTicketAge", "MaxRenewAge", "MaxServiceAge"])
def test_ad_a_34_finds_a_ticket_that_never_expires(key: str) -> None:
    """0 is "never expires" for these three (Microsoft's security policy
    settings pages, read 2026-12-10: "If the value is set to 0,
    ticket-granting tickets never expire"; a service ticket: "0 (in which
    case service tickets don't expire)"); before 2026-12-10 it passed as
    the shortest value."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == key:
            item["value"] = "0"

    result = assert_the_fix_is_clean("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert "never expire" in finding.title
    assert key in (finding.objects[0].evidence or "")


def test_ad_a_34_passes_a_clock_skew_of_zero() -> None:
    """0 minutes of clock skew is the strictest value, not "no limit"."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxClockSkew":
            item["value"] = "0"

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_34_passes_a_service_ticket_of_600_minutes() -> None:
    """600 minutes, the Windows default, is the limit itself."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxServiceAge":
            item["value"] = "600"

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.PASS


def test_ad_a_34_finds_a_service_ticket_that_lives_too_long() -> None:
    """A service ticket of more than 600 minutes is a finding (Microsoft's
    page: 10 through 99,999 minutes, 0 never expires, 600 by default);
    before 2026-12-10 MaxServiceAge was read and never judged."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxServiceAge":
            item["value"] = "601"

    result = assert_the_fix_is_clean("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert "MaxServiceAge" in (result.findings[0].objects[0].evidence or "")


@pytest.mark.parametrize("value", ["\u00b2", "\u0661"])
def test_ad_a_34_a_non_ascii_digit_is_unknown_not_a_crash(value: str) -> None:
    """str.isdigit accepts "²" and "١", which int() refuses or reads as
    a number; the check says it cannot judge the setting."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
            item["value"] = value

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN


def test_ad_a_34_finds_a_renewal_that_lives_too_long() -> None:
    """A renewal age of more than seven days is a finding."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxRenewAge":
            item["value"] = "8"

    result = assert_the_fix_is_clean("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1


def test_ad_a_34_finds_a_clock_skew_that_is_too_large() -> None:
    """A clock skew of more than five minutes is a finding."""
    raw = measured.audit_json()
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxClockSkew":
            item["value"] = "6"

    result = assert_the_fix_is_clean("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1


def test_ad_a_34_reads_the_first_gpo_the_domain_head_links() -> None:
    """The first link of the domain head is the one that configures it."""
    raw = measured.audit_json()
    head = raw["queries"]["domain_head"]["rows"][0]
    seed = (
        "[LDAP://CN={4A06E176-48DD-4B65-B2B0-214B24EB0F59},CN=Policies,"
        "CN=System,DC=win,DC=newton,DC=test;0]"
    )
    head["a"]["gPLink"] = [seed + head["a"]["gPLink"][0]]
    for key, value in (
        ("MaxTicketAge", "40"),
        ("MaxServiceAge", "600"),
        ("MaxRenewAge", "7"),
        ("MaxClockSkew", "5"),
    ):
        raw["files"]["gpttmpl"]["items"].append(
            {
                "gpo": "{4A06E176-48DD-4B65-B2B0-214B24EB0F59}",
                "section": "Kerberos Policy",
                "key": key,
                "value": value,
            }
        )

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert "MaxTicketAge 40" in result.note


def test_ad_a_34_skips_a_link_that_is_disabled() -> None:
    """A link that is disabled configures nothing."""
    raw = measured.audit_json()
    head = raw["queries"]["domain_head"]["rows"][0]
    head["a"]["gPLink"] = [
        head["a"]["gPLink"][0].replace(";0]", ";1]"),
    ]

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.NOT_COLLECTED


def test_ad_a_34_is_unknown_without_the_kerberos_policy() -> None:
    """A template without the Kerberos policy proves nothing."""
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["items"] = [
        item
        for item in raw["files"]["gpttmpl"]["items"]
        if item["section"] != "Kerberos Policy"
    ]

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.NOT_COLLECTED


def test_ad_a_34_passes_on_the_measured_samba_document_with_the_stock_template() -> None:
    """AD-A-34 passes on a stock Samba domain controller.

    The template of the Default Domain Policy of a stock Samba DC holds
    ten keys of the [System Access] section and one of the [Kerberos
    Policy] section that no check of Newton reads.  A key that is not
    read is dropped silently, so the check is not left with a scan it
    may not trust, and it passes on the policy of the template.
    """
    raw = measured.samba_json()
    raw["files"]["gpttmpl"]["items"] = [
        {
            "gpo": "{31B2F340-016D-11D2-945F-00C04FB984F9}",
            "section": "Kerberos Policy",
            "key": key,
            "value": value,
        }
        for key, value in (
            ("MaxTicketAge", "10"),
            ("MaxServiceAge", "600"),
            ("MaxRenewAge", "7"),
            ("MaxClockSkew", "5"),
        )
    ]

    report = runner.run(
        measured.parse(raw), "ad-samba", checks=[check_of("AD-A-34")]
    )
    result = report.results[0]

    assert result.status == model.Status.PASS
    assert "MaxTicketAge 10" in result.note
    assert "MaxClockSkew 5" in result.note


def test_ad_a_34_is_unknown_when_a_template_file_was_refused() -> None:
    """A template the collector refused is not a proof of anything.

    The policy of the GPO may sit in the file that was refused, so the
    check cannot say that the policy is good.
    """
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["parse_refused"] = 1

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED
    assert "refused 1" in result.note


def test_the_note_of_a_refused_scan_counts_the_items_and_the_files() -> None:
    """The note of a refused scan says what was refused and what was skipped.

    A key of a template that no check reads is dropped and not counted,
    so the count of the refusals is a count of items and not a count of
    files.
    """
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["parse_refused"] = 1
    raw["files"]["gpttmpl"]["skipped_special"] = 2

    result = run_check("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED
    assert "refused 1 item(s)" in result.note
    assert "skipped 2 special file(s)" in result.note


def test_ad_a_34_finds_a_policy_of_a_section_that_refused_a_file() -> None:
    """A policy that was read is judged, whatever the counts are."""
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["parse_refused"] = 1
    for item in raw["files"]["gpttmpl"]["items"]:
        if item["section"] == "Kerberos Policy" and item["key"] == "MaxTicketAge":
            item["value"] = "11"

    result = assert_the_fix_is_clean("AD-A-34", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1


# ---- AD-A-35: the fine-grained password policies ----------------------------


def test_ad_a_35_is_unknown_on_the_measured_audit_document() -> None:
    """The audit account cannot read the password settings."""
    result = run_check("AD-A-35", measured.audit_document())

    assert result.status == model.Status.UNKNOWN


def test_ad_a_35_finds_the_seeded_policy_in_the_measured_admin_document() -> None:
    """The Administrator document holds the seeded policy of the lab."""
    result = assert_the_result_is_clean(
        evaluate_check("AD-A-35", measured.admin_document())
    )

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    affected = result.findings[0].objects[0]
    assert affected.dn is not None and "seed-pso" in affected.dn
    assert affected.evidence is not None
    assert "minimum password length is 4" in affected.evidence
    # the policy is judged against fixed limits (14 characters, a lockout
    # after 1 to 10 wrong passwords), not against the domain policy: the title says
    # so, and claims neither half; the evidence names the half that failed
    assert result.findings[0].title == (
        "A fine-grained password policy is outside what Newton checks for "
        "(passwords of 14 characters, a lockout after 1 to 10 wrong "
        "passwords); the evidence says which"
    )


def _policy_35(threshold: str) -> model.CheckResult:
    raw = measured.audit_json()
    measured.set_query_status(raw, "psos", "ok")
    row = dict(measured.admin_json()["queries"]["psos"]["rows"][0])
    row["a"]["msDS-MinimumPasswordLength"] = ["14"]
    row["a"]["msDS-LockoutThreshold"] = [threshold]
    raw["queries"]["psos"]["rows"] = [row]
    return run_check("AD-A-35", measured.parse(raw))


@pytest.mark.parametrize("threshold", ["1", "3", "5", "10"])
def test_ad_a_35_passes_a_lockout_of_one_to_ten(threshold: str) -> None:
    assert _policy_35(threshold).status == model.Status.PASS, threshold


@pytest.mark.parametrize("threshold", ["0", "11", "999"])
def test_ad_a_35_finds_no_lockout_or_too_many_tries(threshold: str) -> None:
    result = _policy_35(threshold)

    assert result.status == model.Status.FINDING, threshold
    assert f"the lockout threshold is {threshold}" in (
        result.findings[0].objects[0].evidence or ""
    )


def test_ad_a_35_passes_when_the_policy_is_strong() -> None:
    """A policy of fourteen characters with a lockout passes."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "psos", "ok")
    row = dict(measured.admin_json()["queries"]["psos"]["rows"][0])
    row["a"]["msDS-MinimumPasswordLength"] = ["14"]
    row["a"]["msDS-LockoutThreshold"] = ["5"]
    raw["queries"]["psos"]["rows"] = [row]

    result = run_check("AD-A-35", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_35_is_unknown_when_the_settings_are_empty() -> None:
    """An empty list of settings is "could not read", never "nothing there"."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "psos", "ok")
    raw["queries"]["psos"]["rows"] = []

    result = run_check("AD-A-35", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


# ---- AD-A-36, AD-A-37 and AD-A-38: the configured protocols -----------------


# The GPO that is linked at the unit of the domain controllers.
DC_GPO = "{6AC1786C-016F-11D2-945F-00C04fB984F9}"


def registry_item(document: dict[str, Any], name: str) -> dict[str, Any]:
    """The settings item of the collector host of that name."""
    for item in document["settings"]["items"]:
        if item["key"].lower().endswith(name.lower()):
            return item
    raise KeyError("the document does not carry the setting")


def test_ad_a_36_is_unknown_when_the_signing_setting_was_not_read() -> None:
    """The measured host does not report the signing setting."""
    result = run_check("AD-A-36", measured.audit_document())

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.UNAVAILABLE
    assert "configured; observed not collected" in result.note


def test_ad_a_36_passes_when_the_signing_is_required() -> None:
    """A signing setting of two requires every bind to be signed."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LDAPServerIntegrity", "2")

    result = run_check("AD-A-36", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "configured; observed not collected" in result.note


def test_ad_a_36_is_unknown_when_a_template_file_was_refused() -> None:
    """A template the collector refused is not a proof of anything."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LDAPServerIntegrity", "2")
    raw["files"]["gpttmpl"]["parse_refused"] = 1

    result = run_check("AD-A-36", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED


def test_ad_a_36_finds_a_host_that_does_not_require_signing() -> None:
    """A signing setting of zero accepts a bind that is not signed."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LDAPServerIntegrity", "0")

    result = assert_the_fix_is_clean("AD-A-36", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "signing" in result.findings[0].title


def test_ad_a_36_reads_the_gpo_of_the_unit_of_the_domain_controllers() -> None:
    """The GPO that configures the domain controllers is the one of their unit."""
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["items"].append(
        {
            "gpo": DC_GPO,
            "section": "Registry Values",
            "key": (
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters"
                "\\LDAPServerIntegrity"
            ),
            "value": "0",
        }
    )

    result = assert_the_fix_is_clean("AD-A-36", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "LDAPServerIntegrity 0" in result.note


def test_ad_a_36_does_not_read_a_gpo_of_a_link_that_is_disabled() -> None:
    """A link that is disabled configures nothing."""
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["items"].append(
        {
            "gpo": DC_GPO,
            "section": "Registry Values",
            "key": (
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters"
                "\\LDAPServerIntegrity"
            ),
            "value": "0",
        }
    )
    for row in raw["queries"]["ous"]["rows"]:
        if "OU=Domain Controllers" in row["dn"]:
            row["a"]["gPLink"] = [
                row["a"]["gPLink"][0].replace(";0]", ";1]"),
            ]

    result = run_check("AD-A-36", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN


@pytest.mark.parametrize("status", ["denied", "error", "not_collected", "truncated", "unsupported"])
@pytest.mark.parametrize(
    "check_id, path, name, good",
    [
        ("AD-A-36", "Services\\NTDS\\Parameters", "LDAPServerIntegrity", "2"),
        ("AD-A-37", "Services\\NTDS\\Parameters", "LdapEnforceChannelBinding", "2"),
    ],
)
def test_a_gpo_value_does_not_stand_in_for_a_host_value_that_failed_to_read(
    status: str, check_id: str, path: str, name: str, good: str
) -> None:
    """The registry of the host wins over the GPO; when the host's read
    failed, the GPO says nothing about what the host really uses."""
    raw = measured.audit_json()
    measured.set_setting(raw, name, "", status)
    raw["files"]["gpttmpl"]["items"].append(
        {
            "gpo": DC_GPO,
            "section": "Registry Values",
            "key": f"HKLM\\SYSTEM\\CurrentControlSet\\{path}\\{name}",
            "value": good,
        }
    )

    result = run_check(check_id, measured.parse(raw))

    assert result.status == model.Status.UNKNOWN, result.note


def test_ad_a_36_the_registry_of_the_host_wins_over_the_gpo() -> None:
    """The value of the collector host is the one that counts."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LDAPServerIntegrity", "2")
    raw["files"]["gpttmpl"]["items"].append(
        {
            "gpo": DC_GPO,
            "section": "Registry Values",
            "key": (
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters"
                "\\LDAPServerIntegrity"
            ),
            "value": "0",
        }
    )

    result = run_check("AD-A-36", measured.parse(raw))

    assert result.status == model.Status.PASS


def test_ad_a_37_finds_a_host_that_holds_no_channel_binding_value() -> None:
    """The measured host holds no LdapEnforceChannelBinding and no GPO sets it.

    The rule of this check: 2 passes, 1 is a lower-severity finding, and 0
    or no value is a finding.
    """
    result = assert_the_fix_is_clean("AD-A-37", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert result.findings[0].severity == model.Severity.HIGH
    assert "holds no value of LdapEnforceChannelBinding" in (
        result.findings[0].objects[0].evidence
    )


@pytest.mark.parametrize("status", ["denied", "error", "not_collected"])
def test_ad_a_37_is_unknown_when_the_channel_binding_was_not_read(status: str) -> None:
    """A value the collector could not read is no verdict at all."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LdapEnforceChannelBinding", "", status)

    result = run_check("AD-A-37", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN


def test_ad_a_37_is_unknown_when_no_value_and_a_template_file_was_refused() -> None:
    """A refused GPO template may set the value: no value is not proven."""
    raw = measured.audit_json()
    raw["files"]["gpttmpl"]["parse_refused"] = 1

    result = run_check("AD-A-37", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED


def test_ad_a_37_passes_when_the_channel_binding_is_always_required() -> None:
    """A channel binding setting of two requires the binding on every bind.

    KB4034879: "DWORD value:2 indicates enabled, always ... All clients must
    provide channel binding information."
    """
    raw = measured.audit_json()
    measured.set_setting(raw, "LdapEnforceChannelBinding", "2")

    result = run_check("AD-A-37", measured.parse(raw))

    assert result.status == model.Status.PASS


def test_ad_a_37_finds_a_binding_required_only_when_the_client_supports_it() -> None:
    """A channel binding setting of one still accepts a client without it.

    KB4034879: "DWORD value:1 indicates enabled, when supported", the
    intermediate option for compatibility.  The finding is of a lower
    severity than a setting of zero and says so.
    """
    raw = measured.audit_json()
    measured.set_setting(raw, "LdapEnforceChannelBinding", "1")

    result = assert_the_fix_is_clean("AD-A-37", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == model.Severity.MEDIUM
    assert "only when the client supports it" in finding.objects[0].evidence


def test_ad_a_37_is_unknown_when_a_template_file_was_refused() -> None:
    """A template the collector refused is not a proof of anything."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LdapEnforceChannelBinding", "2")
    raw["files"]["gpttmpl"]["parse_refused"] = 1

    result = run_check("AD-A-37", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED


def test_ad_a_37_finds_a_host_that_does_not_enforce_channel_binding() -> None:
    """A channel binding setting of zero accepts a bind without it."""
    raw = measured.audit_json()
    measured.set_setting(raw, "LdapEnforceChannelBinding", "0")

    result = assert_the_fix_is_clean("AD-A-37", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert result.findings[0].severity == model.Severity.HIGH


def test_ad_a_38_finds_the_measured_host_that_does_not_restrict_anonymous_access() -> None:
    """The measured host reports RestrictAnonymous 0, which is weak.

    The measured host does not report most of the NTLM settings, and
    before the ruling of 2026-12-10 that made the check UNKNOWN; the one
    registry value it does report is weak, so the check finds it.
    """
    result = run_check("AD-A-38", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "RestrictAnonymous on the collector host is 0" in (
        result.findings[0].objects[0].evidence or ""
    )


def ntlm_host(document: dict[str, Any], **values: str) -> None:
    """The NTLM settings of the collector host, every one of them read.

    The allow list of the vulnerable channels is left as the collector
    reported it: the registry holds no value of it, and that is the
    good state.
    """
    measured.set_setting(document, "LmCompatibilityLevel", values.get("level", "5"))
    measured.set_setting(document, "NoLMHash", values.get("lm_hash", "1"))
    measured.set_setting(document, "RestrictAnonymous", values.get("anonymous", "1"))
    measured.set_setting(
        document, "RestrictSendingNTLMTraffic", values.get("sending", "2")
    )
    measured.set_setting(
        document, "RestrictReceivingNTLMTraffic", values.get("receiving", "2")
    )
    measured.set_setting(document, "RestrictNTLMInDomain", values.get("domain", "2"))
    measured.set_setting(
        document, "FullSecureChannelProtection", values.get("secure_channel", "1")
    )


def test_ad_a_38_passes_when_the_ntlm_restrictions_are_on() -> None:
    """Every NTLM restriction of the host is on."""
    raw = measured.audit_json()
    ntlm_host(raw)

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "configured; observed not collected" in result.note


def test_ad_a_38_is_unknown_when_a_template_file_was_refused() -> None:
    """A template the collector refused is not a proof of anything."""
    raw = measured.audit_json()
    ntlm_host(raw)
    raw["files"]["gpttmpl"]["skipped_special"] = 1

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED


def test_ad_a_38_finds_a_host_that_still_stores_the_lm_hash() -> None:
    """A host that stores the LM hash is not protected."""
    raw = measured.audit_json()
    ntlm_host(raw, lm_hash="0")

    result = assert_the_fix_is_clean("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "NoLMHash" in (result.findings[0].objects[0].evidence or "")


def test_ad_a_38_finds_a_host_that_does_not_restrict_anonymous_access() -> None:
    """A RestrictAnonymous of zero lets an anonymous user list the domain."""
    raw = measured.audit_json()
    ntlm_host(raw, anonymous="0")

    result = assert_the_fix_is_clean("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert (
        "RestrictAnonymous on the collector host is 0, so anonymous users can list"
        in (result.findings[0].objects[0].evidence or "")
    )


@pytest.mark.parametrize("anonymous", ["1", "2"])
def test_ad_a_38_passes_when_anonymous_access_is_restricted(anonymous: str) -> None:
    """RestrictAnonymous 1 and 2 both restrict what an anonymous user may do."""
    raw = measured.audit_json()
    ntlm_host(raw, anonymous=anonymous)

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.PASS


def test_ad_a_38_reports_every_weak_value() -> None:
    """Each value that is read on its own is judged on its own."""
    raw = measured.audit_json()
    ntlm_host(raw, lm_hash="0", sending="0")

    result = assert_the_fix_is_clean("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 2
    evidence = " ".join(
        (finding.objects[0].evidence or "") for finding in result.findings
    )
    assert "NoLMHash" in evidence
    assert "RestrictSendingNTLMTraffic" in evidence


def test_ad_a_38_treats_an_absent_allow_list_as_the_good_state() -> None:
    """The registry holds no allow list of the vulnerable channels."""
    raw = measured.audit_json()
    ntlm_host(raw)
    measured.set_setting(raw, "VulnerableChannelAllowList", "", "unavailable")

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.PASS


@pytest.mark.parametrize("status", ["denied", "error"])
def test_ad_a_38_does_not_pass_an_allow_list_it_could_not_read(status: str) -> None:
    """A failed read of the allow list is not the absent, good state."""
    raw = measured.audit_json()
    ntlm_host(raw)
    measured.set_setting(raw, "VulnerableChannelAllowList", "", status)

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN, result.note


def test_ad_a_38_finds_an_allow_list_of_the_vulnerable_channels() -> None:
    """An allow list of the vulnerable channels is a weakness."""
    raw = measured.audit_json()
    ntlm_host(raw)
    measured.set_setting(raw, "VulnerableChannelAllowList", "present")

    result = assert_the_fix_is_clean("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "VulnerableChannelAllowList" in (
        result.findings[0].objects[0].evidence or ""
    )


def test_ad_a_38_is_unknown_when_the_measured_host_holds_no_ntlm_values() -> None:
    """The measured host holds no value of most NTLM settings: with its one
    reported value restricted, nothing is weak and the check is UNKNOWN."""
    raw = measured.audit_json()
    measured.set_setting(raw, "RestrictAnonymous", "1")

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.UNAVAILABLE


def test_ad_a_38_is_unknown_for_a_setting_that_was_not_read() -> None:
    """A setting the collector could not read leaves that setting unknown."""
    raw = measured.audit_json()
    ntlm_host(raw)
    registry_item(raw, "LmCompatibilityLevel")["status"] = "denied"

    result = run_check("AD-A-38", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED
    assert "LmCompatibilityLevel" in result.note


# ---- AD-A-43: the dSHeuristics ----------------------------------------------


def test_ad_a_43_evaluates_the_defaults_when_the_heuristics_are_absent() -> None:
    """The measured directory service carries no dSHeuristics.

    The defaults are the heuristics that are not set, and they are
    evaluated: the check never answers UNKNOWN for a missing
    attribute, and the defaults block the anonymous operations.
    """
    result = run_check("AD-A-43", measured.audit_document())

    assert result.status == model.Status.PASS
    assert result.findings == ()
    assert "defaults apply" in result.note


def test_ad_a_43_passes_when_the_heuristics_are_on() -> None:
    """A directory service that blocks the anonymous operations passes."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0010001001"]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "anonymous operations blocked" in result.note


def test_ad_a_43_finds_a_heuristic_of_two_at_position_seven() -> None:
    """The seventh character is the position the specification counts.

    A 2 at position 7 allows the anonymous operations; a 2 at another
    position is not the heuristic of the anonymous operations.
    """
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0000002"]

    result = assert_the_fix_is_clean("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "allows" in result.findings[0].title


def test_ad_a_43_passes_when_position_seven_is_zero() -> None:
    """A 0 at position 7 is the default: the anonymous operations stay blocked."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0010000"]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_43_does_not_find_a_two_at_another_position() -> None:
    """Only the position 7 carries the heuristic of the anonymous operations."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0020000"]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_43_does_not_find_the_list_object_that_is_off() -> None:
    """The list-object heuristic is off by default: it is a note, not a finding.

    A directory service that hides nothing from a list is the default
    of Windows, and the check says so in its note.
    """
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0000000"]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()
    assert "list object not hidden" in result.note


def test_ad_a_43_finds_a_directory_service_that_allows_anonymous() -> None:
    """A heuristic of 2 allows the anonymous operations."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0010002001"]

    result = assert_the_fix_is_clean("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "allows" in result.findings[0].title


def _heuristics(**chars: str) -> str:
    """A dSHeuristics string of 20 characters, all "0" but the check
    characters MS-ADTS 6.1.1.2.4.1.2 requires (position 10 is "1" and
    position 20 is "2" once the string is that long) and the positions
    given as p<N>="<char>"."""
    text = ["0"] * 20
    text[10 - 1] = "1"
    text[20 - 1] = "2"
    for key, char in chars.items():
        text[int(key[1:]) - 1] = char
    return "".join(text)


def test_ad_a_43_passes_a_long_heuristics_string_the_server_accepts() -> None:
    """Positions 10 and 20 are check characters, not AdminSDHolder masks.

    MS-ADTS 6.1.1.2.4.1.2: tenthChar must be "1" and twentiethChar must be
    "2" for the server to accept a string that long, so a "2" at position
    20 is the only value a real directory can hold there.
    """
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = [_heuristics()]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()
    assert "10 is" not in result.note and "20 is" not in result.note


def test_ad_a_43_does_not_report_the_thirtieth_character_as_unread() -> None:
    """Position 30 is a check character too.

    MS-ADTS 6.1.1.2.4.1.2: "When setting dSHeuristics to a value that is 30
    or more Unicode characters long, if the value of thirtiethChar is not
    character "3", the server rejects the update."  It carries no heuristic.
    """
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = [
        _heuristics() + "0000000003"
    ]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "30 is" not in result.note


@pytest.mark.parametrize("mask", ["1", "f"])
def test_ad_a_43_finds_an_admin_sd_exclusion_mask(mask: str) -> None:
    """Position 16 is dwAdminSDExMask (MS-ADTS 6.1.1.2.4.1.2): any value
    but 0 sets bits of a mask whose effect MS-ADTS 3.1.1.6.1
    (AdminSDHolder) specifies."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = [_heuristics(p16=mask)]

    result = assert_the_fix_is_clean("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "AdminSDHolder" in result.findings[0].title
    assert "position 16" in (result.findings[0].objects[0].evidence or "")


def test_ad_a_43_notes_the_positions_it_does_not_read() -> None:
    """A position Newton does not read is noted, not judged."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0010001011"]

    result = run_check("AD-A-43", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "9 is 1" in result.note


# ---- AD-A-44: the machine account quota -------------------------------------


def test_ad_a_44_finds_the_machine_account_quota_of_the_measured_domain() -> None:
    """The measured domain lets an ordinary account join ten computers."""
    result = assert_the_fix_is_clean("AD-A-44", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert result.findings[0].objects[0].evidence is not None
    assert "10" in result.findings[0].objects[0].evidence


def test_ad_a_44_passes_when_the_quota_is_zero() -> None:
    """A quota of zero stops the join."""
    raw = measured.audit_json()
    raw["queries"]["domain_head"]["rows"][0]["a"]["ms-DS-MachineAccountQuota"] = ["0"]

    result = run_check("AD-A-44", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_44_is_unknown_without_the_quota() -> None:
    """A domain head without the quota proves nothing."""
    raw = measured.audit_json()
    measured.drop_attribute(
        raw["queries"]["domain_head"]["rows"][0], "ms-DS-MachineAccountQuota"
    )

    result = run_check("AD-A-44", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


# ---- AD-A-45: the functional levels -----------------------------------------


def test_ad_a_45_reads_the_functional_level_of_the_measured_domain() -> None:
    """The measured domain runs at the level of its schema."""
    result = run_check("AD-A-45", measured.audit_document())

    assert "Windows Server 2025" in result.note
    assert "Recycle Bin is not enabled" in result.note


def test_ad_a_45_finds_that_the_recycle_bin_is_not_enabled() -> None:
    """A forest without the Recycle Bin loses a deleted object for good."""
    result = assert_the_fix_is_clean("AD-A-45", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "Recycle Bin" in result.findings[0].title


def test_ad_a_45_finds_a_domain_below_the_level_of_2016() -> None:
    """A domain below the level of Windows Server 2016 is a finding."""
    raw = measured.audit_json()
    raw["queries"]["domain_head"]["rows"][0]["a"]["msDS-Behavior-Version"] = ["6"]

    result = assert_the_fix_is_clean("AD-A-45", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 2


def test_ad_a_45_finds_a_forest_below_the_level_of_2016() -> None:
    """A configuration set below the level of Windows Server 2016 is a finding."""
    raw = measured.audit_json()
    raw["queries"]["partitions"]["rows"][0]["a"]["msDS-Behavior-Version"] = ["5"]

    result = assert_the_fix_is_clean("AD-A-45", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 2


def test_ad_a_45_passes_with_the_recycle_bin_enabled() -> None:
    """The Recycle Bin is read from the optional features."""
    raw = measured.audit_json()
    for row in raw["queries"]["optional_features"]["rows"]:
        if "Recycle Bin" in row["dn"]:
            row["a"]["msDS-EnabledFeatureBL"] = ["OU=NewtonSeeds,DC=win,DC=newton,DC=test"]

    result = run_check("AD-A-45", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "Recycle Bin is enabled in 1 places" in result.note


def test_ad_a_45_is_unknown_when_the_schema_is_not_read() -> None:
    """The functional level of the schema is unknown without it."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "schema_head", "denied", "access_denied")

    result = run_check("AD-A-45", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


def test_ad_a_45_is_unknown_when_the_level_of_the_domain_is_not_read() -> None:
    """A domain head without a functional level proves nothing."""
    raw = measured.audit_json()
    measured.drop_attribute(
        raw["queries"]["domain_head"]["rows"][0], "msDS-Behavior-Version"
    )

    result = run_check("AD-A-45", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.NOT_COLLECTED


# ---- AD-A-46: the LAPS deployment --------------------------------------------


def test_ad_a_46_finds_that_laps_is_not_deployed() -> None:
    """The measured schema carries no LAPS attribute."""
    result = assert_the_fix_is_clean("AD-A-46", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 2


def test_ad_a_46_passes_when_laps_is_deployed() -> None:
    """A schema with the LAPS attributes and an expiry time passes."""
    raw = measured.audit_json()
    raw["queries"]["schema_laps"]["rows"] = [
        {
            "dn": "CN=ms-Mcs-AdmPwd,CN=Schema,CN=Configuration,"
            "DC=win,DC=newton,DC=test",
            "a": {"lDAPDisplayName": ["ms-Mcs-AdmPwd"]},
        }
    ]
    raw["queries"]["computers"]["rows"][0]["a"]["ms-Mcs-AdmPwdExpirationTime"] = [
        "20261108T120000.0Z"
    ]

    result = run_check("AD-A-46", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_46_is_unknown_when_the_schema_was_not_read() -> None:
    """The LAPS attributes are unknown when the schema was not read."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "schema_laps", "denied", "access_denied")

    result = run_check("AD-A-46", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


def test_a_negative_functional_level_is_not_read() -> None:
    """A level that is not a level is a level the audit did not read."""
    raw = measured.audit_json()
    raw["queries"]["domain_head"]["rows"][0]["a"]["msDS-Behavior-Version"] = ["-1"]

    result = run_check("AD-A-45", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.NOT_COLLECTED


# ---- AD-A-48: the trusts -----------------------------------------------------


def test_ad_a_48_passes_when_the_measured_domain_has_no_trust() -> None:
    """The measured domain has no trust."""
    result = run_check("AD-A-48", measured.audit_document())

    assert result.status == model.Status.PASS
    assert "no trust" in result.note


def trust_row(attributes: str | None) -> dict[str, Any]:
    """A trusted domain object of the measured domain."""
    row: dict[str, Any] = {
        "dn": "CN=partner.test,CN=System,DC=win,DC=newton,DC=test",
        "a": {
            "trustPartner": ["partner.test"],
            "trustDirection": ["3"],
            "trustType": ["2"],
            "securityIdentifier": [measured.sid_blob(measured.AUDIT_SID)],
        },
    }
    if attributes is not None:
        row["a"]["trustAttributes"] = [attributes]
    return row


def test_ad_a_48_passes_a_forest_trust_without_the_quarantine_bit() -> None:
    """A forest trust is not quarantined: Microsoft says not to apply it.

    MS-PAC 4.1.2.2: a CrossForest trust "does not allow SIDs that are local
    to its forest to come over a cross-forest trust".  Microsoft, Configuring
    SID Filter Quarantining: "SID filter quarantining should not be applied
    to forest trusts."  So FOREST_TRANSITIVE alone (8) passes.
    """
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row("8")]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_48_finds_an_external_trust_that_does_not_filter_the_sids() -> None:
    """An external trust without the quarantined attribute does not filter."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row("0")]

    result = assert_the_fix_is_clean("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "SIDs" in result.findings[0].title
    report = runner.run(
        measured.parse(raw), "ad-windows", checks=[check_of("AD-A-48")]
    )
    fix = render.render(report)["results"][0]["findings"][0]["fix"]
    assert "to 4, the quarantined-domain bit" in fix["windows"]["summary"]


def test_ad_a_48_passes_when_the_external_trust_filters_the_sids() -> None:
    """An external trust that quarantines the other domain filters its SIDs."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row("4")]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_48_passes_a_trust_inside_the_forest() -> None:
    """A trust inside the forest (0x20) is not asked to quarantine."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row("32")]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.PASS


@pytest.mark.parametrize("attributes, cleared", [("72", 8), ("76", 12)])
def test_ad_a_48_finds_a_forest_trust_that_treats_the_domain_as_external(
    attributes: str, cleared: int
) -> None:
    """TREAT_AS_EXTERNAL weakens SID filtering of a forest trust.

    MS-ADTS 6.1.6.7.9: TREAT_AS_EXTERNAL "relaxes those cross-forest trusts
    to be equivalent to external trusts".  One finding, one fix: clear 0x40.
    """
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(attributes)]

    result = assert_the_fix_is_clean("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert "external" in result.findings[0].title
    evidence = result.findings[0].objects[0].evidence
    assert "weaker" in evidence
    assert "where they must not be" not in evidence
    report = runner.run(
        measured.parse(raw), "ad-windows", checks=[check_of("AD-A-48")]
    )
    fix = render.render(report)["results"][0]["findings"][0]["fix"]
    assert "clear 0x40" in fix["windows"]["summary"]
    assert f"so that it is {cleared}." in fix["windows"]["summary"]
    assert fix["windows"] == fix["samba"]


def test_every_trust_attribute_bit_has_a_rule() -> None:
    """MS-ADTS 6.1.6.7.9 defines these bits; AD-A-48 decides each one."""
    from newton_mcp.ad import values
    from newton_mcp.ad.checks import domain

    defined = {
        0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000,
    }
    assert set(values.TRUST_ATTRIBUTE_FLAGS) == defined
    assert set(domain.TRUST_BIT_RULES) == defined


@pytest.mark.parametrize("attributes", ["1096", "1608"])
def test_ad_a_48_finds_a_pim_forest_trust(attributes: str) -> None:
    """MS-PAC 4.1.2.2: a PIM trust lets SIDs of this forest come over it.

    PIM_TRUST (0x400) counts only with TREAT_AS_EXTERNAL on a forest trust
    (MS-ADTS 6.1.6.7.9): 0x448, and 0x648 with no TGT delegation as well.
    """
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(attributes)]

    result = assert_the_fix_is_clean("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == model.Severity.HIGH
    assert "this forest" in finding.objects[0].evidence
    report = runner.run(measured.parse(raw), "ad-windows", checks=[check_of("AD-A-48")])
    fix = render.render(report)["results"][0]["findings"][0]["fix"]
    assert "0x400" in fix["windows"]["summary"]
    assert f"so that it is {int(attributes) & ~0x440}." in fix["windows"]["summary"]
    # The fix brings back the filtering a forest trust does: SIDs of this
    # forest are kept out (MS-PAC 4.1.2.2), not those of the other forest.
    assert "filter out the SIDs of this forest" in fix["windows"]["summary"]
    assert "SIDs of the other forest" not in fix["windows"]["summary"]


@pytest.mark.parametrize("attributes", [str(0x408), str(0x444)])
def test_ad_a_48_passes_a_pim_bit_that_is_not_evaluated(attributes: str) -> None:
    """PIM counts only with TREAT_AS_EXTERNAL on a forest trust: a note only.

    0x408 is a forest trust without TREAT_AS_EXTERNAL; 0x444 has
    TREAT_AS_EXTERNAL on a quarantined trust that is not a forest trust.
    """
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(attributes)]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.PASS, result.note
    assert "PIM_TRUST" in (result.note or "")


def test_ad_a_48_finds_a_trust_that_delegates_tickets() -> None:
    """0x800: tickets granted under this trust MUST be trusted for delegation."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(str(0x808))]

    result = assert_the_fix_is_clean("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert result.findings[0].severity == model.Severity.MEDIUM
    assert "delegation" in result.findings[0].title


def test_ad_a_48_writes_the_fix_value_as_the_signed_number_the_directory_holds() -> None:
    """trustAttributes is a signed 32-bit integer: with bit 31 set, the value
    the fix asks for is negative, as the directory stores it."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(str(0x80000808 - 2**32))]

    report = runner.run(measured.parse(raw), "ad-windows", checks=[check_of("AD-A-48")])

    summaries = [
        finding["fix"]["windows"]["summary"]
        for finding in render.render(report)["results"][0]["findings"]
    ]
    assert any(
        f"so that it is {0x80000008 - 2**32}." in summary for summary in summaries
    ), summaries


def test_ad_a_48_finds_a_trust_without_auth_target_validation() -> None:
    """0x1000: domain name validation in NTLM pass-through is disabled."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(str(0x1008))]

    result = assert_the_fix_is_clean("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    assert result.findings[0].severity == model.Severity.LOW
    # MS-ADTS says only that implementations ignore the bit beyond setting
    # and querying it; the risk is Microsoft's netdom trust page, which the
    # evidence names (read 2026-12-18, page updated 2025-10-22).
    evidence = result.findings[0].objects[0].evidence
    assert "netdom trust" in evidence
    assert "security risks from the remote forest" in evidence


@pytest.mark.parametrize("attributes", [str(0x308), str(0x18)])
def test_ad_a_48_passes_the_protective_bits(attributes: str) -> None:
    """AES keys, no TGT delegation, cross-organization: no finding."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(attributes)]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.PASS, result.note


@pytest.mark.parametrize("attributes", [str(0x8 | 0x2000), str(0x8 | 0x400000), str(-2147483640)])
def test_ad_a_48_names_a_reserved_or_obsolete_bit(attributes: str) -> None:
    """A bit the spec reserves or retired is named in the note, never an error.

    -2147483640 is 0x80000008 read as a signed directory integer.
    """
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(attributes)]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.PASS, result.note
    assert "reserved" in (result.note or "") or "obsolete" in (result.note or "")


def test_ad_a_48_is_unknown_when_a_trust_carries_no_attributes() -> None:
    """A trust without its attributes proves nothing about its protections."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(None)]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.NOT_COLLECTED


def test_ad_a_48_counts_a_trust_without_attributes_and_keeps_the_other_findings() -> None:
    """One trust whose attributes cannot be read does not hide another
    trust that does not filter the SIDs; the note says one was not judged."""
    raw = measured.audit_json()
    other = trust_row("0")
    other["dn"] = "CN=other.test,CN=System,DC=win,DC=newton,DC=test"
    other["a"]["trustPartner"] = ["other.test"]
    raw["queries"]["trusts"]["rows"] = [trust_row(None), other]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.FINDING, result.note
    assert len(result.findings) == 1
    assert "1 trust" in (result.note or "")
    assert "trustAttributes" in (result.note or "")


@pytest.mark.parametrize("bad", ["abc", "9" * 25])
def test_ad_a_48_is_unknown_when_the_only_trust_has_unreadable_attributes(bad: str) -> None:
    """An unreadable trustAttributes never lets the check pass."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row(bad)]

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN, result.note


def test_ad_a_48_is_unknown_when_the_trusts_were_not_read() -> None:
    """The trusts are unknown when the query did not complete."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "trusts", "denied", "access_denied")

    result = run_check("AD-A-48", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


# ---- AD-A-55: the SYSVOL content --------------------------------------------


def test_ad_a_55_finds_the_seeded_cpassword_of_the_measured_domain() -> None:
    """The SYSVOL of the measured domain holds the seeded cpassword."""
    result = assert_the_fix_is_clean("AD-A-55", measured.audit_document())

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1
    affected = result.findings[0].objects[0]
    assert affected.guid == "4a06e176-48dd-4b65-b2b0-214b24eb0f59"
    assert "cpassword" in result.findings[0].title
    assert affected.evidence is not None and "cpassword" in affected.evidence


def test_ad_a_55_passes_when_sysvol_holds_no_credential() -> None:
    """A SYSVOL without a credential passes."""
    raw = measured.audit_json()
    raw["files"]["gpp"]["items"] = []

    result = run_check("AD-A-55", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert result.findings == ()


def test_ad_a_55_is_unknown_when_the_files_were_not_read() -> None:
    """The SYSVOL is unknown when the scan did not complete."""
    raw = measured.audit_json()
    measured.set_file_status(raw, "gpp", "truncated", "size_limit")

    result = run_check("AD-A-55", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.TRUNCATED


def test_ad_a_55_is_unknown_when_a_file_of_the_sysvol_was_refused() -> None:
    """A file the collector refused may hold a credential.

    The scan of the SYSVOL is not complete, so the check cannot say
    that the SYSVOL holds no credential: it is UNKNOWN, and the reason
    says that a file was refused.
    """
    raw = measured.audit_json()
    raw["files"]["gpp"]["items"] = []
    raw["files"]["gpp"]["parse_refused"] = 1

    result = run_check("AD-A-55", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED
    assert "refused 1" in result.note
    assert "skipped 0" in result.note


def test_ad_a_55_is_unknown_when_a_special_file_was_skipped() -> None:
    """A file the collector skipped may hold a credential."""
    raw = measured.audit_json()
    raw["files"]["gpp"]["items"] = []
    raw["files"]["gpp"]["skipped_special"] = 1

    result = run_check("AD-A-55", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.PARSE_REFUSED
    assert "refused 0" in result.note
    assert "skipped 1" in result.note


def test_ad_a_55_finds_the_credential_of_a_section_that_refused_a_file() -> None:
    """A credential that was found is a finding, whatever the counts are."""
    raw = measured.audit_json()
    raw["files"]["gpp"]["parse_refused"] = 1
    raw["files"]["gpp"]["skipped_special"] = 1

    result = assert_the_fix_is_clean("AD-A-55", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1


# ---- AD-A-60: the FSMO roles --------------------------------------------------


def test_ad_a_60_reads_the_role_holder_of_the_measured_domain() -> None:
    """The role of the measured domain is held by its domain controller."""
    result = run_check("AD-A-60", measured.audit_document())

    assert result.status == model.Status.PASS
    assert "WINDC1" in result.note


def test_ad_a_60_finds_a_holder_that_is_not_a_domain_controller() -> None:
    """A role held by an object that is not a controller is a finding."""
    raw = measured.audit_json()
    raw["queries"]["domain_head"]["rows"][0]["a"]["fSMORoleOwner"] = [
        "CN=NTDS Settings,CN=GHOST,CN=Servers,CN=Default-First-Site-Name,"
        "CN=Sites,CN=Configuration,DC=win,DC=newton,DC=test"
    ]

    result = assert_the_fix_is_clean("AD-A-60", measured.parse(raw))

    assert result.status == model.Status.FINDING
    assert len(result.findings) == 1


def test_ad_a_60_is_unknown_when_the_domain_head_was_not_read() -> None:
    """The role holders are unknown without the domain head."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "domain_head", "denied", "access_denied")

    result = run_check("AD-A-60", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ACCESS_DENIED


# ---- AD-A-67: the operating system of the domain controllers ------------------


def test_ad_a_67_reads_the_operating_system_of_the_measured_domain() -> None:
    """The domain controller of the measured domain runs Windows Server."""
    result = run_check("AD-A-67", measured.audit_document())

    assert result.status == model.Status.PASS
    assert "Windows Server 2025" in result.note
    assert "10.0 (26100)" in result.note


def test_ad_a_67_passes_with_the_edited_build() -> None:
    """The build of the domain controller is read as it is."""
    raw = measured.audit_json()
    for row in raw["queries"]["computers"]["rows"]:
        if row["a"].get("primaryGroupID") == ["516"]:
            row["a"]["operatingSystemVersion"] = ["10.0 (9999)"]

    result = run_check("AD-A-67", measured.parse(raw))

    assert result.status == model.Status.PASS
    assert "10.0 (9999)" in result.note


def test_ad_a_67_is_unknown_when_the_computers_were_not_read() -> None:
    """The domain controllers are unknown without the computers."""
    raw = measured.audit_json()
    measured.set_query_status(raw, "computers", "error", "other")

    result = run_check("AD-A-67", measured.parse(raw))

    assert result.status == model.Status.UNKNOWN
    assert result.reason == model.UnknownReason.ERROR


# ---- the fixes ---------------------------------------------------------------


def test_the_fix_of_the_heuristics_explains_the_change() -> None:
    """No documented cmdlet writes the dSHeuristics of the directory service."""
    raw = measured.audit_json()
    raw["queries"]["dir_service"]["rows"][0]["a"]["dSHeuristics"] = ["0000002001"]

    report = runner.run(measured.parse(raw), "ad-windows", checks=[check_of("AD-A-43")])
    payload = render.render(report)
    fix = payload["results"][0]["findings"][0]["fix"]

    assert fix["windows"]["commands"] == ()
    assert fix["samba"]["commands"] == ()
    assert "position 7" in fix["windows"]["summary"]


def test_the_fix_of_a_trust_explains_the_change() -> None:
    """No documented cmdlet writes the trust attributes of a trust."""
    raw = measured.audit_json()
    raw["queries"]["trusts"]["rows"] = [trust_row("0")]

    report = runner.run(measured.parse(raw), "ad-windows", checks=[check_of("AD-A-48")])
    payload = render.render(report)
    fix = payload["results"][0]["findings"][0]["fix"]

    assert fix["windows"]["commands"] == ()
    assert fix["samba"]["commands"] == ()
    assert "trustAttributes" in fix["windows"]["summary"]


def test_the_fix_of_a_sysvol_credential_does_not_delete_the_gpo() -> None:
    """The fix of a credential in the SYSVOL does not delete the GPO."""
    result = assert_the_fix_is_clean("AD-A-55", measured.audit_document())
    report = runner.run(
        measured.audit_document(), "ad-windows", checks=[check_of("AD-A-55")]
    )
    payload = render.render(report)
    fix = payload["results"][0]["findings"][0]["fix"]

    assert fix["windows"]["commands"] == ()
    assert fix["samba"]["commands"] == ()
    assert result.status == model.Status.FINDING


def test_the_fix_of_the_machine_account_quota_names_the_domain_by_its_sid() -> None:
    """The Samba fix of the quota names the domain by its SID."""
    result = assert_the_fix_is_clean("AD-A-44", measured.audit_document())
    report = runner.run(
        measured.audit_document(), "ad-windows", checks=[check_of("AD-A-44")]
    )
    payload = render.render(report)
    fix = payload["results"][0]["findings"][0]["fix"]

    assert fix["windows"]["commands"] == ()
    assert "dsacls" not in fix["windows"]["summary"]
    assert "dn: <SID=" in fix["samba"]["commands"][0]
    assert result.status == model.Status.FINDING


def test_the_fix_of_the_laps_schema_does_not_add_an_attribute() -> None:
    """No documented cmdlet adds the LAPS attributes to the schema."""
    result = assert_the_fix_is_clean("AD-A-46", measured.audit_document())
    report = runner.run(
        measured.audit_document(), "ad-windows", checks=[check_of("AD-A-46")]
    )
    payload = render.render(report)
    fixes = [
        finding["fix"] for finding in payload["results"][0]["findings"]
    ]

    for fix in fixes:
        assert fix["windows"]["commands"] == ()
        assert fix["samba"]["commands"] == ()
    assert result.status == model.Status.FINDING
