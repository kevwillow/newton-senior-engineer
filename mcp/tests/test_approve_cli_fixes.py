"""Owner-terminal fixes: what newton-approve and newton-enrol print and refuse.

Every case here is a way the owner's terminal tools ended in a traceback, a
false line or raw text from a file.  Passphrases are synthetic.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import pytest

import newton_mcp.approve as approve
import newton_mcp.enrol as enrol
import newton_mcp.scans as scans
from newton_mcp.approve import ad_change as approve_ad_change
from newton_mcp.approve import openwrt as approve_openwrt
from newton_mcp.approve import proof as approve_proof
from newton_mcp.approve import screen as approve_screen
from newton_mcp.approve import terminal as approve_terminal
from newton_mcp.plan import compute_plan_hash

from test_approve import SID, TerminalInput, plan_record, write_plan
from test_scans import (
    REQUEST_ID,
    _request,
    _write_inventory,
    _write_request,
)


def _raise_bad_byte(*args, **kwargs):
    raise UnicodeDecodeError("utf-8", b"caf\xe9", 3, 4, "invalid continuation byte")


def _scan_fixture(tmp_path, monkeypatch, record=None):
    _write_inventory(tmp_path, monkeypatch, vantages=(("outside-a", "outside"),))
    record = record if record is not None else _request()
    _write_request(tmp_path, record)
    typed = "synthetic scan approval phrase"
    k_hex = approve.derive_k(typed.encode(), "router")
    fingerprint = hmac.new(
        bytes.fromhex(k_hex), b"newton-approval-fingerprint-v1", hashlib.sha256
    ).hexdigest()
    path = tmp_path / "state" / "approval-fp" / "router"
    path.parent.mkdir(parents=True)
    path.write_text(f"v1 {fingerprint}\n")
    monkeypatch.setattr(approve_openwrt, "_getpass", lambda prompt: typed)
    monkeypatch.setattr(
        approve.sys, "stdin", TerminalInput(f"approve {REQUEST_ID[:8]}\n")
    )
    return record


# -- a byte that is not UTF-8 at a passphrase prompt


def test_the_passphrase_reader_turns_a_bad_byte_into_a_read_failure(monkeypatch):
    monkeypatch.setattr(getpass, "_raw_input", _raise_bad_byte)
    with pytest.raises(OSError):
        approve_terminal._getpass("approval passphrase for router: ")


def test_a_plan_approval_with_a_bad_passphrase_byte_is_refused_not_a_traceback(
    tmp_path, monkeypatch, capsys
):
    state, _ = write_plan(tmp_path, monkeypatch)
    monkeypatch.setattr(getpass, "_raw_input", _raise_bad_byte)
    monkeypatch.setattr(approve.sys, "stdin", TerminalInput(f"approve {SID[:8]}\n"))
    assert approve.main([SID]) == 1
    assert "could not be read; approval not created" in capsys.readouterr().err
    assert not (state / "approvals" / f"{SID}.json").exists()


def test_a_scan_approval_with_a_bad_passphrase_byte_is_refused_not_a_traceback(
    tmp_path, monkeypatch, capsys
):
    _scan_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(approve_openwrt, "_getpass", approve_terminal._getpass)
    monkeypatch.setattr(getpass, "_raw_input", _raise_bad_byte)
    assert approve.main([REQUEST_ID]) == 1
    assert "could not be read; consent not created" in capsys.readouterr().err


def test_enrol_totp_with_a_bad_passphrase_byte_is_refused_not_a_traceback(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("NEWTON_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(getpass, "_raw_input", _raise_bad_byte)
    assert enrol._enrol_totp("pulsar") == 1
    assert "could not be read" in capsys.readouterr().err


# -- Ctrl-C between prompts


def test_ctrl_c_after_the_passphrase_in_newton_approve_is_a_refusal(
    tmp_path, monkeypatch, capsys
):
    state, _ = write_plan(tmp_path, monkeypatch)
    monkeypatch.setattr(approve_proof, "_getpass", lambda prompt: "synthetic phrase")

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    import newton_mcp.approval_proof as approval_proof

    monkeypatch.setattr(approval_proof, "verify_passphrase", interrupted)
    monkeypatch.setattr(approve.sys, "stdin", TerminalInput(f"approve {SID[:8]}\n"))
    assert approve.main([SID]) == 1
    err = capsys.readouterr().err
    assert "interrupted" in err
    assert "not created" not in err and "nothing was changed" not in err
    assert not (state / "approvals" / f"{SID}.json").exists()


def test_ctrl_c_at_the_enrol_code_prompt_is_a_refusal(monkeypatch, capsys):
    class Interrupting:
        def readline(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(enrol.sys, "stdin", Interrupting())
    # None is the refusal signal; the end-to-end message ("the code could not be
    # read; nothing was enrolled") is pinned in test_enrol.py.
    assert enrol._read_line() is None
    assert "Traceback" not in capsys.readouterr().err


def test_ctrl_c_anywhere_in_newton_enrol_is_a_refusal(monkeypatch, capsys):
    def interrupted(argv=None):
        raise KeyboardInterrupt

    monkeypatch.setattr(enrol, "_main", interrupted)
    assert enrol.main(["totp", "pulsar"]) == 1
    err = capsys.readouterr().err
    assert "interrupted" in err
    assert "nothing was changed" not in err
    assert "may already" in err and "run the same command again" in err


# -- scan approval


def test_a_scan_approval_cannot_outlive_its_request(tmp_path, monkeypatch, capsys):
    created = datetime.now(timezone.utc) - timedelta(minutes=25)
    record = _request()
    record["created_at"] = created.isoformat()
    record["request_hash"] = scans.compute_request_hash(record)
    _scan_fixture(tmp_path, monkeypatch, record)
    assert approve.main([REQUEST_ID]) == 0
    out = capsys.readouterr().out
    saved = json.loads(
        (tmp_path / "state" / "scan-consents" / f"{REQUEST_ID}.json").read_text()
    )
    expires = datetime.fromisoformat(saved["expires_at"])
    assert expires <= created + scans.SCAN_REQUEST_MAX_AGE
    assert "for 30 minutes" not in out
    assert "for 4 minutes." in out


def test_a_scan_request_that_expires_while_the_owner_types_gets_no_consent(
    tmp_path, monkeypatch, capsys
):
    created = datetime.now(timezone.utc) - timedelta(minutes=29, seconds=59)
    record = _request()
    record["created_at"] = created.isoformat()
    record["request_hash"] = scans.compute_request_hash(record)
    _scan_fixture(tmp_path, monkeypatch, record)
    real = approve_openwrt.derive_k

    def slow(*args, **kwargs):
        import time

        time.sleep(1.5)
        return real(*args, **kwargs)

    monkeypatch.setattr(approve_openwrt, "derive_k", slow)
    assert approve.main([REQUEST_ID]) == 1
    # slow machines can see the request expire before the prompt: still a refusal
    assert "expired" in capsys.readouterr().err
    assert not (tmp_path / "state" / "scan-consents" / f"{REQUEST_ID}.json").exists()


def test_a_fresh_scan_approval_says_the_whole_minutes_left(tmp_path, monkeypatch, capsys):
    _scan_fixture(tmp_path, monkeypatch)
    assert approve.main([REQUEST_ID]) == 0
    # the request is a moment old by now: the whole minutes left never round up
    out = capsys.readouterr().out
    assert "for 30 minutes." in out or "for 29 minutes." in out


def test_a_scan_consent_that_cannot_be_written_is_a_refusal_not_a_traceback(
    tmp_path, monkeypatch, capsys
):
    _scan_fixture(tmp_path, monkeypatch)

    def refuse(state, consent):
        raise scans.ScanError("state directory must not be group- or world-writable")

    monkeypatch.setattr(scans, "save_consent", refuse)
    assert approve.main([REQUEST_ID]) == 1
    err = capsys.readouterr().err
    assert "could not write consent: state directory must not be" in err
    assert "consent not created" in err


@pytest.mark.parametrize("field", ["kind", "profile"])
@pytest.mark.parametrize("value", [["outside"], {"a": 1}])
def test_a_scan_request_with_a_list_or_dict_field_is_refused(
    tmp_path, monkeypatch, field, value
):
    record = _request()
    record[field] = value
    record["request_hash"] = scans.compute_request_hash(record)
    _write_request(tmp_path, record)
    with pytest.raises(scans.ScanError, match="modified or is invalid"):
        scans.load_request(tmp_path / "state", REQUEST_ID)


# -- the word hint for AD records


def _bare(tmp_path, monkeypatch, folder, capsys):
    state = tmp_path / "state"
    (state / folder).mkdir(parents=True)
    (state / folder / f"{SID}.json").write_text("{}")
    monkeypatch.setenv("NEWTON_STATE_DIR", str(state))
    monkeypatch.setattr(approve.sys, "stdin", TerminalInput())
    return capsys


@pytest.mark.parametrize(
    "folder,word", [("ad-recipes", "ad-recipe"), ("ad-build-plans", "ad-build")]
)
def test_a_bare_id_of_an_ad_recipe_or_build_plan_names_its_word(
    tmp_path, monkeypatch, capsys, folder, word
):
    _bare(tmp_path, monkeypatch, folder, capsys)
    assert approve.main([SID]) == 2
    err = capsys.readouterr().err
    assert f"newton-approve {word} {SID}" in err
    assert "plan the change again" not in err


@pytest.mark.parametrize(
    "folder,word", [("ad-recipes", "ad-recipe"), ("ad-build-plans", "ad-build")]
)
def test_ad_change_with_the_id_of_a_recipe_or_build_plan_names_its_word(
    tmp_path, monkeypatch, capsys, folder, word
):
    _bare(tmp_path, monkeypatch, folder, capsys)
    assert approve.main(["ad-change", SID]) == 2
    err = capsys.readouterr().err
    assert f"newton-approve {word} {SID}" in err


# -- text from plan files on the approval screen


def test_ad_plan_keys_are_escaped_on_the_approval_screen(capsys):
    bad = "uac\x1b[2J\r\x7f"
    approve_ad_change._print_ad_plan(
        {
            "plan_id": SID,
            "device": "corp",
            "verb": "uac-set",
            "target": {bad: "x"},
            "before": {bad: "x"},
            "after": {bad: "y"},
            "risk": "LOW",
            "window": 120,
        }
    )
    out = capsys.readouterr().out
    for byte in ("\x1b", "\r", "\x7f"):
        assert byte not in out
    assert "\\x1b" in out


def _validate(**changes):
    record = plan_record()
    record.update(changes)
    record["plan_hash"] = compute_plan_hash(record)
    return approve_screen.validate_plan_for_approval(record)


@pytest.mark.parametrize(
    "changes",
    [
        {"probes": [5]},
        {"probes": [None]},
        {"probes": "log-has"},
        {"timeout_s": 10**30},
        {"timeout_s": -5},
    ],
)
def test_a_plan_record_with_wrong_typed_probes_or_timeout_is_refused(changes):
    with pytest.raises(approve_screen.ApprovalRefused, match="modified or is invalid"):
        _validate(**changes)


def test_stage_expiry_of_a_huge_string_timeout_is_unknown_not_a_crash():
    record = plan_record()
    record["timeout_s"] = "9" * 40
    assert approve_screen.stage_expiry(record) is None


def test_a_normal_plan_record_still_validates():
    _validate()


def test_a_string_leash_is_escaped_on_the_plan_screen(capsys):
    record = plan_record()
    record["router_leash"] = "owner\x1b[31m-script‮"
    approve_screen._print_plan_head(SID, record, datetime.now(timezone.utc))
    out = capsys.readouterr().out
    assert "\x1b" not in out and "‮" not in out
    assert "\\x1b" in out
