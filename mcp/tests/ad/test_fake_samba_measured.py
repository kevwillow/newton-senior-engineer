"""The fake Samba bindings against the real ones of the lab DC.

``fixtures/samba-bindings-2026-12-11.json`` is the output of two
read-only probes of the bindings, run as root on the lab Samba DC
(Samba 4.22.11, Debian 13) on 2026-12-11.  Every shape
``fake_samba`` and ``fake_samba_write`` claim to have measured is checked
here against that record, so a fake that drifts from the real binding
fails a test instead of passing every test built on it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

import fake_samba
import fake_samba_write

MEASURED = json.loads(
    (Path(__file__).parent / "fixtures" / "samba-bindings-2026-12-11.json").read_text()
)

MODULES = (
    "ldb",
    "samba",
    "samba.samdb",
    "samba.auth",
    "samba.param",
    "samba.dcerpc",
    "samba.dcerpc.security",
    "samba.dcerpc.misc",
    "samba.ndr",
)


@pytest.fixture
def bindings(monkeypatch):
    for name in MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    fake_samba.reset()
    fake_samba.install()
    yield {name: sys.modules[name] for name in MODULES}
    for name in MODULES:
        sys.modules.pop(name, None)


def test_the_record_is_the_lab_dc_of_samba_4_22_11() -> None:
    assert MEASURED["samba_version"].startswith("4.22.11")
    assert MEASURED["config_basedn_str"] == fake_samba.CONFIG_DN
    assert MEASURED["schema_basedn_str"] == fake_samba.SCHEMA_DN
    assert MEASURED["lp_realm"] == fake_samba.DOMAIN_DNS.upper()


def test_the_error_codes_of_the_fake_are_the_measured_ones(bindings) -> None:
    ldb = bindings["ldb"]
    for name, code in MEASURED["err_codes"].items():
        assert getattr(ldb, name, None) == code, name


def test_the_module_layout_of_the_fake_is_the_measured_one(bindings) -> None:
    assert hasattr(bindings["samba.auth"], "system") is MEASURED["has_samba_auth_system"]
    assert hasattr(bindings["samba.auth"], "system_session") is MEASURED["has_system_session"]
    assert hasattr(bindings["samba.ndr"], "ndr_unpack") is MEASURED["ndr_has_ndr_unpack"]
    assert hasattr(bindings["samba.dcerpc.misc"], "ndr_unpack") is MEASURED["misc_has_ndr_unpack"]


def test_binary_encode_of_the_fake_is_the_measured_one(bindings) -> None:
    kind, text = MEASURED["binary_encode"]
    answer = bindings["ldb"].binary_encode("a*b(")
    assert type(answer).__name__ == kind
    assert answer == text


def test_binary_encode_of_the_write_fake_is_the_measured_one() -> None:
    kind, text = MEASURED["binary_encode"]
    answer = fake_samba_write.binary_encode("a*b(")
    assert type(answer).__name__ == kind
    assert answer == text


@pytest.mark.parametrize("fake", (fake_samba, fake_samba_write), ids=("read", "write"))
def test_the_loadparm_of_both_fakes_answers_the_way_the_real_one_does(fake) -> None:
    lp = fake.FakeLoadParm()
    lp.load_default()
    assert repr(lp.get("no such option")) == MEASURED["lp_unknown"]
    assert str(lp.get("realm")).upper() == MEASURED["lp_realm"]


def test_the_read_loadparm_takes_a_share_as_its_second_argument() -> None:
    lp = fake_samba.FakeLoadParm()
    assert repr(lp.get("realm", "")) == MEASURED["lp_realm_with_default"]
    assert isinstance(lp.get("path", "sysvol"), str) is MEASURED["lp_path_sysvol_is_str"]


def test_the_directory_of_the_fake_answers_the_measured_shapes(bindings) -> None:
    ldb = bindings["ldb"]
    db = bindings["samba.samdb"].SamDB(url="sam.ldb", session_info=None, lp=None)
    assert type(db.domain_dn()).__name__ == MEASURED["domain_dn_type"]
    assert not isinstance(db.get_config_basedn(), str)
    message = db.search(
        base=db.domain_dn(),
        scope=ldb.SCOPE_BASE,
        expression="(objectClass=*)",
        attrs=["objectSid", "dSHeuristicsX", "OBJECTSID"],
    )[0]
    assert sorted(message.keys()) == MEASURED["result_keys"]
    assert type(message["objectSid"][0]).__name__ == MEASURED["value_type"]
    assert ("dSHeuristicsX" in message) is MEASURED["missing_attribute_in"]
    with pytest.raises(Exception) as missing:
        message["dSHeuristicsX"]
    assert type(missing.value).__name__ == MEASURED["missing_attribute"]


def test_a_search_under_a_missing_base_raises_the_measured_error(bindings) -> None:
    ldb = bindings["ldb"]
    db = bindings["samba.samdb"].SamDB(url="sam.ldb", session_info=None, lp=None)
    with pytest.raises(ldb.LdbError) as error:
        db.search(
            base="CN=NoSuchNewton," + db.domain_dn(),
            scope=ldb.SCOPE_BASE,
            expression="(objectClass=*)",
        )
    kind, code, message_kind = MEASURED["missing_base"]
    assert type(error.value.args[0]).__name__ == kind
    assert error.value.args[0] == code
    assert type(error.value.args[1]).__name__ == message_kind


def test_every_base_of_the_query_set_exists_in_the_fake_as_on_the_lab_dc() -> None:
    from newton_mcp.ad import queryset

    measured = MEASURED["query_bases"]
    shipped = {query.base for query in queryset.load().queries}
    assert set(measured) == shipped
    assert set(measured.values()) == {"exists"}
    expanded = {
        base.format(
            domain=fake_samba.DOMAIN_DN,
            config=fake_samba.CONFIG_DN,
            schema=fake_samba.SCHEMA_DN,
        )
        for base in measured
    }
    assert expanded == set(fake_samba.BASES)


# ---- the document of the real collector ------------------------------------

#: The document the shipped Samba collector produced on the lab DC on
#: 2026-12-11, read through the audit key (forced command), after the
#: setup of this tree installed it.  The domain has two DCs since
#: 2026-11-12, so its head carries repsFrom.  One edit after the
#: capture: three seeded test objects named after an internal work id
#: are renamed ``labtest-u1``, ``labtest-g1`` and ``labtest-g2``.
REAL_DOCUMENT = json.loads(
    (Path(__file__).parent / "fixtures" / "samba-dc-audit-2026-12-11.json").read_text()
)


def test_the_real_document_is_read_by_the_shipped_query_set() -> None:
    import measured

    document = measured.parse(REAL_DOCUMENT)
    assert document.querysetsha == REAL_DOCUMENT["querysetsha"]
    head = REAL_DOCUMENT["queries"]["domain_head"]["rows"][0]["a"]
    assert "repsFrom" in head
    assert len(REAL_DOCUMENT["queries"]["dc_hosts"]["rows"]) == 2


def _attributes(query: dict) -> set[str]:
    names: set[str] = set()
    for row in query["rows"]:
        names |= set(row.get("a", {}))
    return names


def test_every_row_of_the_fake_names_its_dn_as_the_real_rows_do(bindings) -> None:
    """The real directory answers distinguishedName on every row.

    The fake once answered it on none, so a check reading it passed on
    the fake and was never run on the shape of a real DC.
    """
    from newton_mcp.ad import queryset

    ldb = bindings["ldb"]
    db = bindings["samba.samdb"].SamDB(url="sam.ldb", session_info=None, lp=None)
    context = {
        "domain": fake_samba.DOMAIN_DN,
        "config": fake_samba.CONFIG_DN,
        "schema": fake_samba.SCHEMA_DN,
    }
    checked = 0
    for query in queryset.load().queries:
        real = REAL_DOCUMENT["queries"][query.id]
        if not real["rows"] or "distinguishedName" not in query.attrs:
            continue
        assert "distinguishedName" in _attributes(real), query.id
        scope = ldb.SCOPE_BASE if query.scope == "base" else ldb.SCOPE_SUBTREE
        for message in db.search(
            base=query.base.format(**context),
            scope=scope,
            expression=query.filter,
            attrs=list(query.attrs),
        ):
            assert "distinguishedName" in message, (query.id, str(message.dn))
            checked += 1
    assert checked


def test_a_container_above_an_object_of_the_fake_is_a_base(bindings) -> None:
    """A real directory holds the parent of every object it holds."""
    ldb = bindings["ldb"]
    db = bindings["samba.samdb"].SamDB(url="sam.ldb", session_info=None, lp=None)
    child = next(obj.dn for obj in fake_samba.OBJECTS if obj.dn.count(",") > 3)
    parent = child.split(",", 1)[1]
    db.search(base=parent, scope=ldb.SCOPE_BASE, expression="(objectClass=*)")
    db.search(base="", scope=ldb.SCOPE_SUBTREE, expression="(objectClass=*)")


def test_a_container_above_a_measured_base_is_a_base(bindings) -> None:
    """The parents of measured bases exist, even where the fake holds no object under them."""
    ldb = bindings["ldb"]
    db = bindings["samba.samdb"].SamDB(url="sam.ldb", session_info=None, lp=None)
    for base in (
        "CN=Group Key Distribution Service,CN=Services," + fake_samba.CONFIG_DN,
        "DC=DomainDnsZones," + fake_samba.DOMAIN_DN,
    ):
        db.search(base=base, scope=ldb.SCOPE_BASE, expression="(objectClass=*)")
