"""The staged list keeps rpcd's "@" (rename) and "^" (reorder) marks.

`uci changes` prints neither, so the helper builds the list from the files in
the session's folder and checks it against `uci changes`. The bytes pinned
here were measured with the OpenWrt `uci` that build-uci.sh pins; test_real_uci.py
runs the same against the real program.
"""
import hashlib
import re

import pytest

from conftest import SID

BATCH = b"""set network.r1.note='10.0.0.0/8'
rename network.r1.note=target
rename network.r1=r2
reorder network.r2=0
set network.new=route
add network route
add_list network.lan.dns='192.0.2.1'
del_list network.lan.dns='192.0.2.9'
delete network.r1.target
"""
# what `uci changes` prints, and what the file in the session's folder holds
PRINTED = [
    "network.r1.note='10.0.0.0/8'",
    "network.r1.note='target'",
    "network.r1='r2'",
    "network.r2='0'",
    "network.new='route'",
    "network.{new}='route'",
    "network.lan.dns+='192.0.2.1'",
    "network.lan.dns-='192.0.2.9'",
    "-network.r1.target",
]
FILED = [
    "network.r1.note='10.0.0.0/8'",
    "@network.r1.note='target'",
    "@network.r1='r2'",
    "^network.r2='0'",
    "network.new='route'",
    "+network.{new}='route'",
    "|network.lan.dns='192.0.2.1'",
    "~network.lan.dns='192.0.2.9'",
    "-network.r1.target",
]
# the list Newton seals and shows: "uci changes" with the "@" and "^" kept
MARKED = [
    line if not filed.startswith(("@", "^")) else filed
    for line, filed in zip(PRINTED, FILED)
]
ERROR = ("ERROR: the staged change list does not match uci changes; "
         "the staged changes are discarded\n")


def staged(router, batch=BATCH):
    router.use_rpcd()
    res = router.stage(batch=batch)
    assert (res.rc, res.err) == (0, ""), res
    record = router.root / "tmp/owrt-safe-apply.lock" / f"{SID}.dir"
    return router.root / record.read_text().strip().lstrip("/")


def diff(router):
    return router.direct("diff", SID)


def test_the_pinned_bytes_of_the_batch(router):
    folder = staged(router)
    new = re.search(r"\+network\.(cfg[0-9a-f]+)=", (folder / "network").read_text()).group(1)
    assert (folder / "network").read_text() == "".join(l.format(new=new) + "\n" for l in FILED)
    plain = router.direct("read", "uci", "changes")  # no session: nothing
    assert "network." not in plain.out
    res = diff(router)
    assert (res.rc, res.err) == (0, "")
    assert res.out == "".join(l.format(new=new) + "\n" for l in MARKED)


def test_the_seal_hashes_and_classifies_the_marked_list(router):
    staged(router)
    res = router.seal(SID, 90)
    assert (res.rc, res.err) == (0, "")
    shown = diff(router).outb
    assert f"diff {hashlib.sha256(shown).hexdigest()}" in res.out.splitlines()


def test_every_config_is_read_in_the_order_uci_lists_them(router):
    batch = (b"rename system.a=b\nreorder network.lan=1\n"
             b"rename firewall.z.input=output\nset dhcp.h.name='x'\n")
    folder = staged(router, batch)
    (folder / "unlisted").write_text("@unlisted.a='b'\n")  # no such config: uci skips it
    res = diff(router)
    assert (res.rc, res.err) == (0, "")
    assert res.out.splitlines() == [
        "dhcp.h.name='x'",
        "@firewall.z.input='output'",
        "^network.lan='1'",
        "@system.a='b'",
    ]


def test_a_value_with_newlines_quotes_and_marks(router):
    """A record goes on over several lines; a continuation line is no mark."""
    quoted = "'" + "a'b\n@c.d='e'\n^f'".replace("'", "'\\''") + "'"
    text = (f"network.lan.note={quoted}\n|network.lan.dns='x\ny'\n"
            "@network.lan.note='seen'\n")
    folder = staged(router, b"set network.lan.note=x\n")
    (folder / "network").write_text(text)  # the stage takes one line per change
    res = diff(router)
    assert (res.rc, res.err) == (0, "")
    assert res.out == (f"network.lan.note={quoted}\nnetwork.lan.dns+='x\ny'\n"
                       "@network.lan.note='seen'\n")


def dropped(router):
    return (not (router.root / "tmp/owrt-safe-apply.lock").exists()
            and SID not in (router.root / "control/sessions").read_text())


def lying_uci(router, folder):
    """`uci changes` prints a line the files do not hold."""
    (router.root / "bin/uci").unlink()
    router.write("bin/uci", "#!/usr/bin/busybox sh\necho \"network.other='1'\"\n", mode=0o755)


def a_link(router, folder):
    target = router.root / "control/elsewhere"
    target.write_text((folder / "network").read_text())
    (folder / "network").unlink()
    (folder / "network").symlink_to(target)


def an_open_quote(router, folder):
    with (folder / "network").open("a") as f:
        f.write("network.lan.x='\n")


@pytest.mark.parametrize("spoil", [lying_uci, a_link, an_open_quote])
@pytest.mark.parametrize("verb", ["diff", "named"])
def test_a_list_that_cannot_be_matched_is_refused_and_dropped(router, verb, spoil):
    """Never the unmarked list: one fixed error, and the stage is gone."""
    spoil(router, staged(router))
    res = router.direct(verb, SID)
    assert (res.rc, res.out, res.err) == (1, "", ERROR)
    assert dropped(router)


def test_seal_refuses_a_list_that_cannot_be_matched(router):
    lying_uci(router, staged(router))
    res = router.seal(SID, 90)
    assert (res.rc, res.out) == (1, "")
    assert res.err == ERROR
    assert dropped(router)


def test_check_staged_refuses_a_list_that_cannot_be_matched(router):
    lying_uci(router, staged(router))
    res = router.direct("check-staged", SID)
    assert (res.rc, res.out) == (0, "fw4 not-checked changes-mismatch\n")
    assert dropped(router)


@pytest.mark.parametrize("verb", ["diff", "named", "check-staged"])
def test_an_applied_change_is_never_dropped(router, verb):
    """The rollback record of an applied change stays; only the read is refused."""
    lying_uci(router, staged(router))
    applied = router.root / "tmp/owrt-safe-apply.lock" / f"{SID}.applied"
    applied.write_text("up 500\n")
    res = router.direct(verb, SID)
    if verb == "check-staged":
        assert (res.rc, res.out) == (0, "fw4 not-checked changes-mismatch\n")
    else:
        assert (res.rc, res.out, res.err) == (
            1, "", "ERROR: the staged change list does not match uci changes\n")
    assert applied.exists()
    assert not dropped(router)


def test_a_list_delete_by_index_is_an_ordinary_change(router):
    """`delete x.y.z=0` is filed with the index and listed without it."""
    folder = staged(router, b"delete network.lan.dns=0\n")
    assert (folder / "network").read_text() == "-network.lan.dns='0'\n"
    res = diff(router)
    assert (res.rc, res.out, res.err) == (0, "-network.lan.dns\n", "")
