"""Canonical Newton plan identity.

A persisted plan record carries the identity fields listed in
``PLAN_HASH_FIELDS`` plus ``created_at``, the router-derived facts
``manifest_checks`` / ``manifest_checks_auto``, the risk word ``risk``
and the computed ``plan_hash``.

The plan hash covers every field in ``PLAN_HASH_FIELDS`` (the sealed
probe list, the router's plan digest, the agent's explanation, the
wall-clock of the last live stage on the device, and the displayed
router facts ``reasons``, ``router_profile``, ``router_leash``,
``router_sections`` and ``router_requires_approval``) and the
staged-config check result ``staged_check``.  It also covers
``consent_basis`` when the record carries it: the basis says
WHO consented to the plan -- the owner in the chat, or a live grant --
so it is part of what an approval binds.  It covers ``grant_eligible``
when the record carries it: an edited yes must not verify.  It covers
``checks`` too when the record carries it: the list of checks says what
Newton checks after the change, so it is part of the sealed plan.  It
covers ``recipe`` too when the record carries it: the recipe says which
file the plan came from, and the owner approved that recipe.  It covers
``blast_radius`` and, with it, ``backup_path`` when the record carries
the block: the owner is shown both.  Creation time and
any non-listed bookkeeping are metadata.  Canonical JSON uses
lexicographically sorted keys, no insignificant whitespace, UTF-8 text,
and JSON's normal escaping rules with non-ASCII characters left
unescaped.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any


PLAN_HASH_FIELDS = (
    "device",
    "host",
    "session_id",
    "uci_batch",
    "diff",
    "probes",
    "timeout_s",
    "base_hash",
    "requires_approval",
    "router_digest",
    # the agent's explanation and the owner's chat yes are part of
    # what an approval binds.  Editing either on a stored record, or
    # approving a plan whose explanation later changed, must not verify.
    "explanation",
    "owner_confirmed_in_chat",
    # staged_at is the wall-clock of the LAST live stage on the
    # device; approve.py uses it to compute the router's stage window.
    # Editing only the timestamp on a stored record must invalidate the
    # hash, otherwise a future staged_at silently bypasses the
    # host-side expiry check.
    "staged_at",
    # the displayed risk reasons and the router-derived facts
    # (profile, leash, sections, the router's "approval required" flag)
    # are bound by the plan hash.  newton-approve prints them
    # (approve.py:319, 472, 507-510) so an edited plan file can swap
    # what the operator sees after the fact.  Editing any of these on a
    # stored record -- or trying to apply one written before this
    # change -- must invalidate the hash; no compatibility path.
    "reasons",
    "router_leash",
    "router_profile",
    "router_sections",
    "router_requires_approval",
    # The result of the check of the STAGED config (fw4 check on the staged
    # files, plus the list of touched packages nothing could check).  An approval
    # binds to it: a plan that was not checked cannot be swapped for one that was.
    "staged_check",
)


def canonical_plan_json(record: Mapping[str, Any]) -> str:
    """Return the one canonical JSON representation used for plan identity."""
    missing = [field for field in PLAN_HASH_FIELDS if field not in record]
    if missing:
        raise ValueError(f"plan record is missing: {', '.join(missing)}")
    payload = {field: record[field] for field in PLAN_HASH_FIELDS}
    # The consent basis says WHO consented to this plan -- the
    # owner in the chat, or a live grant.  When the record carries it, it
    # is part of the identity, so a stored record cannot be edited from
    # "grant" to "chat" (or back) and still verify.  A record WITHOUT
    # the key is an old-style record (the owner confirmed in chat): its
    # canonical payload must not grow, or every plan already on disk
    # would stop verifying.
    if "consent_basis" in record:
        payload["consent_basis"] = record["consent_basis"]
    # Whether an easy grant may approve the plan, as the planner read it
    # from the router's seal.  Bound when present, like the consent basis:
    # a record written before the key keeps its hash.
    if "grant_eligible" in record:
        payload["grant_eligible"] = record["grant_eligible"]
    # The list of checks says what Newton checks after the change, and
    # it is part of the sealed plan: a record whose checks were edited
    # on disk says something else than the owner approved.  Only the
    # no-install record carries the key (the installed and the vendor
    # plans carry their own lists), so the payload of the other records
    # must not grow either.
    if "checks" in record:
        payload["checks"] = record["checks"]
    # The recipe a plan came from: its id, its version, its title, its
    # risk and the hash of the file it was read from.  An approval binds
    # to the recipe the owner saw, so a stored record whose recipe was
    # edited must not verify.  A record WITHOUT the key is an old-style
    # record: its canonical payload must not grow, or every plan already
    # on disk would stop verifying.
    if "recipe" in record:
        payload["recipe"] = record["recipe"]
    # The blast radius (1.6.6): the lines the owner is shown about what
    # depends on the change, and with them the backup path the recovery
    # card prints.  Design ruling 4: both are bound when
    # present.  The backup path is bound only together with the block:
    # every record on disk already carries an unbound backup_path, and
    # binding it alone would stop all of them verifying.
    if "blast_radius" in record:
        payload["blast_radius"] = record["blast_radius"]
        payload["backup_path"] = record.get("backup_path")
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def compute_plan_hash(record: Mapping[str, Any]) -> str:
    """Return lowercase SHA-256 of UTF-8 encoded canonical plan JSON."""
    return hashlib.sha256(canonical_plan_json(record).encode("utf-8")).hexdigest()


#: The router facts the digest of a no-install record binds.
ROUTER_DIGEST_FIELDS = (
    "router_leash",
    "base_hash",
    "ops",
    "section_types",
    "risk",
)


def router_digest(record: Mapping[str, Any]) -> str:
    """The digest that binds the router facts of a no-install record.

    The plan hash does not cover the ops, so this is what binds them.
    The digest covers the leash, the base hash and the ops, and also
    the two facts the apply reads from the router again: the type of
    every section the change touches and the risk the policy gave the
    change.  A record whose types or risk were edited on disk does not
    verify against this digest, and the apply recomputes both from the
    router anyway.

    The function lives here, and not in the flow that writes the
    record, because the approval dialog has to check the digest too
    and it may not import the flow (the flow imports the server).
    """
    payload = {field: record.get(field) for field in ROUTER_DIGEST_FIELDS}
    canonical = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
