# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Layer ``register`` of a bundle: a signed snapshot of an organisation's AI register.

A bundle of scope ``register_snapshot`` holds ``register/snapshot.json``: the
register as it stood when the snapshot was taken. Each entry lists its
current version (``content``, as its ``ai_system`` record hashes it) and,
when a person decided its EU AI Act tier, that decision (``tier.decision``,
the body its ``ai_risk_classification`` record hashes) and, for an override
that needed a second person, the approval (``tier.approval``). Every record
is in the bundle, and the seal (scope ``register_snapshot``, on the
organisation's chain ``register:org``) has their hashes as leaves.

Checks, in order:

1. the manifest's ``subject.register_snapshot`` names this snapshot, and
   ``register/snapshot.json`` hashes (RFC 8785, SHA-256) to its result hash;
2. the seal is this snapshot's (scope ``register_snapshot``, this id), on
   ``register:org``, and its ``seal`` record cites the document by that hash
   (one input of kind ``ai_register_snapshot``);
3. every entry's content hashes to its ``content_sha256``, and its
   ``ai_system`` record, on ``register:<entry id>``, names that hash and
   version; no entry is listed twice;
4. every tier decision and approval hashes to its ``content_sha256``, its
   ``ai_risk_classification`` record on the entry's chain names that
   decision and hash, the body names the entry, an approval approves the
   decision it is listed with, and the tier shown is the one decided;
5. the seal's leaves are exactly those records, in document order (each
   entry's ``ai_system``, ``decision``, ``approval``).

What this proves: each AI system and tier decision listed is the one
Provance recorded on its chain, and the snapshot lists exactly the records
it sealed. It does not prove that the register is complete (an organisation
lists its own systems) or that a tier is right: each tier is a person's
decision, evidence and not legal advice. ``as_computed`` (whether a decision
is current, the proposed tier) is what Provance computed when the snapshot
was taken and is not checked.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from provance_verify.jcs import JCSError, canonicalize

SCOPE = "register_snapshot"
CHAIN_PREFIX = "register:"
ORG_CHAIN = "register:org"
INPUT_KIND = "ai_register_snapshot"
ROLES = ("ai_system", "decision", "approval")
Fail = Callable[[str], None]


def _jcs_hash(value: Any) -> str | None:
    import hashlib

    try:
        return hashlib.sha256(canonicalize(value)).hexdigest()
    except (JCSError, TypeError, ValueError):
        return None


def _record(records: Mapping[str, Mapping[str, Any]], ref: Any) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    held = records.get(str((ref or {}).get("record_id"))) if isinstance(ref, Mapping) else None
    return (held or {}), ((held or {}).get("record") or {})


def check(files: Mapping[str, bytes], manifest: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]],
          seal: Mapping[str, Any], fail: Fail) -> list[str]:
    """Layer ``register`` (module docstring). Returns the summary lines when every check passes."""
    if manifest.get("scope") != SCOPE:
        return []
    failures = 0

    def failed(message: str) -> None:
        nonlocal failures
        failures += 1
        fail(message)

    snapshot_id = manifest.get("scope_id")
    about = (manifest.get("subject") or {}).get(SCOPE)
    if not isinstance(about, Mapping) or about.get("snapshot_id") != snapshot_id:
        failed("the manifest does not name this register snapshot")
        return []
    try:
        document = json.loads(files.get(str(about.get("snapshot_file")), b""))
    except (json.JSONDecodeError, UnicodeDecodeError):
        document = None
    if not isinstance(document, Mapping) or not isinstance(document.get("entries"), list):
        failed(f"{about.get('snapshot_file')} is missing or is not the snapshot")
        return []
    result_hash = _jcs_hash(document)
    if result_hash != about.get("result_sha256") or document.get("snapshot_id") != snapshot_id:
        failed("snapshot.json is not the snapshot that was sealed: its SHA-256 is not the snapshot's result hash")

    # 2. The seal and its record.
    statement = seal.get("statement") or {}
    if statement.get("scope") != SCOPE or statement.get("scope_id") != snapshot_id \
            or statement.get("chain_id") != ORG_CHAIN:
        failed("the seal is not this snapshot's register_snapshot seal on register:org")
    held, record = _record(records, {"record_id": seal.get("ledger_record_id")})
    cited = [i for i in record.get("inputs") or [] if isinstance(i, Mapping) and i.get("kind") == INPUT_KIND]
    if record.get("record_type") != "seal" or held.get("chain_id") != ORG_CHAIN \
            or held.get("record_hash") != seal.get("ledger_record_hash") \
            or [(i.get("id"), i.get("sha256")) for i in cited] != [(snapshot_id, about.get("result_sha256"))]:
        failed("the seal's record does not cite this snapshot's document by its hash")

    # 3 and 4. Entries and their decisions.
    expected: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for item in document["entries"]:
        if not isinstance(item, Mapping):
            failed("an entry of the snapshot is not an object")
            continue
        entry_id = str(item.get("entry_id"))
        chain = f"{CHAIN_PREFIX}{entry_id}"
        if entry_id in seen:
            failed(f"entry {entry_id} is listed twice")
        seen.add(entry_id)
        listed = item.get("records") or {}
        content = item.get("content") or {}
        held, record = _record(records, listed.get("ai_system"))
        subject = record.get("subject") or {}
        if _jcs_hash(content) != item.get("content_sha256") or content.get("entry_id") != entry_id \
                or content.get("version") != item.get("version"):
            failed(f"entry {entry_id}: its content does not match its content hash")
        if record.get("record_type") != "ai_system" or held.get("chain_id") != chain \
                or subject.get("sha256") != item.get("content_sha256") or subject.get("version") != item.get("version") \
                or held.get("record_hash") != (listed.get("ai_system") or {}).get("record_hash") \
                or str(item.get("record_id")) != str((listed.get("ai_system") or {}).get("record_id")):
            failed(f"entry {entry_id}: its ai_system record does not name this version and content")
        expected.append((f"{entry_id}/ai_system", held.get("record_hash")))
        tier = item.get("tier")
        roles = [r for r in ROLES[1:] if r in listed]
        if tier is None:
            if roles:
                failed(f"entry {entry_id}: it lists decision records but no decision")
            continue
        if not isinstance(tier, Mapping) or not isinstance(tier.get("decision"), Mapping):
            failed(f"entry {entry_id}: its tier has no decision")
            continue
        decision_body = tier["decision"].get("body") or {}
        for role in ROLES[1:]:
            given = tier.get(role)
            if given is None:
                if role in listed:
                    failed(f"entry {entry_id}: it lists a {role} record that its tier does not hold")
                continue
            body = given.get("body") or {}
            held, record = _record(records, listed.get(role))
            subject = record.get("subject") or {}
            if _jcs_hash(body) != given.get("content_sha256") or body.get("entry_id") != entry_id:
                failed(f"entry {entry_id}: its {role} does not match its content hash (it was changed)")
            if record.get("record_type") != "ai_risk_classification" or held.get("chain_id") != chain \
                    or subject.get("id") != given.get("classification_id") \
                    or subject.get("sha256") != given.get("content_sha256") \
                    or str(given.get("record_id")) != str((listed.get(role) or {}).get("record_id")) \
                    or held.get("record_hash") != (listed.get(role) or {}).get("record_hash"):
                failed(f"entry {entry_id}: its {role} record does not name this decision")
            if role == "approval" and (body.get("action") != "approve"
                                       or body.get("approves") != tier["decision"].get("classification_id")):
                failed(f"entry {entry_id}: its approval does not approve the decision listed")
            expected.append((f"{entry_id}/{role}", held.get("record_hash")))
        if decision_body.get("action") == "override" and decision_body.get("needs_second_approver") \
                and tier.get("approval") is None:
            failed(f"entry {entry_id}: an override that needed a second person is listed without the approval")
        if tier.get("tier") != decision_body.get("confirmed_tier"):
            failed(f"entry {entry_id}: the tier shown is not the one decided")

    # 5. The seal covers exactly the records, in order.
    leaves = [(leaf.get("key"), leaf.get("record_hash")) for leaf in seal.get("leaves") or []
              if isinstance(leaf, Mapping)]
    if leaves != expected or len(expected) != seal.get("tree_size"):
        failed("the seal's leaves are not exactly the snapshot's records, in its order")

    if failures:
        return []
    return [f"The register snapshot {snapshot_id} lists {len(document['entries'])} AI system(s): each one's "
            "current version and tier decision is the one its record on its register chain names, and the seal "
            "covers exactly those records. Each tier is a person's decision: evidence, not legal advice."]
