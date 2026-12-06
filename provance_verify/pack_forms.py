# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""The evidence pack in standard forms: its in-toto Statement and its OSCAL documents (Record Spec 14, 9.16, SPEC-007, SPEC-010).

Bundles of scope ``evidence_pack`` made from Provance's 2026-12 release on
carry, among the documents the signed manifest lists, the pack in two
standard forms. Both are optional for a verifier: a bundle without them
verifies as before. When the manifest lists one, its SHA-256 is checked
with the other documents, and here what it says is checked against the pack:

- ``pack/pack.intoto.json``: a DSSE envelope (payload type
  ``application/vnd.in-toto+json``) around an in-toto Statement v1 with the
  predicate type ``https://provancelabs.org/attestations/evidence-pack/v1``.
  The envelope's signature verifies with the key it names from **your** key
  set (at the manifest's ``created_at``, as every envelope of the bundle);
  its only subject is ``provance:evidence_pack/<pack id>`` with the pack's
  result hash; its predicate is exactly what the pack and the manifest say
  (:func:`expected_predicate`).
- ``pack/oscal-assessment-results.json`` (OSCAL 1.1.2 Assessment Results):
  its metadata names this pack and result hash; it has one finding per
  section and evidence-view row, whose ``evidence-status`` prop is the
  section's status and whose objective state follows from it by
  :data:`OSCAL_STATE`; one observation per cited record, with the record's
  hash; ``pack/oscal-assessment-plan.json`` reviews exactly the pack's
  sections.

Props are in the namespace ``https://provancelabs.org/ns/oscal``.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from provance_verify import keys as keyset

EVIDENCE_PACK_PREDICATE = "https://provancelabs.org/attestations/evidence-pack/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
INTOTO_FILE = "pack/pack.intoto.json"
OSCAL_AR_FILE = "pack/oscal-assessment-results.json"
OSCAL_AP_FILE = "pack/oscal-assessment-plan.json"
OSCAL_NAMESPACE = "https://provancelabs.org/ns/oscal"
SECTION_GROUPS = ("sections", "evidence_view")
# The pack's status -> the OSCAL objective status (state, reason).
OSCAL_STATE = {
    "evidenced": ("satisfied", "pass"),
    "not_applicable": ("satisfied", "other"),
    "partly_evidenced": ("not-satisfied", "fail"),
    "gap": ("not-satisfied", "fail"),
    "provider_statement": ("not-satisfied", "other"),
}

Fail = Callable[[str], None]


def _pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def expected_predicate(result: Mapping[str, Any], about: Mapping[str, Any]) -> dict[str, Any]:
    """The predicate an evidence-pack Statement must carry for this pack (``about``: the manifest's subject)."""
    return {
        "pack": {
            "pack_id": about.get("pack_id"), "pack_type": about.get("pack_type"),
            "created_at": about.get("created_at"), "result_type": result.get("type"),
            "result_sha256": about.get("result_sha256"), "input_sha256": about.get("input_sha256"),
            "assembler_version": result.get("assembler_version"),
        },
        "catalogue": dict(_map(result.get("catalogue"))),
        "record": {"record_type": "evidence_pack", "record_id": about.get("ledger_record_id")},
        "totals": dict(_map(result.get("totals"))),
        **{group: [{"id": _map(s).get("id"), "status": _map(s).get("status")} for s in result.get(group) or []]
           for group in SECTION_GROUPS},
        "citations": len(result.get("citations") or []),
    }


def check_intoto(data: bytes, result: Mapping[str, Any], about: Mapping[str, Any],
                 trusted_keys: Mapping[str, keyset.TrustedKey], signed_at: str | None, fail: Fail) -> str | None:
    """The pack's in-toto Statement (module docstring). Returns the summary line when it checks out."""
    try:
        envelope = json.loads(data)
        payload = base64.b64decode(envelope["payload"], validate=True)
        (signature,) = envelope["signatures"]
        sig = base64.b64decode(signature["sig"], validate=True)
        statement = json.loads(payload)
    except (json.JSONDecodeError, KeyError, ValueError, TypeError):
        fail(f"{INTOTO_FILE} cannot be read as a DSSE envelope around an in-toto Statement")
        return None
    check = keyset.verify_bytes(str(signature.get("keyid")), sig, _pae(str(envelope.get("payloadType", "")), payload),
                                trusted_keys, signed_at=signed_at)
    if not check.valid or envelope.get("payloadType") != DSSE_PAYLOAD_TYPE:
        fail(f"{INTOTO_FILE}: signature {check.reason}")
        return None
    if not isinstance(statement, Mapping) or statement.get("_type") != STATEMENT_TYPE \
            or statement.get("predicateType") != EVIDENCE_PACK_PREDICATE:
        fail(f"{INTOTO_FILE} is not an in-toto Statement v1 of the evidence-pack predicate")
        return None
    subject = [{"name": f"provance:evidence_pack/{about.get('pack_id')}",
                "digest": {"sha256": about.get("result_sha256")}}]
    ok = True
    if statement.get("subject") != subject:
        fail(f"{INTOTO_FILE}: its subject is not this pack and its result hash")
        ok = False
    if statement.get("predicate") != expected_predicate(result, about):
        fail(f"{INTOTO_FILE}: its predicate does not agree with the pack")
        ok = False
    if not ok:
        return None
    return (f"The pack's in-toto Statement ({EVIDENCE_PACK_PREDICATE}) is signed by key {check.key_id} in your key "
            "set and agrees with the pack.")


def _props(item: Mapping[str, Any]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for prop in item.get("props") or []:
        if isinstance(prop, Mapping) and prop.get("ns") == OSCAL_NAMESPACE:
            found.setdefault(str(prop.get("name")), []).append(str(prop.get("value")))
    return found


def _rows(result: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [_map(row) for group in SECTION_GROUPS for row in result.get(group) or []]


def _control_ids(document: Mapping[str, Any]) -> list[str]:
    return [str(_map(c).get("control-id")) for selection in _map(document.get("reviewed-controls"))
            .get("control-selections") or [] for c in _map(selection).get("include-controls") or []]


def check_oscal(files: Mapping[str, bytes], listed: Sequence[str], result: Mapping[str, Any],
                about: Mapping[str, Any], fail: Fail) -> str | None:
    """The pack's OSCAL documents, when listed (module docstring). Returns the summary line when they check out."""
    if OSCAL_AR_FILE not in listed and OSCAL_AP_FILE not in listed:
        return None
    rows = _rows(result)
    section_ids = [str(row.get("id")) for row in rows]
    failures = 0

    def failed(message: str) -> None:
        nonlocal failures
        failures += 1
        fail(message)

    documents: dict[str, Mapping[str, Any]] = {}
    for path, root in ((OSCAL_AR_FILE, "assessment-results"), (OSCAL_AP_FILE, "assessment-plan")):
        if path not in listed:
            failed(f"the bundle lists one OSCAL document of the pack without the other ({path} is missing)")
            continue
        try:
            documents[path] = _map(json.loads(files.get(path, b"")).get(root))
        except (json.JSONDecodeError, AttributeError):
            documents[path] = {}
        doc = documents[path]
        meta = _props(_map(doc.get("metadata")))
        if not doc or meta.get("pack-id") != [about.get("pack_id")] \
                or meta.get("result-sha256") != [about.get("result_sha256")]:
            failed(f"{path} is not an OSCAL {root} document naming this pack and its result hash")
    plan = documents.get(OSCAL_AP_FILE)
    if plan and _control_ids(plan) != section_ids:
        failed(f"{OSCAL_AP_FILE} does not review exactly the pack's sections")
    ar = documents.get(OSCAL_AR_FILE)
    if ar:
        results = ar.get("results") if isinstance(ar.get("results"), list) else []
        if len(results) != 1:
            failed(f"{OSCAL_AR_FILE} does not hold exactly one result")
        else:
            one = _map(results[0])
            if _control_ids(one) != section_ids:
                failed(f"{OSCAL_AR_FILE} does not review exactly the pack's sections")
            findings = [_map(f) for f in one.get("findings") or []]
            by_target = {str(_map(f.get("target")).get("target-id")): f for f in findings}
            if len(findings) != len(rows) or set(by_target) != set(section_ids):
                failed(f"{OSCAL_AR_FILE} does not have exactly one finding per section")
            for row in rows:
                finding = by_target.get(str(row.get("id")))
                if finding is None:
                    continue
                target = _map(finding.get("target"))
                status = _map(target.get("status"))
                want = OSCAL_STATE.get(str(row.get("status")))
                if _props(finding).get("evidence-status") != [row.get("status")] \
                        or _props(target).get("evidence-status") != [row.get("status")] \
                        or (status.get("state"), status.get("reason")) != want:
                    failed(f"{OSCAL_AR_FILE}: the finding for section {row.get('id')} does not state its status "
                           f"{row.get('status')!r}")
            observed = {}
            for obs in one.get("observations") or []:
                links = [str(_map(e).get("href")) for e in _map(obs).get("relevant-evidence") or []]
                for href in links:
                    observed[href.removeprefix("provance:record/")] = _props(_map(obs)).get("record-hash")
            citations = [_map(c) for c in result.get("citations") or []]
            if len(one.get("observations") or []) != len(citations) or any(
                    observed.get(str(c.get("key"))) != [c.get("record_hash")] for c in citations):
                failed(f"{OSCAL_AR_FILE} does not observe exactly the records the pack cites, with their hashes")
    if failures:
        return None
    return (f"The pack's OSCAL Assessment Results and Plan agree with it: {len(rows)} finding(s) with the pack's "
            f"statuses, {len(result.get('citations') or [])} observation(s) with the cited records' hashes.")
