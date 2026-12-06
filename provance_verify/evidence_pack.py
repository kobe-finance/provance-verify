# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Layer ``evidence_pack`` of a bundle: a technical-file evidence pack and the records it cites.

A bundle of scope ``evidence_pack`` holds an evidence pack assembled by
Provance Engine for an EU AI Act (Annex IV) or Cyber Resilience Act (Annex
VII) technical file: ``pack/pack.json`` (the pack's result: sections, their
status, evidence, citations and gaps), ``pack/statements.json`` (the
provider's own statements, verbatim, with their SHA-256), the documents
rendered from it (``pack/document.md``, ``.html``, ``.docx``, ``.pdf``,
whose SHA-256 the signed manifest lists), every record the pack cites, and
the pack's seal, whose leaves are the cited records' hashes in citation order.

**Legacy lines.** Engine artefact versions, approvals, the Concept Prompt and
intake are *format-1* records: their hash is SHA-256 over
``prev_hash|project_id|record_type|subject_id|content_sha256|details|created_at_utc``
(``details`` is the database's own JSON text, given verbatim). A pack that
cites one carries it as a line in ``legacy/<chain>.jsonl`` (the manifest's
chain entry names the file). Every line is checked here: its fields have the
shapes that make the hashed text split back into them one way only (only
``details`` may hold a ``|``), its hash recomputes from them, it is the leaf
at its position in the chain the checkpoint signed, and its ``prev_hash`` is
the leaf before it.

Checks of the pack, in order:

1. the manifest's ``subject.evidence_pack`` names this pack and its result;
2. ``pack/pack.json`` hashes (RFC 8785, SHA-256) to the result hash, and the
   ``evidence_pack`` record in the bundle names exactly that hash, this
   pack, its input hash, its seal (record and root) and its statements;
3. every provider statement's text hashes to its ``text_sha256``, the
   statements are exactly the ones the sections name, and each was written
   for the section that shows it or, for a section that shares another's
   statement (``statement_from``: the CRA's Annex I Part II(5) to (7) show
   Annex VII 2(b)'s), for the section it names, which shows the same
   statement;
4. every citation resolves to a record in the bundle with the same hash and
   type (format 2 by record id; format 1 by chain and sequence, a legacy
   line), every ``[[record:<key>]]`` in the pack is in its citation index,
   and each section's facts cite exactly its evidence, in order;
5. the seal is the pack's (scope ``evidence_pack``, this pack's id) and its
   leaves are exactly the cited records, in citation order; a history kind
   that states earlier records (``earlier``: chain, record type, count; the
   pack cites only its latest records) cites at least one record of that
   type on that chain, and the count is no more than the records the chain
   holds before the oldest one cited (its position: the chain's leaves are
   in the bundle);
6. each section's status follows from its evidence and statement by the
   published status rule, and the totals add up;
7. each document listed in the manifest's subject is in the bundle with that
   SHA-256, and the Markdown and HTML documents name the pack and its result
   hash;
8. when the manifest lists ``pack/pack.intoto.json`` (bundles made since
   SPEC-010): the pack's in-toto Statement (predicate ``evidence-pack/v1``)
   is signed by a key in your key set and agrees with the pack
   (:mod:`provance_verify.pack_forms`);
9. when it lists the OSCAL Assessment Results and Plan (SPEC-007): both name
   this pack, review exactly its sections, state each section's status and
   observe exactly the cited records with their hashes.

What this proves: the pack is the one Provance recorded and sealed, every
fact it states is a record on a timestamped chain, and its statuses follow
from them. It does not prove that the provider's statements are true: they
are labelled as the provider's and only their hashes are checked.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from provance_verify import keys as keyset
from provance_verify import pack_forms
from provance_verify.jcs import JCSError, canonicalize

SCOPE = "evidence_pack"
STATUSES = ("evidenced", "partly_evidenced", "provider_statement", "not_applicable", "gap")
CITATION = re.compile(r"\[\[record:(?P<key>[A-Za-z0-9][A-Za-z0-9_.:@-]{0,199})\]\]")
OPENER = re.compile(r"\[\[record:", re.IGNORECASE)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UUID_TEXT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_RECORD_TYPE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CREATED_AT_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}$")

Fail = Callable[[str], None]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _jcs_hash(value: Any) -> str | None:
    try:
        return _sha256(canonicalize(value))
    except JCSError:
        return None


# ---------------------------------------------------------------------------
# Legacy lines (format-1 records)
# ---------------------------------------------------------------------------


def legacy_fields_unambiguous(line: Mapping[str, Any]) -> bool:
    """Whether a format-1 line's hashed text splits back into its fields one way only."""
    prev, content = line.get("prev_hash"), line.get("content_sha256")
    return bool(
        (prev is None or (isinstance(prev, str) and _HEX64.match(prev)))
        and isinstance(line.get("project_id"), str) and _UUID_TEXT.match(line["project_id"])
        and isinstance(line.get("record_type"), str) and _RECORD_TYPE.match(line["record_type"])
        and isinstance(line.get("subject_id"), str) and "|" not in line["subject_id"]
        and (content is None or (isinstance(content, str) and (content == "" or _HEX64.match(content))))
        and isinstance(line.get("details"), str)
        and isinstance(line.get("created_at_utc"), str) and _CREATED_AT_UTC.match(line["created_at_utc"])
        and line.get("chain_id") == f"engine:{line.get('project_id')}"
    )


def legacy_hash(line: Mapping[str, Any]) -> str:
    """The format-1 record hash of a legacy line (the rule in the module docstring)."""
    material = "|".join([
        line.get("prev_hash") or "", line["project_id"], line["record_type"], line["subject_id"],
        line.get("content_sha256") or "", line["details"], line["created_at_utc"],
    ])
    return _sha256(material.encode("utf-8"))


def read_legacy(files: Mapping[str, bytes], manifest: Mapping[str, Any], leaves_of: Mapping[str, list[bytes]],
                fail: Fail) -> dict[tuple[str, int], dict[str, Any]]:
    """Every legacy line of the bundle that checks out, by (chain, sequence); each that does not is a failure."""
    lines: dict[tuple[str, int], dict[str, Any]] = {}
    for chain in manifest.get("chains") or []:
        path = chain.get("legacy_file")
        if not path:
            continue
        chain_id = chain.get("chain_id")
        leaves = leaves_of.get(chain_id) or []
        if path not in files:
            fail(f"{chain_id}: its legacy file {path} is missing")
            continue
        raw = files[path].decode("utf-8", errors="replace").splitlines()
        if len(raw) != chain.get("legacy_records_included"):
            fail(f"{chain_id}: {len(raw)} legacy line(s), the manifest says {chain.get('legacy_records_included')}")
        for number, text in enumerate(raw, 1):
            try:
                line = json.loads(text)
                position, seq = int(line["position"]), int(line["seq"])
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                fail(f"{chain_id} legacy line {number} is not a format-1 record line")
                continue
            label = f"format-1 record {chain_id}@{seq}"
            if line.get("format_version") != 1 or line.get("chain_id") != chain_id \
                    or not legacy_fields_unambiguous(line):
                fail(f"{label}: its fields are not a format-1 record of {chain_id} that can be read one way only")
                continue
            if legacy_hash(line) != line.get("record_hash"):
                fail(f"{label} ({line.get('record_type')}): its content does not match its hash (it was changed)")
                continue
            if not 0 <= position < len(leaves) or leaves[position].hex() != line["record_hash"]:
                fail(f"{label} is not on {chain_id} at position {position}")
                continue
            before = leaves[position - 1].hex() if position > 0 else None
            if line.get("prev_hash") != before:
                fail(f"{label} does not link to the record before it")
                continue
            lines[(chain_id, seq)] = line
    return lines


# ---------------------------------------------------------------------------
# The pack
# ---------------------------------------------------------------------------


def _key(citation: Mapping[str, Any]) -> str:
    if citation.get("format_version") == 2:
        return str(citation.get("record_id"))
    return f"{citation.get('chain_id')}@{citation.get('seq')}"


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def expected_status(section: Mapping[str, Any]) -> str:
    """A section's status by the published rule, from its evidence, statement and gaps."""
    statement = section.get("statement") or {}
    kind = statement.get("kind")
    if kind == "not_applicable":
        return "not_applicable"
    if section.get("provider_only"):
        return "provider_statement" if kind else "gap"
    evidence = section.get("evidence") or []
    required = [e for e in evidence if e.get("required")]
    any_records = any(e.get("citations") for e in evidence)
    full = all(e.get("citations") for e in required) if required else any_records
    outstanding = kind is None and any(g.get("code") == "provider_supplies" for g in section.get("gaps") or [])
    if any_records and full and not outstanding:
        return "evidenced"
    if any_records:
        return "partly_evidenced"
    return "provider_statement" if kind else "gap"


def _totals(sections: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    totals = {status: sum(1 for s in sections if s.get("status") == status) for status in STATUSES}
    totals["sections"] = len(sections)
    totals["filled_from_evidence"] = totals["evidenced"] + totals["partly_evidenced"]
    return totals


def _earlier_fits(earlier: Mapping[str, Any], evidence: Mapping[str, Any], index: Mapping[str, Mapping[str, Any]],
                  records: Mapping[str, Mapping[str, Any]], legacy: Mapping[tuple[str, int], Mapping[str, Any]]) -> bool:
    """Whether a history kind's stated earlier records can be on its chain before the oldest record it cites."""
    count = earlier.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        return False
    positions = []
    for cited in evidence.get("citations") or []:
        c = index.get(str(cited.get("key"))) or {}
        if c.get("chain_id") != earlier.get("chain_id") or c.get("record_type") != earlier.get("record_type"):
            continue
        if c.get("format_version") == 2:
            held = records.get(str(c.get("record_id")))
        else:
            held = legacy.get((str(c.get("chain_id")), int(c.get("seq") or -1)))
        if held is not None and isinstance(held.get("position"), int):
            positions.append(held["position"])
    return bool(positions) and count <= min(positions)


def check(files: Mapping[str, bytes], manifest: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]],
          legacy: Mapping[tuple[str, int], Mapping[str, Any]], seal: Mapping[str, Any], fail: Fail, *,
          trusted_keys: Mapping[str, keyset.TrustedKey]) -> list[str]:
    """Layer ``evidence_pack`` (module docstring). Returns the summary lines when every check passes."""
    if manifest.get("scope") != SCOPE:
        return []
    failures = 0

    def failed(message: str) -> None:
        nonlocal failures
        failures += 1
        fail(message)

    about = (manifest.get("subject") or {}).get(SCOPE)
    if not isinstance(about, Mapping) or about.get("pack_id") != manifest.get("scope_id"):
        failed("the manifest does not describe this evidence pack")
        return []
    pack_id = about["pack_id"]

    # 2. The pack and its record.
    try:
        result = json.loads(files.get(str(about.get("pack_file")), b""))
    except json.JSONDecodeError:
        result = None
    if not isinstance(result, Mapping):
        failed(f"{about.get('pack_file')} is missing or is not the pack")
        return []
    result_hash = _jcs_hash(result)
    if result_hash != about.get("result_sha256"):
        failed("pack.json is not the pack that was recorded: its SHA-256 is not the pack's result hash")
    pack_record = records.get(str(about.get("ledger_record_id")))
    record = (pack_record or {}).get("record") or {}
    subject = record.get("subject") or {}
    outcome = record.get("outcome") or {}
    if pack_record is None or record.get("record_type") != SCOPE or subject.get("id") != pack_id \
            or subject.get("sha256") != result_hash or pack_record.get("record_hash") != about.get("ledger_record_hash"):
        failed("the evidence_pack record does not name this pack and its result")
    if outcome.get("input_sha256") != about.get("input_sha256") or result.get("input_sha256") != about.get("input_sha256"):
        failed("the pack's input hash is not the one its record names")
    if outcome.get("merkle_root") != seal.get("merkle_root"):
        failed("the evidence_pack record names another seal")
    refs = record.get("inputs") or []
    if not any(r.get("kind") == "record:seal" and r.get("id") == seal.get("ledger_record_id")
               and r.get("sha256") == seal.get("ledger_record_hash") for r in refs):
        failed("the evidence_pack record does not cite the pack's seal record")

    # 3. Statements.
    sections = list(result.get("sections") or [])
    view = list(result.get("evidence_view") or [])
    named = {(s["statement_id"], s.get("version"), s.get("kind"), s.get("text_sha256"))
             for section in [*sections, *view] if isinstance(s := section.get("statement"), Mapping)}
    try:
        statements = json.loads(files.get(str(about.get("statements_file")), b"")).get("statements") or []
    except (json.JSONDecodeError, AttributeError):
        statements = None
    if statements is None:
        failed(f"{about.get('statements_file')} is missing or is not the pack's statements")
        statements = []
    for s in statements:
        if not isinstance(s.get("text"), str) or _sha256(s["text"].encode("utf-8")) != s.get("text_sha256"):
            failed(f"provider statement {s.get('statement_id')} ({s.get('section_id')}): its text does not match "
                   "its SHA-256 (it was changed)")
    given = {(s.get("statement_id"), s.get("version"), s.get("kind"), s.get("text_sha256")) for s in statements}
    if given != named:
        failed("the provider statements are not the ones the pack's sections name")
    recorded = {(r.get("id"), r.get("version"), r.get("sha256")) for r in refs if r.get("kind") == "evidence_statement"}
    if recorded != {(sid, version, digest) for sid, version, _, digest in named}:
        failed("the evidence_pack record names other provider statements")
    written_for = {s.get("statement_id"): s.get("section_id") for s in statements}
    shown = {section.get("id"): section.get("statement") for section in [*sections, *view]}
    for section in [*sections, *view]:
        statement = section.get("statement")
        if not isinstance(statement, Mapping):
            continue
        source = section.get("statement_from") or section.get("id")
        if written_for.get(statement.get("statement_id")) != source or (
                source != section.get("id") and shown.get(source) != statement):
            failed(f"section {section.get('id')}: its provider statement was written for another section")

    # 4. Citations.
    citations = list(result.get("citations") or [])
    index: dict[str, Mapping[str, Any]] = {}
    for c in citations:
        key = str(c.get("key"))
        index[key] = c
        if key != _key(c):
            failed(f"citation {key} does not name its record")
            continue
        if c.get("format_version") == 2:
            held = records.get(str(c.get("record_id")))
            body = (held or {}).get("record") or {}
            ok = held is not None and held.get("record_hash") == c.get("record_hash") \
                and body.get("record_type") == c.get("record_type") and body.get("chain_id") == c.get("chain_id") \
                and (c.get("subject_sha256") is None or (body.get("subject") or {}).get("sha256") == c.get("subject_sha256"))
        elif c.get("format_version") == 1:
            held = legacy.get((str(c.get("chain_id")), int(c.get("seq") or -1)))
            ok = held is not None and held.get("record_hash") == c.get("record_hash") \
                and held.get("record_type") == c.get("record_type") and held.get("subject_id") == c.get("subject_id") \
                and (c.get("subject_sha256") is None or held.get("content_sha256") == c.get("subject_sha256"))
        else:
            ok = False
        if not ok:
            failed(f"citation {key} ({c.get('record_type')}) does not resolve to a record in this bundle with that hash")
    for text in _strings({k: v for k, v in result.items() if k != "citations"}):
        well_formed = {m.start() for m in CITATION.finditer(text)}
        if any(m.start() not in well_formed for m in OPENER.finditer(text)):
            failed("the pack holds a malformed citation")
        for match in CITATION.finditer(text):
            if match.group("key") not in index:
                failed(f"the pack cites {match.group('key')}, which is not in its citation index")
    for section in [*sections, *view]:
        keys = [c.get("key") for e in section.get("evidence") or [] for c in e.get("citations") or []]
        cited = [m.group("key") for line in section.get("lines") or [] for m in CITATION.finditer(str(line))]
        if cited != keys or any(k not in index for k in keys):
            failed(f"section {section.get('id')}: its facts do not cite exactly its evidence")

    # 5a. A history kind's earlier records fit on its chain before the oldest record it cites.
    for section in [*sections, *view]:
        for evidence in section.get("evidence") or []:
            for earlier in evidence.get("earlier") or []:
                if not _earlier_fits(earlier, evidence, index, records, legacy):
                    failed(f"section {section.get('id')}: {evidence.get('kind')} states {earlier.get('count')!r} "
                           f"earlier record(s) on {earlier.get('chain_id')}, more than the chain holds before the "
                           "oldest record it cites")

    # 5. The seal covers exactly the cited records.
    statement = seal.get("statement") or {}
    leaves = [(leaf.get("key"), leaf.get("record_hash")) for leaf in seal.get("leaves") or []]
    if statement.get("scope") != SCOPE or statement.get("scope_id") != pack_id or seal.get("leaf_kind") != "record_hash" \
            or leaves != [(c.get("key"), c.get("record_hash")) for c in citations] \
            or seal.get("tree_size") != len(citations):
        failed("the seal does not cover exactly the records the pack cites, in citation order")

    # 6. Statuses and totals.
    for section in [*sections, *view]:
        if section.get("status") not in STATUSES or section.get("status") != expected_status(section):
            failed(f"section {section.get('id')}: its status {section.get('status')!r} does not follow from its "
                   f"evidence and statement ({expected_status(section)!r})")
    if dict(result.get("totals") or {}) != _totals(sections) \
            or (view and dict(result.get("evidence_view_totals") or {}) != _totals(view)):
        failed("the pack's totals do not add up")

    # 7. Documents.
    documents = about.get("documents") or []
    if not documents:
        failed("the bundle lists no document of the pack")
    for doc in documents:
        data = files.get(str(doc.get("path")))
        if data is None or _sha256(data) != doc.get("sha256"):
            failed(f"{doc.get('path')} is not the document the manifest lists")
        elif str(doc.get("path")).endswith((".md", ".html")):
            text = data.decode("utf-8", errors="replace")
            if pack_id not in text or str(about.get("result_sha256")) not in text:
                failed(f"{doc.get('path')} does not name this pack and its result hash")

    # 8. and 9. The pack in standard forms, when the manifest lists them (pack_forms).
    listed = [str(doc.get("path")) for doc in documents]
    intoto_line = None
    if pack_forms.INTOTO_FILE in listed:
        intoto_line = pack_forms.check_intoto(files.get(pack_forms.INTOTO_FILE, b""), result, about, trusted_keys,
                                              manifest.get("created_at"), failed)
    oscal_line = pack_forms.check_oscal(files, listed, result, about, failed)

    if failures:
        return []
    totals = _totals(sections)
    counts = ", ".join(f"{totals[s]} {s.replace('_', ' ')}" for s in STATUSES)
    legacy_cited = sum(1 for c in citations if c.get("format_version") == 1)
    return [
        f"Evidence pack {pack_id} ({about.get('pack_type')}): {totals['sections']} section(s): {counts}; "
        "each status follows from its evidence and statement.",
        f"All {len(citations)} citation(s) resolve to records in this bundle with the cited hashes "
        f"({legacy_cited} format-1 record(s) recomputed from their legacy lines), and the seal covers exactly them.",
        f"{len(statements)} provider statement(s) match their SHA-256; they are the provider's own words, "
        "not verified by Provance.",
        *(line for line in (intoto_line, oscal_line) if line),
    ]
