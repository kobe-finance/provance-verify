# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Layer ``rules`` of a bundle: the Engine's rule records and the signed compliance matrix approval.

Four record types describe a project's rules (Provance Engine, Phase 2.1):

- ``rule_set``        a person confirmed the project's rule set; the subject is
                      the confirmed version (``engine_rule_set``) by the SHA-256
                      of its content;
- ``rule_score``      a stored gap score (``engine_rule_score``) by the SHA-256 of
                      its result; its first input is the rule-set version scored
                      and its outcome holds the input hash;
- ``gap_decision``    a person's decision on a gap of a score
                      (``engine_rule_gap_decision``): fix, accept or
                      not_applicable. The subject's SHA-256 is the SHA-256 of
                      the RFC 8785 form of the record's outcome (the decision's
                      body); its first input is the score;
- ``matrix_approval`` a signed approval of a score's compliance matrix
                      (``engine_matrix_approval``). The outcome carries the
                      statement and its detached signature block; the subject's
                      SHA-256 is the SHA-256 of the statement's RFC 8785 form.

Each record's own hash and chain position are checked by layers ``records``
and ``chains``. This layer checks what those cannot:

1. every rule record has its subject kind and a 64-hex subject SHA-256;
2. a ``rule_score`` names a rule-set version first, and when that rule set's
   record is in the bundle, the same version and hash;
3. a ``gap_decision``'s subject hash is its outcome's, its decision is one of
   the three, it names its score first (with the score record's hash when
   that record is here) and the decision it replaces next;
4. a ``matrix_approval``'s statement is signed by a key in your key set (by
   ``key_id``, at the statement's ``approved_at``), is the one its subject
   names, is about this tenant and this project's chain, and names a score
   whose ``rule_score`` record is in the bundle with the signed result and
   input hashes (and its rule set, when that record is here);
5. the decisions the statement signs are exactly the latest decision per rule
   recorded for that score before the approval on the chain, each in the
   bundle with the signed SHA-256; no decision on the approved score is
   recorded after it (an approved matrix's decisions are final);
6. a carried ``gap_decision`` (``source`` ``carried``, A-409) copies a decision
   of an earlier score: that decision (``carried_from.decision_id``) is in the
   bundle, earlier on the chain, with the SHA-256 it names, and the same rule,
   decision and reason hash; the carried record names it as its input;
7. no approval signs a decision on a high-severity gap that is carried and
   not confirmed by a person (the API refuses that approval with
   ``carried_decisions_unconfirmed``). Decisions without a ``source`` are
   checked exactly as before.

What this proves: the approval was signed by Provance's key over these hashes
and the decisions on the chain are the ones that were approved. It does not
prove the score's correctness or anything about text it does not hash.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from provance_verify import keys as keyset
from provance_verify.jcs import JCSError, canonicalize

RULE_SET, RULE_SCORE, GAP_DECISION, MATRIX_APPROVAL = "rule_set", "rule_score", "gap_decision", "matrix_approval"
RULE_RECORD_TYPES = frozenset({RULE_SET, RULE_SCORE, GAP_DECISION, MATRIX_APPROVAL})
SUBJECT_KINDS = {RULE_SET: "engine_rule_set", RULE_SCORE: "engine_rule_score",
                 GAP_DECISION: "engine_rule_gap_decision", MATRIX_APPROVAL: "engine_matrix_approval"}
DECISIONS = frozenset({"fix", "accept", "not_applicable"})
# How a decision came to be (A-409): no ``source`` key is a person's own decision; ``carried`` copies a decision
# of an earlier score; ``confirmed`` is a person confirming a carried one.
CARRIED, CONFIRMED = "carried", "confirmed"
SOURCES = frozenset({CARRIED, CONFIRMED})
BLOCKING_SEVERITY = "high"  # a high-severity gap blocks approval until a person decides it
MATRIX_APPROVAL_STATEMENT = "https://provancelabs.org/rules/matrix-approval/v1"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _hash(value: Any) -> str | None:
    try:
        return hashlib.sha256(canonicalize(value)).hexdigest()
    except JCSError:
        return None


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _input(record: Mapping[str, Any], index: int) -> Mapping[str, Any]:
    inputs = record.get("inputs") if isinstance(record.get("inputs"), list) else []
    return _map(inputs[index]) if index < len(inputs) else {}


def check_rule_records(records: Mapping[str, Mapping[str, Any]], trusted_keys: Mapping[str, keyset.TrustedKey],
                       fail) -> int:
    """Check the bundle's rule records (module docstring); ``fail(message)`` reports a failure.

    ``records``: the bundle's record lines by record id (each with ``record``,
    ``record_hash``, ``position`` and ``chain_id``). Returns the number of
    verified matrix approvals.
    """
    rules = {rid: rec for rid, rec in records.items() if _map(rec.get("record")).get("record_type") in RULE_RECORD_TYPES}
    by_subject: dict[tuple[str, str], Mapping[str, Any]] = {}
    for rid, rec in rules.items():
        record = rec["record"]
        subject = _map(record.get("subject"))
        kind = SUBJECT_KINDS[record["record_type"]]
        if subject.get("kind") != kind or not _SHA256.match(str(subject.get("sha256"))) or not subject.get("id"):
            fail(f"record {rid} ({record['record_type']}): its subject is not an {kind} with a SHA-256")
            continue
        by_subject[(record["record_type"], str(subject["id"]))] = rec

    def named(record_type: str, ref: Mapping[str, Any]) -> Mapping[str, Any] | None:
        return by_subject.get((record_type, str(ref.get("id"))))

    for rid, rec in rules.items():
        record = rec["record"]
        record_type, outcome = record["record_type"], _map(record.get("outcome"))
        if record_type == RULE_SCORE:
            scored = _input(record, 0)
            if scored.get("kind") != SUBJECT_KINDS[RULE_SET] or not _SHA256.match(str(outcome.get("input_sha256"))):
                fail(f"record {rid} (rule_score) does not name the rule-set version it scored, or its input hash")
                continue
            rule_set = named(RULE_SET, scored)
            if rule_set is not None and (rule_set["record"]["subject"].get("version"),
                                         rule_set["record"]["subject"].get("sha256")) != (scored.get("version"),
                                                                                          scored.get("sha256")):
                fail(f"record {rid} (rule_score) names rule set {scored.get('id')} with another version or hash")
        elif record_type == GAP_DECISION:
            subject = record["subject"]
            score_ref = _input(record, 0)
            if _hash(dict(outcome)) != subject.get("sha256") or outcome.get("decision_id") != subject.get("id"):
                fail(f"record {rid} (gap_decision): its subject is not the SHA-256 of its decision")
            if outcome.get("decision") not in DECISIONS:
                fail(f"record {rid} (gap_decision): {outcome.get('decision')!r} is not fix, accept or not_applicable")
            if score_ref.get("kind") != SUBJECT_KINDS[RULE_SCORE] or score_ref.get("id") != outcome.get("score_id"):
                fail(f"record {rid} (gap_decision) does not name its score first")
            else:
                score = named(RULE_SCORE, score_ref)
                if score is not None and score["record"]["subject"].get("sha256") != score_ref.get("sha256"):
                    fail(f"record {rid} (gap_decision) names score {score_ref.get('id')} with another hash")
            if outcome.get("supersedes") is not None:
                replaced = _input(record, 1)
                if replaced.get("kind") != SUBJECT_KINDS[GAP_DECISION] or replaced.get("id") != outcome["supersedes"]:
                    fail(f"record {rid} (gap_decision) does not name the decision it replaces")
            if "source" in outcome and outcome["source"] not in SOURCES:
                fail(f"record {rid} (gap_decision): source {outcome['source']!r} is not carried or confirmed")
            elif outcome.get("source") == CARRIED:
                _check_carried(rid, rec, named, fail)

    approvals = 0
    for rid, rec in rules.items():
        if rec["record"]["record_type"] == MATRIX_APPROVAL and _check_approval(rid, rec, rules, named, trusted_keys,
                                                                                fail):
            approvals += 1
    return approvals


def _check_carried(rid: str, rec: Mapping[str, Any], named, fail) -> None:
    """A carried decision (A-409) is an exact copy of a decision on an earlier score, which is in the bundle."""
    record = rec["record"]
    outcome = _map(record.get("outcome"))
    carried_from = _map(outcome.get("carried_from"))
    original_id, original_sha256 = carried_from.get("decision_id"), carried_from.get("sha256")
    if not original_id or not _SHA256.match(str(original_sha256)):
        fail(f"record {rid} (gap_decision) is carried but does not name the decision it copies and its SHA-256")
        return
    if outcome.get("supersedes") is None:
        copied = _input(record, 1)
        if (copied.get("kind"), copied.get("id"), copied.get("sha256")) != (
                SUBJECT_KINDS[GAP_DECISION], original_id, original_sha256):
            fail(f"record {rid} (gap_decision) is carried but does not name decision {original_id} as its input")
    original = named(GAP_DECISION, {"id": original_id})
    if original is None:
        fail(f"record {rid} (gap_decision) is carried from decision {original_id}, which is not in the bundle")
        return
    held = original["record"]
    copied_outcome = _map(held.get("outcome"))
    if held["subject"].get("sha256") != original_sha256:
        fail(f"record {rid} (gap_decision) is carried from decision {original_id} with another SHA-256 than the "
             "bundled decision's")
    if (copied_outcome.get("decision"), copied_outcome.get("reason_sha256"), copied_outcome.get("rule_ref")) != (
            outcome.get("decision"), outcome.get("reason_sha256"), outcome.get("rule_ref")):
        fail(f"record {rid} (gap_decision) is carried from decision {original_id} but its rule, decision or reason "
             "hash differs")
    if carried_from.get("score_id") is not None and copied_outcome.get("score_id") != carried_from["score_id"]:
        fail(f"record {rid} (gap_decision) is carried from decision {original_id} of another score than it names")
    if original.get("chain_id") == rec.get("chain_id") and original.get("position", -1) >= rec.get("position", -1):
        fail(f"record {rid} (gap_decision) is carried from decision {original_id}, recorded after it")


def _unconfirmed_high(entry: Mapping[str, Any], held: Mapping[str, Any] | None) -> bool:
    """A signed decision that is carried and unconfirmed on a high-severity gap, by the statement or its record."""
    if entry.get("source") == CARRIED and entry.get("severity") == BLOCKING_SEVERITY:
        return True
    outcome = _map(held["record"].get("outcome")) if held is not None else {}
    return outcome.get("source") == CARRIED and _map(outcome.get("gap")).get("severity") == BLOCKING_SEVERITY


def _check_approval(rid: str, rec: Mapping[str, Any], rules: Mapping[str, Mapping[str, Any]], named,
                    trusted_keys: Mapping[str, keyset.TrustedKey], fail) -> bool:
    record = rec["record"]
    outcome = _map(record.get("outcome"))
    statement = outcome.get("statement")
    if not isinstance(statement, Mapping) or statement.get("type") != MATRIX_APPROVAL_STATEMENT:
        fail(f"record {rid} (matrix_approval) carries no matrix approval statement")
        return False
    ok = True
    check = keyset.verify_block(statement, outcome.get("signature"), trusted_keys,
                                signed_at=statement.get("approved_at"))
    if not check.valid:
        fail(f"record {rid} (matrix_approval): the statement's signature: {check.reason} (key {check.key_id})")
        ok = False
    if _hash(dict(statement)) != record["subject"].get("sha256") or statement.get("approval_id") != record["subject"].get("id"):
        fail(f"record {rid} (matrix_approval): the record does not name this statement")
        ok = False
    if statement.get("tenant_id") != record.get("tenant_id") or \
            record.get("chain_id") != f"engine:{statement.get('project_id')}":
        fail(f"record {rid} (matrix_approval): the statement is about another tenant or project")
        ok = False

    signed_score = _map(statement.get("score"))
    score = named(RULE_SCORE, signed_score)
    if score is None:
        fail(f"record {rid} (matrix_approval): score {signed_score.get('id')}'s rule_score record is not in the bundle")
        ok = False
    elif score["record"]["subject"].get("sha256") != signed_score.get("result_sha256") \
            or _map(score["record"].get("outcome")).get("input_sha256") != signed_score.get("input_sha256"):
        fail(f"record {rid} (matrix_approval): the signed score hashes are not score {signed_score.get('id')}'s")
        ok = False
    signed_set = _map(statement.get("rule_set"))
    rule_set = named(RULE_SET, signed_set)
    if rule_set is not None and (rule_set["record"]["subject"].get("version"),
                                 rule_set["record"]["subject"].get("sha256")) != (signed_set.get("version"),
                                                                                  signed_set.get("content_sha256")):
        fail(f"record {rid} (matrix_approval): rule set {signed_set.get('id')} has another version or hash here")
        ok = False

    # The decisions on this score on the same chain: before the approval, and after it.
    position = rec.get("position")
    decisions = [d for d in rules.values()
                 if d["record"]["record_type"] == GAP_DECISION and d.get("chain_id") == rec.get("chain_id")
                 and _map(d["record"].get("outcome")).get("score_id") == signed_score.get("id")]
    later = [d for d in decisions if d.get("position", -1) > position]
    if later:
        fail(f"record {rid} (matrix_approval): {len(later)} decision(s) on the approved score were recorded after "
             "the approval (an approved matrix's decisions are final)")
        ok = False
    before = [d for d in decisions if d.get("position", -1) < position]
    replaced = {_map(d["record"]["outcome"]).get("supersedes") for d in before}
    latest = {(str(d["record"]["subject"]["id"]), d["record"]["subject"]["sha256"],
               _map(d["record"]["outcome"]).get("rule_ref"), _map(d["record"]["outcome"]).get("decision"))
              for d in before if d["record"]["subject"]["id"] not in replaced}
    signed = statement.get("gap_decisions") if isinstance(statement.get("gap_decisions"), list) else []
    signed_set_of = {(str(_map(s).get("id")), _map(s).get("sha256"), _map(s).get("rule_ref"), _map(s).get("decision"))
                     for s in signed}
    for s in signed:
        held = named(GAP_DECISION, _map(s))
        if held is None or held["record"]["subject"].get("sha256") != _map(s).get("sha256"):
            fail(f"record {rid} (matrix_approval): signed decision {_map(s).get('id')} is not in the bundle with "
                 "the signed SHA-256")
            ok = False
        if _unconfirmed_high(_map(s), held):
            fail(f"record {rid} (matrix_approval) signs decision {_map(s).get('id')} on high-severity gap "
                 f"{_map(s).get('rule_ref')}, carried from an earlier score and not confirmed by a person")
            ok = False
    if signed_set_of != latest:
        fail(f"record {rid} (matrix_approval): the signed decisions are not the latest decisions recorded for the "
             "score before the approval")
        ok = False
    return ok
