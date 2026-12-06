# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""A compliance matrix approval statement saved on its own (SDK-018), checked offline.

The Rules page lets a member download the signed statement of a matrix
approval: the approve route's answer (``POST .../rule-score/{id}/approve``)
without this environment's own check, saved as ``matrix-approval-<score>.json``::

    {"id", "project_id", "score_id", "statement", "statement_sha256",
     "signature", "key_id", "ledger_record_id", "approved_by", "approved_at"}

Only ``statement`` and ``signature`` are needed; the other members are
unsigned copies, checked against the statement when they are present.
Layers:

1. signature  the statement's type is a matrix approval, and its detached
              signature (Ed25519 over the RFC 8785 form) verifies with the key
              named by ``key_id`` from **your** key set, at the statement's
              ``approved_at`` (a key retired before then fails);
2. statement  the statement names an approval, a project, a score with its
              input and result SHA-256, its rule set and its decisions, and
              signs no decision on a high-severity gap that was carried from
              an earlier score and not confirmed by a person (A-409);
3. file       the unsigned members agree with the signed statement: id,
              project, score, approver, time, key id and the statement's
              SHA-256.

What this proves: Provance's key signed this statement, unchanged since.
What it does not prove without the project's evidence bundle (whose
``rules`` layer checks the same approval against the ledger): that the
signed score hashes are the recorded score's, that the signed decisions are
exactly the decisions recorded on the project's chain before the approval
(and none after), or that the statement is the one the ledger records.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from provance_verify import keys as keyset
from provance_verify.bundle import Report
from provance_verify.jcs import JCSError, canonicalize
from provance_verify.rules import BLOCKING_SEVERITY, CARRIED, MATRIX_APPROVAL_STATEMENT

LAYERS = ("signature", "statement", "file")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

NOT_PROVEN = (
    "NOT proven by this file alone: that the signed score hashes are those of the score recorded in the project's "
    "ledger, that the signed gap decisions are exactly the decisions recorded before the approval (and none after), "
    "or that the ledger records this approval. Check the project's evidence bundle with provance-verify for that "
    "(its rules layer)."
)


def is_approval_statement(document: Any) -> bool:
    """Whether ``document`` is a saved matrix approval statement (a statement and its signature)."""
    return isinstance(document, Mapping) and isinstance(document.get("statement"), Mapping) \
        and document["statement"].get("type") == MATRIX_APPROVAL_STATEMENT and "signature" in document


def _sha256(value: Any) -> str | None:
    try:
        return hashlib.sha256(canonicalize(value)).hexdigest()
    except JCSError:
        return None


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def verify_approval_statement(document: Mapping[str, Any], *,
                              trusted_keys: Mapping[str, keyset.TrustedKey]) -> Report:
    """Check a saved matrix approval statement (module docstring)."""
    report = Report(checked=list(LAYERS))
    statement = _map(document.get("statement"))
    signature = document.get("signature")

    # 1. signature
    check = keyset.verify_block(dict(statement), signature, trusted_keys, signed_at=statement.get("approved_at"))
    if statement.get("type") != MATRIX_APPROVAL_STATEMENT:
        report.fail("signature", "this is not a compliance matrix approval statement")
    if not check.valid:
        report.fail("signature", f"the statement's signature: {check.reason} (key {check.key_id})")

    # 2. statement
    score, rule_set = _map(statement.get("score")), _map(statement.get("rule_set"))
    decisions = statement.get("gap_decisions")
    if not statement.get("approval_id") or not statement.get("project_id") or not statement.get("tenant_id"):
        report.fail("statement", "the statement does not name its approval, tenant and project")
    if not score.get("id") or not _SHA256.match(str(score.get("input_sha256"))) \
            or not _SHA256.match(str(score.get("result_sha256"))):
        report.fail("statement", "the statement does not name a score with its input and result SHA-256")
    if not rule_set.get("id") or not _SHA256.match(str(rule_set.get("content_sha256"))):
        report.fail("statement", "the statement does not name a rule set with its SHA-256")
    if not isinstance(decisions, list) or not all(
            isinstance(d, Mapping) and d.get("id") and _SHA256.match(str(d.get("sha256"))) for d in decisions):
        report.fail("statement", "the statement's gap decisions are not a list of decisions with their SHA-256")
        decisions = []
    for d in decisions:
        if d.get("source") == CARRIED and d.get("severity") == BLOCKING_SEVERITY:
            report.fail("statement", f"the statement signs decision {d.get('id')} on high-severity gap "
                                     f"{d.get('rule_ref')}, carried from an earlier score and not confirmed by "
                                     "a person")

    # 3. file: the unsigned copies agree with what was signed.
    expected = {
        "id": statement.get("approval_id"), "project_id": statement.get("project_id"), "score_id": score.get("id"),
        "approved_by": statement.get("approved_by"), "approved_at": statement.get("approved_at"),
        "key_id": _map(signature).get("key_id"), "statement_sha256": _sha256(dict(statement)),
    }
    for member, value in expected.items():
        if member in document and document[member] != value:
            report.fail("file", f"{member} is not the signed statement's ({document[member]!r}, signed {value!r})")

    if report.valid:
        counts = _map(statement.get("gaps"))
        report.summary.extend([
            f"Matrix approval {statement.get('approval_id')} is signed by key {check.key_id} in your key set "
            f"(approved {statement.get('approved_at')} by {statement.get('approved_by')}).",
            f"Project {statement.get('project_id')}, score {score.get('id')} (result SHA-256 "
            f"{score.get('result_sha256')}), rule set {rule_set.get('id')} version {rule_set.get('version')}.",
            f"Gaps {counts.get('total')} (high {counts.get('high')}); {len(decisions)} decision(s) signed, "
            f"{len(statement.get('undecided_gaps') or [])} gap(s) left undecided.",
            f"Statement SHA-256 {expected['statement_sha256']}.",
            NOT_PROVEN,
        ])
    return report
