# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Check a Monitor window, incident or post-market report proof offline (MON-012, WP-M9, A-550 §4.4).

provance-api serves three proofs of what a monitored AI system's chain ``monitor:<system id>`` records. Each
carries the signed or hashed item, its ledger record, the record's RFC 9162 path in the chain's tree and the
signed, RFC 3161-timestamped checkpoint that holds that tree (``provance_verify.record_proof``):

- ``provance-monitor-window-proof`` (``GET /v1/monitor/systems/{id}/windows/{start}/proof``): one hour's signed
  ``monitor_window`` seal and its ``seal`` record. Layers ``seal``, ``record``, ``chain``, ``checkpoint``,
  ``timestamp``. An hour without events is sealed with tree size 0 and the root of the empty tree (the SHA-256
  of no bytes), so "no events in this hour" is proved and differs from "no seal".
- ``provance-monitor-incident-proof`` (``GET /v1/monitor/incidents/{id}/proof``): every action of a serious
  incident in order, each with the body its ``monitor_incident`` record hashes. Layers ``incident`` (the actions
  are this incident's, numbered from 1, and follow the workflow), ``record``, ``chain``, ``checkpoint``,
  ``timestamp`` (for every action).
- ``provance-monitor-report-proof`` (``GET /v1/monitor/reports/{id}/proof``): a post-market report's content and
  its ``monitor_report`` record. Layers ``report``, ``record``, ``chain``, ``checkpoint``, ``timestamp``.

In each, layer ``record`` also checks that the record is on the system's chain and names this item: its
subject's SHA-256 is the SHA-256 of the item's RFC 8785 form (for a window, the seal's root and size).
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography import x509

from provance_verify import keys as keyset
from provance_verify.bundle import BundleError, Report, _jcs_hash
from provance_verify.monitor import CHAIN_PREFIX, SEAL_LEAF_KIND, SEAL_SCOPE, SEAL_STATEMENT_TYPE, _window_start
from provance_verify.record_proof import check_record_proof, merge_report

WINDOW_FORMAT = "provance-monitor-window-proof"
INCIDENT_FORMAT = "provance-monitor-incident-proof"
REPORT_FORMAT = "provance-monitor-report-proof"
FORMAT_VERSION = 1
PROOF_LAYERS = ("record", "chain", "checkpoint", "timestamp")
WINDOW_LAYERS = ("seal", *PROOF_LAYERS)
INCIDENT_LAYERS = ("incident", *PROOF_LAYERS)
REPORT_LAYERS = ("report", *PROOF_LAYERS)
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
REPORT_SCHEMA = "monitor-post-market-report/1"
#: The incident workflow (A-550 §4.6): an incident is opened as ``detected``; each later action is allowed from
#: the states listed and leads to the state after it.
INCIDENT_TRANSITIONS = {
    "triage": (frozenset({"detected", "triaged"}), "triaged"),
    "dismiss": (frozenset({"detected", "triaged"}), "closed"),
    "report": (frozenset({"triaged", "reported"}), "reported"),
    "close": (frozenset({"reported", "triaged"}), "closed"),
}
FORMATS = (WINDOW_FORMAT, INCIDENT_FORMAT, REPORT_FORMAT)


def is_monitor_record_proof(document: Any) -> bool:
    """Whether ``document`` is a Monitor window, incident or report proof."""
    return isinstance(document, Mapping) and document.get("format") in FORMATS


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _record(document: Mapping[str, Any]) -> Mapping[str, Any]:
    return _mapping(_mapping(document.get("record")).get("record"))


def _proved(report: Report, part: Mapping[str, Any], record_type: str, chain_id: str, trusted_keys,
            tsa_roots, require_timestamp, label: str = "") -> tuple[Mapping[str, Any], Any]:
    """Layers record (hash, type, chain), chain, checkpoint and timestamp of one record proof."""
    proof = check_record_proof(part, record_type, trusted_keys, tsa_roots, require_timestamp)
    merge_report(report, proof.report, label=label)
    record = _record(part)
    if record.get("chain_id") != chain_id:
        report.fail("record", f"{label}the record is not on the system's chain {chain_id}")
    return record, proof


def _check_window(report: Report, document: Mapping[str, Any], chain_id: str, trusted_keys, tsa_roots,
                  require_timestamp) -> Any:
    system_id = document.get("system_id")
    seal = _mapping(document.get("seal"))
    statement = _mapping(seal.get("statement"))
    start = _window_start(document.get("window_start"))
    expected = {"type": SEAL_STATEMENT_TYPE, "scope": SEAL_SCOPE, "leaf_kind": SEAL_LEAF_KIND, "chain_id": chain_id,
                "scope_id": f"{system_id}/{start}"}
    wrong = [k for k, v in expected.items() if statement.get(k) != v]
    if start is None or wrong:
        report.fail("seal", "the seal statement is not this system's monitor_window seal of this hour "
                            f"({', '.join(wrong) or 'window_start'})")
    for member in ("scope", "scope_id", "chain_id", "leaf_kind", "tree_size", "merkle_root"):
        if seal.get(member) != statement.get(member):
            report.fail("seal", f"the seal's {member} is not the signed statement's")
    size, root = statement.get("tree_size"), statement.get("merkle_root")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0 or not isinstance(root, str):
        report.fail("seal", "the seal statement has no tree size and root")
    elif size == 0 and root != EMPTY_ROOT:
        report.fail("seal", "an empty hour's root is not the empty tree's (the SHA-256 of no bytes)")
    check = keyset.verify_block(dict(statement), seal.get("signature"), trusted_keys,
                                signed_at=statement.get("sealed_at"))
    if not check.valid:
        report.fail("seal", f"the seal signature does not verify ({check.reason})")
    record, proof = _proved(report, document, "seal", chain_id, trusted_keys, tsa_roots, require_timestamp)
    subject = _mapping(record.get("subject"))
    outcome = _mapping(record.get("outcome"))
    if (subject.get("kind"), subject.get("id"), subject.get("version"), subject.get("sha256")) != (
            f"{SEAL_SCOPE}_seal", statement.get("scope_id"), size, root) \
            or outcome.get("statement_sha256") not in (None, _jcs_hash(dict(statement))) \
            or seal.get("ledger_record_id") not in (None, record.get("record_id")):
        report.fail("record", "the seal record does not name this seal (scope id, size, root and statement)")
    if report.valid:
        report.summary.append(
            f"Monitor system {system_id}, hour from {start}: sealed with {size} event(s)"
            + (" (an hour with no events)" if size == 0 else "") + f", signed by key {check.key_id} at "
            f"{statement.get('sealed_at')}.")
    return proof


def _check_incident(report: Report, document: Mapping[str, Any], chain_id: str, trusted_keys, tsa_roots,
                    require_timestamp) -> Any:
    actions = document.get("actions")
    if not isinstance(actions, list) or not actions:
        report.fail("incident", "the proof lists no actions")
        return None
    incident_id, state, last = document.get("incident_id"), None, None
    for n, action in enumerate(actions, start=1):
        action = _mapping(action)
        label = f"action {n}: "
        body = _mapping(action.get("body"))
        kind, after = action.get("action"), action.get("state")
        if action.get("seq") != n or body.get("seq") != n:
            report.fail("incident", f"{label}the actions are not numbered 1, 2, 3 ... in order")
        if (body.get("incident_id"), body.get("action"), body.get("state"), body.get("clock_version")) != (
                incident_id, kind, after, document.get("clock_version")):
            report.fail("incident", f"{label}its body is not this incident's {kind} to {after}")
        if n == 1:
            if (kind, after) != ("open", "detected"):
                report.fail("incident", f"{label}an incident is opened (state detected) first")
        elif kind not in INCIDENT_TRANSITIONS or state not in INCIDENT_TRANSITIONS[kind][0] \
                or INCIDENT_TRANSITIONS[kind][1] != after:
            report.fail("incident", f"{label}{kind} from {state} to {after} is not a step of the incident workflow")
        state = after
        record, last = _proved(report, action, "monitor_incident", chain_id, trusted_keys, tsa_roots,
                               require_timestamp, label)
        subject = _mapping(record.get("subject"))
        activity = _mapping(record.get("activity"))
        outcome = _mapping(record.get("outcome"))
        if subject.get("kind") != "monitor_incident_event" or subject.get("version") != n \
                or subject.get("sha256") != _jcs_hash(dict(body)):
            report.fail("record", f"{label}the record does not name this action's body (by its RFC 8785 SHA-256)")
        if activity.get("kind") != f"monitor_incident_{kind}" \
                or _mapping(activity.get("context")).get("incident_id") != incident_id \
                or outcome.get("state") != after or outcome.get("classification") != body.get("classification"):
            report.fail("record", f"{label}the record is not this incident's {kind} to {after}")
    if report.valid:
        report.summary.append(f"Monitor incident {incident_id} of system {document.get('system_id')}: "
                              + ", then ".join(f"{_mapping(a).get('action')} ({_mapping(a).get('state')})"
                                               for a in actions) + f"; clock version {document.get('clock_version')}.")
    return last


def _check_report(report: Report, document: Mapping[str, Any], chain_id: str, trusted_keys, tsa_roots,
                  require_timestamp) -> Any:
    content = _mapping(document.get("content"))
    digest = _jcs_hash(dict(content))
    if digest is None or digest != document.get("content_sha256"):
        report.fail("report", "the content's RFC 8785 SHA-256 is not content_sha256: the content was changed")
    if content.get("schema") != REPORT_SCHEMA or _mapping(content.get("system")).get("id") != document.get(
            "system_id") or content.get("period") != document.get("period"):
        report.fail("report", f"the content is not a {REPORT_SCHEMA} report of this system for this period")
    record, proof = _proved(report, document, "monitor_report", chain_id, trusted_keys, tsa_roots, require_timestamp)
    subject = _mapping(record.get("subject"))
    if (subject.get("kind"), subject.get("id"), subject.get("version"), subject.get("sha256")) != (
            "monitor_report", document.get("report_id"), document.get("period"), digest):
        report.fail("record", "the record does not name this report's content (by its RFC 8785 SHA-256)")
    if report.valid:
        coverage = _mapping(content.get("seal_coverage"))
        report.summary.append(
            f"Post-market report {document.get('report_id')} of system {document.get('system_id')} for "
            f"{document.get('period')}: {coverage.get('hours_sealed')} of {coverage.get('hours_expected')} "
            f"expected hour(s) sealed, {coverage.get('events_sealed')} event(s), "
            f"{_mapping(content.get('incidents')).get('opened')} incident(s) opened.")
    return proof


def verify_monitor_record_proof(document: Mapping[str, Any], *, trusted_keys: Mapping[str, keyset.TrustedKey],
                                tsa_roots: Sequence[x509.Certificate] = (),
                                require_timestamp: bool = False) -> Report:
    """Check a Monitor window, incident or report proof (module docstring); every layer runs.

    Raises:
        BundleError: ``document`` is none of the three, or names a format version this verifier cannot read.
    """
    if not is_monitor_record_proof(document) or document.get("format_version") != FORMAT_VERSION:
        raise BundleError(f"unsupported Monitor proof format {document.get('format')} "
                          f"{document.get('format_version')}")
    kind = document["format"]
    check, layers = {WINDOW_FORMAT: (_check_window, WINDOW_LAYERS), INCIDENT_FORMAT: (_check_incident,
                                                                                      INCIDENT_LAYERS),
                     REPORT_FORMAT: (_check_report, REPORT_LAYERS)}[kind]
    report = Report(checked=list(layers))
    proof = check(report, document, f"{CHAIN_PREFIX}{document.get('system_id')}", trusted_keys, tsa_roots,
                  require_timestamp)
    if report.valid and proof is not None:
        cp = proof.checkpoint
        report.summary.append(f"On {CHAIN_PREFIX}{document.get('system_id')} under checkpoint "
                              f"#{proof.checkpoint_statement.get('sequence')}, "
                              + (f"timestamped {cp['_verified_time']} by {cp.get('_tsa_subject')}."
                                 if cp.get("_verified_time") else "its timestamp not verified."))
    return report
