# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Verifying a Provance Scan attestation offline (format ``provance-scan-attestation``, version 1).

A completed Scan run is attested by an in-toto Statement v1 in a DSSE
envelope: the subject is the repository at the commit
(``git+https://github.com/<owner>/<repo>``, digest ``gitCommit``) and the
predicate holds what the scan found as hashes, versions and counts. The
predicate type says who produced the results:

- a scan predicate (``scan/v1``, or ``scan/v0`` for runs attested before
  Scan v1) for a run Provance scanned itself from GitHub: trigger ``push``
  or ``manual``, and under ``scan/v1`` also ``pull_request`` and
  ``merge_group`` (a pull request's run, as the API writes them;
  :data:`SCANNED_TRIGGERS`);
- a self-reported predicate (``scan-self-reported/v1`` or ``/v0``) for a
  ``provance scan`` CLI upload (trigger
  ``cli``): the uploader's machine reported the results, Provance did not
  scan the commit. Provance signed that it received them, for a repository
  connected to the organisation and a commit GitHub confirmed on its
  default branch, not that they are true. Such an attestation fails layer
  ``results`` unless you accept self-reported results
  (``allow_self_reported``, ``--allow-self-reported``). Provance records the Statement on the repository's
provenance chain (``scan:<GitHub repository id>``) as a ``scan_attestation``
record whose subject SHA-256 is the SHA-256 of the envelope's payload; a
signed checkpoint, timestamped by an RFC 3161 TSA, pins that chain.

``GET /v1/scan/runs/{id}/attestation`` returns the envelope with the record,
the record's inclusion path in its chain's tree and the checkpoint. Nothing
in it is trusted until it is checked against what you hold yourself: the key
set you downloaded from Provance (``--keys``) and the TSA's certificate
(``--tsa-cert``). Layers, in order:

1. envelope    the DSSE signature over the pre-authentication encoding, by key
               id, from your key set;
2. statement   an in-toto Statement v1 with a scan predicate type, one subject
               (the repository at a commit) and every predicate member (and,
               when it is there, a detector engine version that is a string:
               attestations made before it was recorded have none, SCAN-032);
   results     the trigger and the predicate type agree (``cli`` is self-reported;
               ``push``, ``manual``, and under ``scan/v1`` ``pull_request`` and
               ``merge_group``, are Provance's own scan); self-reported
               results fail unless they are allowed;
3. record      the record's hash from its RFC 8785 form; it is a scan_attestation
               record about this run, on this repository's chain, and its subject
               is the SHA-256 of the envelope's payload (so the chain pins the
               envelope: a statement changed and re-signed fails here);
4. chain       the record's leaf is at its position in the chain's tree, by its
               RFC 9162 inclusion path;
5. checkpoint  the checkpoint's signature, its entry for this chain (same tree,
               same tenant) and that entry's inclusion in the signed root;
6. timestamp   the checkpoint's RFC 3161 token over its statement's SHA-256;
7. expected    with --repository or --commit: the subject is that repository at
               that commit.

A public repository's latest attestation
(``GET /v1/scan/public/{owner}/{repo}/attestation``, format
``provance-scan-public-attestation``, :func:`verify_scan_public_attestation`)
is the signed Statement only, served with no account: the record, the chain
path and the checkpoint carry the organisation's id and are withheld, so only
layers 1, 2 and 7 (and ``results``) run.

Scan v1 (SCAN-042, A-465): predicate types ``scan/v1`` and
``scan-self-reported/v1`` add, and layer ``statement`` checks, the detector
engine version (required), the run's ``obligations`` (set version, rule map
and results SHA-256, a total equal to the sum of ``by_status`` and of
``by_obligation``; null only for a CLI upload; an optional
``extensions_sha256``, whose format only is checked, SCAN-049) and, exactly for
triggers ``pull_request`` and ``merge_group``, ``pull_request`` {number,
base_sha}. Under v1 those two triggers are Provance's own scan. v0 Statements
verify as before.

A pull request's Provance check (``GET /v1/scan/checks/{id}/proof``, format
``provance-scan-check``, :func:`verify_scan_check`) proves the check's result,
the head run it judged and each person's override, by their records on the
repository's chain.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from cryptography import x509

from provance_verify import keys as keyset
from provance_verify import merkle
from provance_verify.jcs import canonicalize
from provance_verify.bundle import (
    DSSE_PAYLOAD_TYPE,
    STATEMENT_TYPE,
    BundleError,
    Report,
    _jcs_hash,
    _pae,
    check_timestamp,
)
from provance_verify.record_proof import check_record_proof, merge_report

SCAN_FORMAT = "provance-scan-attestation"
SCAN_FORMAT_VERSION = 1
SCAN_PREDICATE_V0 = "https://provancelabs.org/attestations/scan/v0"
SELF_REPORTED_PREDICATE_V0 = "https://provancelabs.org/attestations/scan-self-reported/v0"
#: Scan v1 (SCAN-042, A-465): the same predicate plus the run's obligation results, the detector engine version
#: and, for a pull request's run, the pull request; Provance's own scan also covers pull_request and merge_group.
SCAN_PREDICATE_V1 = "https://provancelabs.org/attestations/scan/v1"
SELF_REPORTED_PREDICATE_V1 = "https://provancelabs.org/attestations/scan-self-reported/v1"
V1_PREDICATES = frozenset({SCAN_PREDICATE_V1, SELF_REPORTED_PREDICATE_V1})
#: The trigger of each kind of results, and how the summary names it.
SELF_REPORTED_TRIGGERS = frozenset({"cli"})
SCANNED_TRIGGERS = {SCAN_PREDICATE_V0: frozenset({"push", "manual"}),
                    SCAN_PREDICATE_V1: frozenset({"push", "manual", "pull_request", "merge_group"})}
PULL_REQUEST_TRIGGERS = frozenset({"pull_request", "merge_group"})
RESULTS_KINDS = {SCAN_PREDICATE_V0: "provance_scanned", SELF_REPORTED_PREDICATE_V0: "self_reported",
                 SCAN_PREDICATE_V1: "provance_scanned", SELF_REPORTED_PREDICATE_V1: "self_reported"}
OBLIGATIONS_MEMBERS = frozenset({"set_version", "rule_map_sha256", "sha256", "total", "by_obligation", "by_status"})
#: An obligations member a v1 Statement may carry (SCAN-049): the SHA-256 of the policy's run-time extensions.
OPTIONAL_OBLIGATIONS_MEMBERS = frozenset({"extensions_sha256"})
SCAN_RECORD_TYPE = "scan_attestation"
REPOSITORY_PREFIX = "git+https://github.com/"
SCAN_LAYERS = ("envelope", "statement", "results", "record", "chain", "checkpoint", "timestamp", "expected")
#: A public repository's latest attestation, served without an account (SCAN-018): the signed Statement only.
PUBLIC_FORMAT = "provance-scan-public-attestation"
PUBLIC_FORMAT_VERSION = 1
# Version 2 may add an anchor (SCAN-028): a tenant-free public tree committed by a signed, timestamped checkpoint.
PUBLIC_FORMAT_VERSIONS = (1, 2)
PUBLIC_LAYERS = ("envelope", "statement", "results", "expected")
PUBLIC_LEAF_TYPE = "https://provancelabs.org/scan/public-leaf/v1"
CHECKPOINT_V2 = "https://provancelabs.org/provenance/checkpoint/v2"
#: A pull request's Provance check (GET /v1/scan/checks/{id}/proof, SCAN-042): its record, the head run's
#: attestation and each override's record.
CHECK_FORMAT = "provance-scan-check"
CHECK_FORMAT_VERSION = 1
CHECK_RECORD_TYPE = "scan_check"
OVERRIDE_RECORD_TYPE = "scan_check_override"
CHECK_LAYERS = ("record", "chain", "checkpoint", "timestamp", "head_attestation", "check", "override_record",
                "override_chain", "override_checkpoint", "override_timestamp")
PREDICATE_MEMBERS = ("run_id", "trigger", "scanned_at", "repository", "detector_set_version",
                     "sbom_generator_version", "findings", "sbom", "ai_provenance", "cursor_agent_trace",
                     "skipped_links")
#: Members a predicate may lack, because attestations made before them do (SCAN-032: the engine that
#: produced the findings, apart from the rules' detector_set_version).
OPTIONAL_PREDICATE_MEMBERS = ("detector_engine_version",)
_COMMIT = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def is_scan_attestation(document: Any) -> bool:
    """Whether a parsed JSON document is a Scan attestation (rather than something else)."""
    return isinstance(document, Mapping) and document.get("format") == SCAN_FORMAT


def is_scan_public_attestation(document: Any) -> bool:
    """Whether a parsed JSON document is a public Scan attestation (GET /v1/scan/public/{owner}/{repo}/attestation)."""
    return isinstance(document, Mapping) and document.get("format") == PUBLIC_FORMAT


def _statement_problems(statement: Any) -> list[str]:
    if not isinstance(statement, Mapping):
        return ["the payload is not a JSON object"]
    problems = []
    if statement.get("_type") != STATEMENT_TYPE:
        problems.append("not an in-toto Statement v1")
    if statement.get("predicateType") not in RESULTS_KINDS:
        problems.append(f"predicate type {statement.get('predicateType')!r} is not a Scan predicate "
                        f"({', '.join(sorted(RESULTS_KINDS))})")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], Mapping) \
            or not str(subjects[0].get("name") or "").startswith(REPOSITORY_PREFIX) \
            or set((subjects[0].get("digest") or {})) != {"gitCommit"} \
            or not _COMMIT.match(str(subjects[0]["digest"]["gitCommit"])):
        problems.append("the subject is not one GitHub repository at a commit")
    predicate = statement.get("predicate")
    if not isinstance(predicate, Mapping):
        return [*problems, "no predicate"]
    missing = [m for m in PREDICATE_MEMBERS if m not in predicate]
    if missing:
        problems.append(f"the predicate lacks {', '.join(missing)}")
    for member in OPTIONAL_PREDICATE_MEMBERS:
        if member in predicate and (not isinstance(predicate[member], str) or not predicate[member]):
            problems.append(f"the predicate's {member} is not a version string")
    findings = predicate.get("findings")
    if not isinstance(findings, Mapping) or not _SHA256.match(str(findings.get("sha256"))):
        problems.append("the predicate's findings carry no SHA-256")
    repository = predicate.get("repository")
    if not isinstance(repository, Mapping) or isinstance(repository.get("github_repository_id"), bool) \
            or not isinstance(repository.get("github_repository_id"), int):
        problems.append("the predicate names no GitHub repository id")
    return problems


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _v1_problems(predicate: Mapping[str, Any]) -> list[str]:
    """A scan/v1 predicate's own members (SCAN-042): the detector engine version, the obligation results'
    hashes and counts (null only for a CLI upload), and the pull request exactly for its triggers."""
    problems = []
    trigger = predicate.get("trigger")
    if not isinstance(predicate.get("detector_engine_version"), str) or not predicate["detector_engine_version"]:
        problems.append("a v1 predicate lacks its detector_engine_version")
    if "obligations" not in predicate:
        problems.append("a v1 predicate lacks its obligations")
    elif predicate["obligations"] is None:
        if trigger not in SELF_REPORTED_TRIGGERS:
            problems.append(f"the obligations are null for trigger {trigger!r} (only a CLI upload may report none)")
    else:
        problems.extend(_obligations_problems(predicate["obligations"]))
    if ("pull_request" in predicate) != (trigger in PULL_REQUEST_TRIGGERS):
        problems.append(f"the predicate {'names' if 'pull_request' in predicate else 'lacks'} a pull request for "
                        f"trigger {trigger!r} (one is named exactly for pull_request and merge_group)")
    elif "pull_request" in predicate:
        pull = predicate["pull_request"]
        number = pull.get("number") if isinstance(pull, Mapping) else None
        if not isinstance(pull, Mapping) or set(pull) != {"number", "base_sha"} \
                or not _COMMIT.match(str(pull.get("base_sha"))) \
                or not ((trigger == "merge_group" and number is None) or (_count(number) and number > 0)):
            problems.append("the pull request is not {number, base_sha} (number null only for merge_group)")
    return problems


def _obligations_problems(obligations: Any) -> list[str]:
    if not isinstance(obligations, Mapping):
        return ["the obligations are not an object"]
    members = set(obligations)
    if not OBLIGATIONS_MEMBERS <= members or members - OBLIGATIONS_MEMBERS - OPTIONAL_OBLIGATIONS_MEMBERS:
        return [f"the obligations are not {{{', '.join(sorted(OBLIGATIONS_MEMBERS))}}} "
                f"(with {', '.join(sorted(OPTIONAL_OBLIGATIONS_MEMBERS))} optional)"]
    problems = []
    if not isinstance(obligations["set_version"], str) or not obligations["set_version"]:
        problems.append("the obligations name no set version")
    for member in ("rule_map_sha256", "sha256"):
        if not isinstance(obligations[member], str) or not _SHA256.match(obligations[member]):
            problems.append(f"the obligations' {member} is not a SHA-256 (64 lowercase hex characters)")
    extensions = obligations.get("extensions_sha256")
    if extensions is not None and (not isinstance(extensions, str) or not _SHA256.match(extensions)):
        problems.append("the obligations' extensions_sha256 is not null or a SHA-256 (64 lowercase hex characters)")
    total = obligations["total"]
    tallies = [obligations[m] for m in ("by_status", "by_obligation")]
    if not _count(total) or not all(isinstance(t, Mapping) and all(isinstance(k, str) and _count(v)
                                                                    for k, v in t.items()) for t in tallies):
        problems.append("the obligations' total and tallies are not counts")
    elif any(sum(t.values()) != total for t in tallies):
        problems.append(f"the obligations' counts do not add up: total {total}, by_status "
                        f"{sum(tallies[0].values())}, by_obligation {sum(tallies[1].values())}")
    return problems


def _results_problems(statement: Mapping[str, Any], allow_self_reported: bool) -> list[str]:
    trigger = (statement.get("predicate") or {}).get("trigger")
    kind = RESULTS_KINDS[statement["predicateType"]]
    if kind == "self_reported":
        if trigger not in SELF_REPORTED_TRIGGERS:
            return [f"a self-reported predicate with trigger {trigger!r} (only cli results are self-reported)"]
        if not allow_self_reported:
            return ["the results are self-reported by the uploader's CLI (trigger cli), not scanned by Provance; "
                    "accept them with --allow-self-reported"]
    elif trigger not in SCANNED_TRIGGERS[statement["predicateType"]]:
        allowed = ", ".join(sorted(SCANNED_TRIGGERS[statement["predicateType"]]))
        return [f"Provance's scan predicate with trigger {trigger!r} (this version's own runs are {allowed})"]
    return []


def _check_signed_statement(
    report: Report, envelope: Mapping[str, Any], trusted_keys: Mapping[str, keyset.TrustedKey],
    signed_at: Callable[[Any], str | None], allow_self_reported: bool,
) -> tuple[bytes | None, Any, bool]:
    """Layers ``envelope``, ``statement`` and ``results``: the payload, the Statement and whether it is readable.

    ``signed_at`` gives the time a retired key is checked against, from the Statement (5.4).
    """
    payload: bytes | None = None
    statement: Any = None
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        (signature,) = envelope["signatures"]
        sig = base64.b64decode(signature["sig"], validate=True)
        statement = json.loads(payload)
    except (json.JSONDecodeError, KeyError, ValueError, TypeError):
        report.fail("envelope", "the DSSE envelope cannot be read")
    else:
        check = keyset.verify_bytes(str(signature.get("keyid")), sig, _pae(str(envelope.get("payloadType")), payload),
                                    trusted_keys, signed_at=signed_at(statement))
        if not check.valid or envelope.get("payloadType") != DSSE_PAYLOAD_TYPE:
            report.fail("envelope", f"signature {check.reason} (key {check.key_id})")
    for problem in _statement_problems(statement) if payload is not None else ["no Statement to read"]:
        report.fail("statement", problem)
    readable = isinstance(statement, Mapping) and "statement" not in report.failures
    # A v1 Statement's own members fail layer statement, but leave it readable for the layers after it.
    for problem in _v1_problems(statement["predicate"]) if readable and statement.get("predicateType") in \
            V1_PREDICATES else []:
        report.fail("statement", problem)
    for problem in _results_problems(statement, allow_self_reported) if readable else ["no Statement to read"]:
        report.fail("results", problem)
    return payload, statement, readable


def _check_expected(report: Report, statement: Any, readable: bool, repository: str | None,
                    commit: str | None) -> None:
    """Layer ``expected``: the subject is the repository and commit the caller expects."""
    named = (statement.get("subject") or [{}])[0] if readable else {}
    if repository is not None and named.get("name") != REPOSITORY_PREFIX + repository:
        report.fail("expected", f"the attestation is about {named.get('name')}, not {REPOSITORY_PREFIX + repository}")
    if commit is not None and (named.get("digest") or {}).get("gitCommit") != commit:
        report.fail("expected", f"the attestation is about commit {(named.get('digest') or {}).get('gitCommit')}, "
                                f"not {commit}")


def _summarise_statement(report: Report, statement: Any, readable: bool) -> None:
    """The trigger and results kind when the Statement is readable; what was scanned when every layer passed."""
    if not readable:
        return
    predicate = statement["predicate"]
    kind = RESULTS_KINDS[statement["predicateType"]]
    report.summary.append(f"Trigger: {predicate.get('trigger')}; results: {kind} ("
                          + ("reported by the uploader's CLI, not scanned by Provance"
                             if kind == "self_reported" else "scanned by Provance from GitHub") + ").")
    if not report.valid:
        return
    (named,) = statement["subject"]
    findings = predicate["findings"]
    provenance = predicate.get("ai_provenance") or {}
    engine = predicate.get("detector_engine_version")
    versions = (f"detectors {predicate['detector_set_version']}, engine "
                + (engine or "not recorded"))
    if kind == "self_reported":
        report.summary.append(
            f"{named['name']} at {named['digest']['gitCommit']}: results reported by the Provance CLI "
            f"({versions}) and received by Provance on "
            f"{predicate['scanned_at'][:10]}: {findings.get('total')} finding(s), findings SHA-256 "
            f"{findings['sha256']}. Provance did not scan this commit.")
    else:
        report.summary.append(
            f"{named['name']} at {named['digest']['gitCommit']} was scanned by Provance Scan "
            f"({versions}) on {predicate['scanned_at'][:10]}: "
            f"{findings.get('total')} finding(s), findings SHA-256 {findings['sha256']}.")
    if provenance:
        # partial_reason on a scanned run; reason on a CLI run (not_read, cli_run: SCAN-045).
        reason = provenance.get("partial_reason") or provenance.get("reason")
        report.summary.append(f"AI-code provenance: {provenance.get('status')}"
                              + (f" ({reason})" if isinstance(reason, str) and reason else "") + ".")
    pull = predicate.get("pull_request")
    if isinstance(pull, Mapping):
        report.summary.append(("Merge queue run" if pull.get("number") is None else f"Pull request #{pull['number']}")
                              + f" against base commit {pull.get('base_sha')}.")
    obligations = predicate.get("obligations")
    if isinstance(obligations, Mapping):
        statuses = ", ".join(f"{k} {v}" for k, v in sorted(obligations["by_status"].items())) or "none"
        report.summary.append(
            f"Obligation results: {obligations['total']} (by status: {statuses}), obligation set "
            f"{obligations['set_version']}, results SHA-256 {obligations['sha256']}, rule map SHA-256 "
            f"{obligations['rule_map_sha256']}"
            + (f", policy extensions SHA-256 {obligations['extensions_sha256']} (its format only is checked)"
               if obligations.get("extensions_sha256") else "") + ".")
    elif "obligations" in predicate:
        report.summary.append("Obligation results: none reported by this CLI upload.")
    trace = predicate.get("cursor_agent_trace")
    if isinstance(trace, Mapping) and isinstance(trace.get("status"), str):
        records = trace.get("records")
        report.summary.append(f"Cursor Agent Trace: {trace['status']}"
                              + (f" ({records} record(s))" if isinstance(records, int) else "") + ".")


def verify_scan_attestation(
    document: Mapping[str, Any], *, trusted_keys: Mapping[str, keyset.TrustedKey],
    tsa_roots: Sequence[x509.Certificate] = (), require_timestamp: bool = False,
    repository: str | None = None, commit: str | None = None, allow_self_reported: bool = False,
) -> Report:
    """Verify a Scan attestation document (see the module docstring).

    ``repository`` (``owner/repo``) and ``commit`` are what you expect it to
    be about; when given, a different subject fails layer ``expected``.
    ``allow_self_reported`` accepts a CLI upload's self-reported results
    (layer ``results`` fails on them otherwise).

    Raises:
        BundleError: the document is not a Scan attestation this verifier can read.
    """
    if not is_scan_attestation(document) or document.get("format_version") != SCAN_FORMAT_VERSION:
        raise BundleError(f"unsupported attestation format {document.get('format')} {document.get('format_version')}")
    report = Report()
    report.checked.extend(SCAN_LAYERS)
    line = document.get("record") if isinstance(document.get("record"), Mapping) else {}
    record = line.get("record") if isinstance(line.get("record"), Mapping) else {}

    # 1. envelope, 2. statement and results
    envelope = document.get("envelope") if isinstance(document.get("envelope"), Mapping) else {}
    payload, statement, readable = _check_signed_statement(
        report, envelope, trusted_keys, lambda _statement: record.get("recorded_at"), allow_self_reported)
    predicate = statement.get("predicate") if readable else {}

    # 3. record (its pin of this envelope and run), 4. chain, 5. checkpoint, 6. timestamp
    proof = check_record_proof(document, SCAN_RECORD_TYPE, trusted_keys, tsa_roots, require_timestamp)
    merge_report(report, proof.report)
    subject = record.get("subject") if isinstance(record.get("subject"), Mapping) else {}
    if payload is None or subject.get("sha256") != hashlib.sha256(payload).hexdigest():
        report.fail("record", "the record does not pin this envelope's payload (the Statement was changed)")
    if readable and (subject.get("id") != predicate.get("run_id")
                     or record.get("chain_id") != f"scan:{predicate['repository']['github_repository_id']}"):
        report.fail("record", "the record is not this run's, on this repository's chain")
    chain, cp, cp_statement, check = proof.chain, proof.checkpoint, proof.checkpoint_statement, proof.signature

    # 7. expected
    _check_expected(report, statement, readable, repository, commit)

    _summarise_statement(report, statement, readable)
    if report.valid:
        report.summary.append(f"Signed by key {envelope['signatures'][0]['keyid']}; record {line.get('record_id')} is "
                              f"at position {line.get('position')} of {chain.get('chain_id')}.")
        if cp.get("_verified_time"):
            report.summary.append(f"Checkpoint #{cp_statement.get('sequence')} signed by key {check.key_id}, "
                                  f"timestamped {cp['_verified_time']} by {cp.get('_tsa_subject')}.")
        else:
            report.summary.append(f"Checkpoint #{cp_statement.get('sequence')} signed by key {check.key_id}; "
                                  "its timestamp was not verified.")
    return report


def is_scan_check(document: Any) -> bool:
    """Whether a parsed JSON document is a Scan check proof (GET /v1/scan/checks/{id}/proof)."""
    return isinstance(document, Mapping) and document.get("format") == CHECK_FORMAT


def _check_head(report: Report, document: Mapping[str, Any], record: Mapping[str, Any], result: Mapping[str, Any],
                trusted_keys: Mapping[str, keyset.TrustedKey], tsa_roots: Sequence[x509.Certificate],
                require_timestamp: bool) -> None:
    """Layers ``head_attestation`` (the head run's attestation verifies as a whole) and ``check`` (it is the
    attestation of the run the check judged, at the check's head commit, and the check record names it)."""
    inputs = [i for i in record.get("inputs") or [] if isinstance(i, Mapping) and i.get("kind") == "scan_statement"]
    head = document.get("head_attestation")
    if head is None:
        if inputs:
            report.fail("check", "the check record names its head run's Statement, but the proof does not carry "
                                 "the head attestation")
        return
    if not is_scan_attestation(head):
        report.fail("head_attestation", "the head attestation is not a provance-scan-attestation document")
        return
    try:
        head_report = verify_scan_attestation(head, trusted_keys=trusted_keys, tsa_roots=tsa_roots,
                                              require_timestamp=require_timestamp)
    except BundleError as exc:
        report.fail("head_attestation", str(exc))
        return
    for layer, failures in head_report.failures.items():
        for failure in failures:
            report.fail("head_attestation", f"layer {layer}: {failure}")
    report.warnings.extend(f"head attestation: {w}" for w in head_report.warnings
                           if f"head attestation: {w}" not in report.warnings)
    try:
        payload = base64.b64decode(head["envelope"]["payload"], validate=True)
        statement = json.loads(payload)
        named = statement["subject"][0]
        repository_id = statement["predicate"]["repository"]["github_repository_id"]
    except (KeyError, IndexError, TypeError, ValueError):
        report.fail("check", "the head attestation's Statement cannot be read")
        return
    if head.get("run_id") != result.get("head_run_id"):
        report.fail("check", f"the head attestation is run {head.get('run_id')}'s, not the head run "
                             f"{result.get('head_run_id')} the check judged")
    if [(i.get("id"), i.get("sha256")) for i in inputs] != [(result.get("head_run_id"),
                                                            hashlib.sha256(payload).hexdigest())]:
        report.fail("check", "the check record does not name the head run's Statement (by its payload's SHA-256)")
    if (named.get("digest") or {}).get("gitCommit") != result.get("head_sha") \
            or repository_id != result.get("github_repository_id"):
        report.fail("check", "the head attestation is not about the check's repository at its head commit")


def _check_override(report: Report, override: Any, check_id: Any, record: Mapping[str, Any],
                    result: Mapping[str, Any], trusted_keys: Mapping[str, keyset.TrustedKey],
                    tsa_roots: Sequence[x509.Certificate], require_timestamp: bool) -> None:
    """One override: its record's proof (layers ``override_record``, ``override_chain``, ``override_checkpoint``,
    ``override_timestamp``) and, in layer ``check``, that it is a person's override of this check at its head."""
    if not isinstance(override, Mapping):
        report.fail("override_record", "an override is not an object")
        return
    label = f"override {override.get('override_id')}: "
    proof = check_record_proof(override, OVERRIDE_RECORD_TYPE, trusted_keys, tsa_roots, require_timestamp)
    merge_report(report, proof.report, prefix="override_", label=label)
    line = override.get("record") if isinstance(override.get("record"), Mapping) else {}
    o_record = line.get("record") if isinstance(line.get("record"), Mapping) else {}
    subject = o_record.get("subject") if isinstance(o_record.get("subject"), Mapping) else {}
    activity = o_record.get("activity") if isinstance(o_record.get("activity"), Mapping) else {}
    context = activity.get("context") if isinstance(activity.get("context"), Mapping) else {}
    named = [i for i in o_record.get("inputs") or [] if isinstance(i, Mapping) and i.get("kind") == "scan_check"]
    outcome = o_record.get("outcome") if isinstance(o_record.get("outcome"), Mapping) else {}
    actor = o_record.get("actor") if isinstance(o_record.get("actor"), Mapping) else {}
    if [i.get("id") for i in named] != [check_id] or o_record.get("chain_id") != record.get("chain_id"):
        report.fail("check", label + "its record does not name this check, on this check's chain")
    if not (override.get("head_sha") == result.get("head_sha") == context.get("head_sha")):
        report.fail("check", label + "it is not for the check's head commit")
    if subject.get("id") != override.get("override_id") or subject.get("sha256") != override.get("reason_sha256"):
        report.fail("check", label + "its record does not pin this override's reason (reason_sha256)")
    if (named[0].get("sha256") if len(named) == 1 else None) != override.get("blocking_sha256") \
            or outcome.get("blocking_sha256") != override.get("blocking_sha256"):
        report.fail("check", label + "its record does not pin the blocking results it overrode (blocking_sha256)")
    if actor.get("type") != "user":
        report.fail("check", label + "it was not made by a person")
    if override.get("blocking_sha256") != result.get("blocking_sha256"):
        report.warnings.append(label + "it overrode other blocking results than the check's latest ones")


def verify_scan_check(
    document: Mapping[str, Any], *, trusted_keys: Mapping[str, keyset.TrustedKey],
    tsa_roots: Sequence[x509.Certificate] = (), require_timestamp: bool = False,
) -> Report:
    """Verify a Scan check proof (format ``provance-scan-check``, version 1; GET /v1/scan/checks/{id}/proof).

    A pull request's Provance check is recorded on the repository's chain as a ``scan_check`` record whose subject
    SHA-256 is the SHA-256 of the RFC 8785 form of the check's ``result``, with the head run's Statement and the
    policy version as its inputs; each person's override is a ``scan_check_override`` record naming the check.
    Layers ``record``, ``chain``, ``checkpoint`` and ``timestamp`` check the check's record as for an attestation
    (spec 8.5, 9.19); ``head_attestation`` verifies the head run's attestation whole; ``check`` ties them
    together (the result is the record's subject, the attestation is the head run's, at the head commit, and
    named by the record; each override names this check, its head commit, its reason and the blocking results it
    overrode, and was made by a person); ``override_record``, ``override_chain``, ``override_checkpoint`` and
    ``override_timestamp`` check each override's record.

    Raises:
        BundleError: the document is not a Scan check proof this verifier can read.
    """
    if not is_scan_check(document) or document.get("format_version") != CHECK_FORMAT_VERSION:
        raise BundleError(f"unsupported check format {document.get('format')} {document.get('format_version')}")
    report = Report()
    report.checked.extend(CHECK_LAYERS)
    proof = check_record_proof(document, CHECK_RECORD_TYPE, trusted_keys, tsa_roots, require_timestamp)
    merge_report(report, proof.report)
    line = document.get("record") if isinstance(document.get("record"), Mapping) else {}
    record = line.get("record") if isinstance(line.get("record"), Mapping) else {}
    result = document.get("result") if isinstance(document.get("result"), Mapping) else {}
    check_id = document.get("check_id")
    subject = record.get("subject") if isinstance(record.get("subject"), Mapping) else {}
    if subject.get("sha256") != _jcs_hash(dict(result)) or subject.get("id") != check_id \
            or result.get("check_id") != check_id:
        report.fail("check", "the check's result is not the record's subject (it was changed, or is another check's)")
    if record.get("chain_id") != f"scan:{result.get('github_repository_id')}":
        report.fail("check", "the check record is not on the check's repository chain")
    _check_head(report, document, record, result, trusted_keys, tsa_roots, require_timestamp)
    overrides = document.get("overrides")
    if not isinstance(overrides, list):
        report.fail("override_record", "the proof's overrides are not a list")
        overrides = []
    for override in overrides:
        _check_override(report, override, check_id, record, result, trusted_keys, tsa_roots, require_timestamp)
    if report.valid:
        cp, cp_statement = proof.checkpoint, proof.checkpoint_statement
        report.summary.append(
            f"Check {check_id} ({result.get('trigger')}"
            + (f", pull request #{result['pull_number']}" if result.get("pull_number") is not None else "")
            + f") at head commit {result.get('head_sha')}: conclusion {result.get('conclusion')}, "
            f"{result.get('blocking')} blocking and {result.get('warnings')} warning result(s), "
            + (f"policy version {result['policy_version']}." if result.get("policy_version") is not None
               else "the default policy (no saved version)."))
        report.summary.append(f"Record {line.get('record_id')} is at position {line.get('position')} of "
                              f"{proof.chain.get('chain_id')}; checkpoint #{cp_statement.get('sequence')} "
                              + (f"timestamped {cp['_verified_time']} by {cp.get('_tsa_subject')}."
                                 if cp.get("_verified_time") else "(its timestamp was not verified)."))
        report.summary.append(f"Overridden by a person {len(overrides)} time(s) at this head commit."
                              if overrides else "Not overridden.")
    return report


def _check_anchor(report: Report, anchor: Any, envelope: Mapping[str, Any], statement: Any, readable: bool,
                  trusted_keys: Mapping[str, keyset.TrustedKey], tsa_roots: Sequence[x509.Certificate],
                  require_timestamp: bool) -> None:
    """Layer ``anchor`` (SCAN-028): the leaf names this Statement, it is in the public tree a signed checkpoint
    commits, and that tree is a prefix of the latest one; layer ``timestamp``: the checkpoint's RFC 3161 token."""
    if not isinstance(anchor, Mapping):
        report.fail("anchor", "the anchor is not an object")
        return
    leaf = anchor.get("leaf") if isinstance(anchor.get("leaf"), Mapping) else {}
    named = (statement.get("subject") or [{}])[0] if readable else {}
    predicate = statement.get("predicate") if readable and isinstance(statement.get("predicate"), Mapping) else {}
    try:
        payload_sha256 = hashlib.sha256(base64.b64decode(envelope.get("payload") or "")).hexdigest()
    except ValueError:
        payload_sha256 = None
    expected = {
        "type": PUBLIC_LEAF_TYPE, "repository": named.get("name"),
        "github_repository_id": (predicate.get("repository") or {}).get("github_repository_id"),
        "commit": (named.get("digest") or {}).get("gitCommit"), "run_id": predicate.get("run_id"),
        "statement_sha256": payload_sha256, "scanned_at": predicate.get("scanned_at"),
    }
    if dict(leaf) != expected:
        report.fail("anchor", "the anchor's leaf does not name this Statement (repository, commit, run, its SHA-256 "
                              "and scanned_at)")
        return
    checkpoint = anchor.get("checkpoint") if isinstance(anchor.get("checkpoint"), Mapping) else {}
    cp_statement = checkpoint.get("statement") if isinstance(checkpoint.get("statement"), Mapping) else {}
    if cp_statement.get("type") != CHECKPOINT_V2 or _jcs_hash(cp_statement) != checkpoint.get("statement_sha256"):
        report.fail("anchor", "the anchor's checkpoint is not a version 2 checkpoint statement with its own SHA-256")
        return
    check = keyset.verify_block(cp_statement, checkpoint.get("signature"), trusted_keys,
                                signed_at=cp_statement.get("created_at"))
    if not check.valid:
        report.fail("anchor", f"the anchor's checkpoint signature does not verify ({check.reason})")
        return
    try:
        size, root = int(cp_statement["public_tree_size"]), bytes.fromhex(cp_statement["public_tree_root"])
        path = [bytes.fromhex(p) for p in anchor.get("inclusion_path") or []]
        index = int(anchor.get("leaf_index"))
    except (KeyError, TypeError, ValueError):
        report.fail("anchor", "the anchor's tree size, root, index or path cannot be read")
        return
    if not merkle.verify_inclusion(merkle.leaf_hash(canonicalize(dict(leaf))), index, size, path, root):
        report.fail("anchor", f"the leaf is not leaf {index} of the public tree checkpoint "
                              f"#{cp_statement.get('sequence')} signed")
        return
    latest = anchor.get("latest")
    if latest is not None:
        l_statement = latest.get("statement") if isinstance(latest, Mapping) else None
        if not isinstance(l_statement, Mapping) or l_statement.get("type") != CHECKPOINT_V2 \
                or not keyset.verify_block(l_statement, latest.get("signature"), trusted_keys,
                                           signed_at=l_statement.get("created_at")).valid:
            report.fail("anchor", "the latest checkpoint in the anchor is not a signed version 2 statement")
            return
        try:
            consistent = merkle.verify_consistency(
                size, int(l_statement["public_tree_size"]), root, bytes.fromhex(l_statement["public_tree_root"]),
                [bytes.fromhex(p) for p in latest.get("consistency_path") or []])
        except (KeyError, TypeError, ValueError):
            consistent = False
        if not consistent:
            report.fail("anchor", "the public tree of the latest checkpoint does not extend the one the leaf is in")
            return
    report.checked.append("timestamp")
    cp = {"statement": dict(cp_statement), "tsa": {"status": checkpoint.get("tsa_status"),
                                                    "token": checkpoint.get("tsa_token"),
                                                    "nonce": checkpoint.get("tsa_nonce")}}
    check_timestamp(f"Checkpoint #{cp_statement.get('sequence')}", cp, tsa_roots, require_timestamp, report)
    if report.valid:
        when = (f"timestamped {cp['_verified_time']} by {cp.get('_tsa_subject')}" if cp.get("_verified_time")
                else "its timestamp not verified")
        report.summary.append(
            f"Anchored: leaf {index} of the public Scan tree that checkpoint #{cp_statement.get('sequence')} signed "
            f"({when}); it names no organisation." + (
                f" The latest checkpoint (#{latest['statement'].get('sequence')}) extends that tree."
                if latest is not None else ""))


def verify_scan_public_attestation(
    document: Mapping[str, Any], *, trusted_keys: Mapping[str, keyset.TrustedKey],
    repository: str | None = None, commit: str | None = None, allow_self_reported: bool = False,
    tsa_roots: Sequence[x509.Certificate] = (), require_timestamp: bool = False,
) -> Report:
    """Verify a public Scan attestation (format ``provance-scan-public-attestation``, version 1 or 2).

    Version 2 may carry an ``anchor`` (SCAN-028): the run's leaf in the tenant-free public Scan tree, its
    inclusion in the tree a signed and timestamped checkpoint commits, and a consistency proof to the latest
    checkpoint. With it, layers ``anchor`` and ``timestamp`` run, and the Statement is shown to be committed by
    that checkpoint by the TSA's time (``require_timestamp`` makes a missing or unverified timestamp a failure).

    A public repository's latest attestation, served with no account, is the
    signed Statement only: the run's record, its chain path and the checkpoint
    carry the organisation's id, so they are withheld. Layers ``envelope``,
    ``statement``, ``results`` and ``expected`` run as for a full attestation;
    a retired key is checked against the Statement's own ``scanned_at``. What
    this proves: Provance's key signed this Statement. What it does not: that
    the Statement is on the repository's chain, or when it was signed by any
    clock but Provance's (a summary line and a warning say so); the
    organisation's full attestation proves both.

    Raises:
        BundleError: the document is not a public Scan attestation this verifier can read.
    """
    if not is_scan_public_attestation(document) or document.get("format_version") not in PUBLIC_FORMAT_VERSIONS:
        raise BundleError(f"unsupported attestation format {document.get('format')} {document.get('format_version')}")
    report = Report()
    report.checked.extend(PUBLIC_LAYERS)
    envelope = document.get("envelope") if isinstance(document.get("envelope"), Mapping) else {}

    def scanned_at(statement: Any) -> str | None:
        predicate = statement.get("predicate") if isinstance(statement, Mapping) else None
        return predicate.get("scanned_at") if isinstance(predicate, Mapping) else None

    _, statement, readable = _check_signed_statement(report, envelope, trusted_keys, scanned_at, allow_self_reported)
    _check_expected(report, statement, readable, repository, commit)
    _summarise_statement(report, statement, readable)
    if report.valid:
        report.summary.append(f"Signed by key {envelope['signatures'][0]['keyid']}.")
    anchor = document.get("anchor") if document.get("format_version") == 2 else None
    if anchor is not None:
        report.checked.append("anchor")
        _check_anchor(report, anchor, envelope, statement, readable, trusted_keys, tsa_roots, require_timestamp)
        return report
    if require_timestamp:
        report.fail("timestamp", "this public attestation has no anchor, so there is no timestamp to require")
    report.warnings.append("A public attestation is the signed Statement only: its record, chain and timestamped "
                           "checkpoint are withheld (they carry the organisation's id), so it is not shown to be on "
                           "the repository's chain or when it was made. Ask the organisation for the full "
                           "attestation to check those.")
    return report
