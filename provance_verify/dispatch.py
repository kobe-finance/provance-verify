# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Verify any file provance-verify reads, chosen by its content as the CLI chooses (for the browser, TRUST-005).

:func:`verify_file` takes the file's bytes and what the user trusts (a key set, TSA certificates) and returns
``(kind, report)``. The order of the checks is the CLI's: a matrix approval statement, a rule release or pack
version statement, a Monitor event proof, a
Monitor window, incident or report proof, a Scan check proof, a public Scan attestation, a Scan attestation, and
otherwise an evidence bundle (a ZIP). Options a kind does not take are ignored here; the CLI refuses them.
``tests/test_dispatch.py`` checks that this gives the CLI's result for every conformance set.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography import x509

from provance_verify import keys as keyset
from provance_verify.approval import is_approval_statement, verify_approval_statement
from provance_verify.bundle import Report, verify_bundle
from provance_verify.rule_statements import is_rule_statement, verify_rule_statement
from provance_verify.monitor import is_monitor_event_proof, verify_monitor_event_proof
from provance_verify.monitor_records import is_monitor_record_proof, verify_monitor_record_proof
from provance_verify.scan import (
    is_scan_attestation,
    is_scan_check,
    is_scan_public_attestation,
    verify_scan_attestation,
    verify_scan_check,
    verify_scan_public_attestation,
)


def json_document(content: bytes) -> Any:
    """The file as JSON, or None when it is something else (a bundle is a ZIP)."""
    if content.startswith(b"PK"):
        return None
    try:
        return json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def kind_of(content: bytes) -> str:
    """What the file is: approval_statement, rule_statement, monitor_event_proof, monitor_record_proof, scan_check,
    scan_public_attestation, scan_attestation or bundle."""
    document = json_document(content)
    for kind, test in (("approval_statement", is_approval_statement), ("rule_statement", is_rule_statement),
                       ("monitor_event_proof", is_monitor_event_proof),
                       ("monitor_record_proof", is_monitor_record_proof), ("scan_check", is_scan_check),
                       ("scan_public_attestation", is_scan_public_attestation),
                       ("scan_attestation", is_scan_attestation)):
        if test(document):
            return kind
    return "bundle"


def verify_file(content: bytes, *, trusted_keys: Mapping[str, keyset.TrustedKey],
                tsa_roots: Sequence[x509.Certificate] = (), require_timestamp: bool = False,
                export_archive: bytes | None = None, repository: str | None = None, commit: str | None = None,
                allow_self_reported: bool = False) -> tuple[str, Report]:
    """Verify the file as its kind (module docstring).

    Raises:
        BundleError: the file is none of the kinds this verifier reads.
    """
    kind = kind_of(content)
    document = json_document(content)
    roots = list(tsa_roots)
    if kind == "approval_statement":
        return kind, verify_approval_statement(document, trusted_keys=trusted_keys)
    if kind == "rule_statement":
        return kind, verify_rule_statement(document, trusted_keys=trusted_keys)
    if kind == "monitor_event_proof":
        return kind, verify_monitor_event_proof(document, trusted_keys=trusted_keys, tsa_roots=roots,
                                                require_timestamp=require_timestamp and "format" in document)
    if kind == "monitor_record_proof":
        return kind, verify_monitor_record_proof(document, trusted_keys=trusted_keys, tsa_roots=roots,
                                                 require_timestamp=require_timestamp)
    if kind == "scan_check":
        return kind, verify_scan_check(document, trusted_keys=trusted_keys, tsa_roots=roots,
                                       require_timestamp=require_timestamp)
    if kind == "scan_public_attestation":
        return kind, verify_scan_public_attestation(document, trusted_keys=trusted_keys, repository=repository,
                                                    commit=commit, allow_self_reported=allow_self_reported,
                                                    tsa_roots=roots, require_timestamp=require_timestamp)
    if kind == "scan_attestation":
        return kind, verify_scan_attestation(document, trusted_keys=trusted_keys, tsa_roots=roots,
                                             require_timestamp=require_timestamp, repository=repository,
                                             commit=commit, allow_self_reported=allow_self_reported)
    return kind, verify_bundle(content, trusted_keys=trusted_keys, tsa_roots=roots, export_archive=export_archive,
                               require_timestamp=require_timestamp)


def verify_for_browser(content: bytes, key_set_json: str, tsa_pems: Sequence[str],
                       options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The browser worker's call: the file's bytes, the key set as JSON text, TSA certificates as PEM text, and
    options (``require_timestamp``, ``repository``, ``commit``, ``allow_self_reported``). Returns
    ``{kind, report}`` or ``{error}`` for an input that cannot be read (the CLI's exit status 2)."""
    from provance_verify.bundle import BundleError

    opts = dict(options or {})
    try:
        trusted = keyset.parse_key_set(json.loads(key_set_json), "the key set you gave")
        roots = [cert for pem in tsa_pems for cert in x509.load_pem_x509_certificates(pem.encode())]
        kind, report = verify_file(content, trusted_keys=trusted, tsa_roots=roots,
                                   require_timestamp=bool(opts.get("require_timestamp")),
                                   repository=opts.get("repository"), commit=opts.get("commit"),
                                   allow_self_reported=bool(opts.get("allow_self_reported")))
    except (ValueError, keyset.KeySetError, BundleError) as exc:
        return {"error": str(exc)}
    return {"kind": kind, "report": report.as_dict()}
