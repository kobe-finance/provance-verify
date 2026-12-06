# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""``provance-verify``: check a Provance evidence bundle, a Scan attestation, a matrix approval statement,
a rule release or pack version statement (or a seal) offline.

    provance-verify BUNDLE.zip --keys provance-keys.json --tsa-cert tsa.pem [--export EXPORT.zip]
    provance-verify ATTESTATION.json --keys provance-keys.json --tsa-cert tsa.pem [--repository OWNER/REPO]
                    [--commit SHA] [--allow-self-reported]
    provance-verify PUBLIC-ATTESTATION.json --keys provance-keys.json [--repository OWNER/REPO] [--commit SHA]
    provance-verify CHECK-PROOF.json --keys provance-keys.json --tsa-cert tsa.pem
    provance-verify MONITOR-PROOF.json --keys provance-keys.json --tsa-cert tsa.pem   (an event, hour, incident or report)
    provance-verify matrix-approval-<score>.json --keys provance-keys.json
    provance-verify RULE-RELEASE.json --keys provance-keys.json      (or a rule pack version statement)
    provance-verify --seal seal.json --keys provance-keys.json OUTPUT [MORE ...]   (.jsonl and other text, .parquet, .xlsx)

``--fetch-keys`` in place of ``--keys`` downloads the key set: Provance's static
mirror first, then the API (or the ``--keys-url`` sources given). Nothing else
is ever fetched.

Exit status: 0 verified, 1 a check failed, 2 the input could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from provance_verify import __version__
from provance_verify import keys as keyset
from provance_verify import tsa
from provance_verify.approval import is_approval_statement, verify_approval_statement
from provance_verify.rule_statements import is_rule_statement, verify_rule_statement
from provance_verify.monitor import is_monitor_event_proof, verify_monitor_event_proof
from provance_verify.monitor_records import is_monitor_record_proof, verify_monitor_record_proof
from provance_verify.bundle import BundleError, Report, verify_bundle
from provance_verify.scan import (
    is_scan_attestation,
    is_scan_check,
    is_scan_public_attestation,
    verify_scan_attestation,
    verify_scan_check,
    verify_scan_public_attestation,
)
from provance_verify.seal import verify_seal


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="provance-verify",
        description="Verify a Provance evidence bundle, a Scan attestation or check proof, a matrix approval "
                    "statement, a Monitor "
                    "event proof or a sealed output without contacting Provance "
                    "(--fetch-keys downloads only the public key set).",
    )
    parser.add_argument("paths", nargs="+",
                        help="the evidence bundle (ZIP), a Scan attestation (JSON, from "
                             "GET /v1/scan/runs/{id}/attestation, or a public repository's from "
                             "GET /v1/scan/public/{owner}/{repo}/attestation), a Scan check proof (JSON, from "
                             "GET /v1/scan/checks/{id}/proof), a matrix approval statement (JSON, "
                             "downloaded from the Rules page) or a rule release or pack version statement (JSON); with --seal, the output's file(s) in delivered order (a "
                             ".parquet or .xlsx file's leaves are its rows, any other file's its lines)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--keys",
                        help="the key set you downloaded from GET /v1/engine/provenance/public-key (never the bundle's)")
    source.add_argument("--fetch-keys", action="store_true",
                        help=f"download the key set: {keyset.MIRROR_URL}, then {keyset.API_URL} if the mirror "
                             "cannot be read, or the API once for a key the mirror lacks (the only network access the verifier makes)")
    parser.add_argument("--keys-url", action="append", default=[],
                        help="with --fetch-keys: an https URL to fetch the key set from, tried in the order given "
                             "in place of the defaults (repeatable)")
    parser.add_argument("--tsa-cert", action="append", default=[],
                        help="PEM certificate of the timestamp authority you trust (repeatable)")
    parser.add_argument("--export", help="the export archive (ZIP) the bundle describes")
    parser.add_argument("--repository", help="Scan attestation: the GitHub repository (owner/repo) it must be about")
    parser.add_argument("--commit", help="Scan attestation: the commit SHA it must be about")
    parser.add_argument("--allow-self-reported", action="store_true",
                        help="Scan attestation: accept results the uploader's CLI reported (trigger cli), which "
                             "Provance received but did not scan; refused by default")
    parser.add_argument("--seal", help="verify this seal (JSON) against the given output file(s) instead of a bundle")
    parser.add_argument("--require-timestamp", action="store_true",
                        help="fail when a checkpoint is not timestamped or its timestamp cannot be checked")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--version", action="version", version=f"provance-verify {__version__}")
    return parser


def _print(report: Report, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.as_dict(), indent=2))
        return
    print("VERIFIED" if report.valid else "NOT VERIFIED")
    for line in report.summary:
        print(f"  {line}")
    for layer in report.checked:  # in the order the layers were checked
        failures = report.failures.get(layer)
        print(f"  [{'ok' if not failures else 'FAILED'}] {layer}")
        for failure in failures or []:
            print(f"      - {failure}")
    for warning in report.warnings:
        print(f"  warning: {warning}")


def _json_document(content: bytes) -> object | None:
    """The file as JSON, or None when it is something else (a bundle is a ZIP)."""
    if content.startswith(b"PK"):
        return None
    try:
        return json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _signed_statement(document: dict, args: argparse.Namespace, trusted: dict) -> Report | None:
    """A saved matrix approval, rule release or pack version statement's report, or None (an input error was
    printed) for options it cannot use."""
    what = "a matrix approval statement" if is_approval_statement(document) else "a rule release or pack version"
    if args.export or args.repository or args.commit or args.allow_self_reported or args.require_timestamp:
        print("provance-verify: --export, --repository, --commit, --allow-self-reported and --require-timestamp "
              f"are not for {what} (it carries no timestamp)", file=sys.stderr)
        return None
    if is_approval_statement(document):
        report = verify_approval_statement(document, trusted_keys=trusted)
    else:
        report = verify_rule_statement(document, trusted_keys=trusted)
    if args.tsa_cert:
        report.warnings.append(f"--tsa-cert was not used: {what} carries no timestamp")
    return report


def _public_attestation(document: dict, args: argparse.Namespace, trusted: dict) -> Report | None:
    """A public Scan attestation's report, or None (an input error was printed) for options it cannot use."""
    if args.export:
        print("provance-verify: --export is not for a public Scan attestation", file=sys.stderr)
        return None
    report = verify_scan_public_attestation(document, trusted_keys=trusted, repository=args.repository,
                                            commit=args.commit, allow_self_reported=args.allow_self_reported,
                                            tsa_roots=tsa.load_certificates(args.tsa_cert),
                                            require_timestamp=args.require_timestamp)
    if args.tsa_cert and not document.get("anchor"):
        report.warnings.append("--tsa-cert was not used: this public Scan attestation has no anchor, so no timestamp")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.keys_url and not args.fetch_keys:
        parser.error("--keys-url needs --fetch-keys")
    try:
        if args.fetch_keys:
            trusted, key_source = keyset.fetch_key_set(args.keys_url or keyset.DEFAULT_SOURCES)
        else:
            trusted, key_source = keyset.load_key_set(args.keys), args.keys
        if args.seal:
            seal = json.loads(Path(args.seal).read_text())
            report = verify_seal(seal.get("seal", seal), [(Path(p).name, Path(p).read_bytes()) for p in args.paths],
                                 trusted_keys=trusted)
        else:
            if len(args.paths) != 1:
                print("provance-verify: give one evidence bundle", file=sys.stderr)
                return 2
            content = Path(args.paths[0]).read_bytes()
            document = _json_document(content)
            attestation = document if is_scan_attestation(document) else None
            if is_approval_statement(document) or is_rule_statement(document):
                report = _signed_statement(document, args, trusted)
                if report is None:
                    return 2
            elif is_monitor_event_proof(document):
                if args.export or args.repository or args.commit or args.allow_self_reported:
                    print("provance-verify: --export, --repository, --commit and --allow-self-reported are not for "
                          "a Monitor event proof", file=sys.stderr)
                    return 2
                if args.require_timestamp and "format" not in document:
                    print("provance-verify: --require-timestamp needs a Monitor event proof that carries its "
                          "checkpoint (format provance-monitor-event-proof)", file=sys.stderr)
                    return 2
                report = verify_monitor_event_proof(document, trusted_keys=trusted,
                                                    tsa_roots=tsa.load_certificates(args.tsa_cert),
                                                    require_timestamp=args.require_timestamp)
                if args.tsa_cert and "format" not in document:
                    report.warnings.append("--tsa-cert was not used: this Monitor event proof carries no timestamp")
            elif is_monitor_record_proof(document):
                if args.export or args.repository or args.commit or args.allow_self_reported:
                    print("provance-verify: --export, --repository, --commit and --allow-self-reported are not for "
                          "a Monitor proof", file=sys.stderr)
                    return 2
                report = verify_monitor_record_proof(document, trusted_keys=trusted,
                                                     tsa_roots=tsa.load_certificates(args.tsa_cert),
                                                     require_timestamp=args.require_timestamp)
            elif is_scan_check(document):
                if args.export or args.repository or args.commit or args.allow_self_reported:
                    print("provance-verify: --export, --repository, --commit and --allow-self-reported are not for "
                          "a Scan check proof (its head attestation is checked against the check itself)",
                          file=sys.stderr)
                    return 2
                report = verify_scan_check(document, trusted_keys=trusted,
                                           tsa_roots=tsa.load_certificates(args.tsa_cert),
                                           require_timestamp=args.require_timestamp)
            elif is_scan_public_attestation(document):
                report = _public_attestation(document, args, trusted)
                if report is None:
                    return 2
            elif attestation is not None:
                if args.export:
                    print("provance-verify: --export is for an export's evidence bundle", file=sys.stderr)
                    return 2
                report = verify_scan_attestation(
                    attestation, trusted_keys=trusted, tsa_roots=tsa.load_certificates(args.tsa_cert),
                    require_timestamp=args.require_timestamp, repository=args.repository, commit=args.commit,
                    allow_self_reported=args.allow_self_reported,
                )
            else:
                if args.repository or args.commit or args.allow_self_reported:
                    print("provance-verify: --repository, --commit and --allow-self-reported are for a Scan "
                          "attestation", file=sys.stderr)
                    return 2
                report = verify_bundle(
                    content, trusted_keys=trusted, tsa_roots=tsa.load_certificates(args.tsa_cert),
                    export_archive=Path(args.export).read_bytes() if args.export else None,
                    require_timestamp=args.require_timestamp,
                )
    except (OSError, ValueError, keyset.KeySetError, BundleError) as exc:
        print(f"provance-verify: {exc}", file=sys.stderr)
        return 2
    if isinstance(trusted, keyset.FetchedKeySet):
        key_source = trusted.source  # names the later source a missing key came from (PROV-039)
    report.summary.append(f"Key set: {key_source}")
    _print(report, args.json)
    return 0 if report.valid else 1
