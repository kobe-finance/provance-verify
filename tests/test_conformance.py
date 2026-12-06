"""The conformance vectors in ``conformance/`` (Provance Record spec §12.3, DRIFT-055).

Every set is a folder with ``expect.json``, the result a verifier must give
with the set's own key set and TSA certificate; ``conformance/README.md``
indexes them and describes the file format. This runner checks every set
against its ``expect.json``, and every record vector (``conformance-*.json``
with ``record`` and ``record_hash``) against its hash. The other test files
tamper with the same sets to exercise each failure in turn.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from provance_verify import keys as keyset
from provance_verify import tsa
from provance_verify.bundle import verify_bundle
from provance_verify.jcs import canonicalize
from provance_verify.monitor import verify_monitor_event_proof
from provance_verify.monitor_records import verify_monitor_record_proof
from provance_verify.rule_statements import verify_rule_statement
from provance_verify.scan import (
    is_scan_public_attestation,
    verify_scan_attestation,
    verify_scan_check,
    verify_scan_public_attestation,
)
from provance_verify.seal import verify_seal
from provance_verify.slsa import from_slsa, to_slsa

CONFORMANCE = Path(__file__).parent.parent / "conformance"
SETS = sorted(p for p in CONFORMANCE.iterdir() if p.is_dir())
KINDS = ("bundle", "seal", "tsa_token", "scan_attestation", "scan_check", "monitor_event_proof", "monitor_record_proof",
         "rule_statement", "slsa_mapping")
RECORD_VECTORS = sorted(p for p in CONFORMANCE.glob("*/conformance-*.json")
                        if {"record", "record_hash"} <= json.loads(p.read_text()).keys())


def _expect(path: Path) -> dict:
    return json.loads((path / "expect.json").read_text())


def _result(report) -> tuple[bool, list[str]]:
    return report.valid, sorted(report.failures)


def test_every_set_has_an_expect_json_of_a_known_kind_and_is_indexed():
    index = (CONFORMANCE / "README.md").read_text()
    assert SETS
    for path in SETS:
        assert (path / "expect.json").is_file(), path.name
        assert _expect(path).get("kind", "bundle") in KINDS, path.name
        assert f"| `{path.name}/` |" in index, f"{path.name} is not in conformance/README.md"


@pytest.mark.parametrize("path", SETS, ids=lambda p: p.name)
def test_each_set_gives_its_expected_result(path):
    expect = _expect(path)
    kind = expect.get("kind", "bundle")
    if kind == "tsa_token":
        for name, want in expect["tokens"].items():
            roots = tsa.load_certificates([str(path / want["tsa_cert"])])
            try:
                tsa.verify_token((path / name).read_bytes(), digest=bytes.fromhex(expect["digest"]),
                                 nonce=expect["nonce"], trusted=roots)
                reason = "valid"
            except tsa.TokenError as e:
                reason = e.reason
            assert (reason == "valid", reason) == (want["valid"], want["reason"]), name
        return
    if kind == "slsa_mapping":
        for name, want in expect["vectors"].items():
            vector = json.loads((path / name).read_text())
            exact = to_slsa(vector["generation"]) == vector["slsa"] and from_slsa(vector["slsa"]) == vector["generation"]
            assert exact is want["valid"], name
        return
    trusted = keyset.load_key_set(path / "provance-keys.json")
    if kind == "rule_statement":
        for name, want in expect["vectors"].items():
            report = verify_rule_statement(json.loads((path / name).read_text()), trusted_keys=trusted)
            assert _result(report) == (want["valid"], want["failed_layers"]), name
        return
    if kind == "scan_attestation":
        roots = tsa.load_certificates([str(path / "tsa.pem")])
        for name in expect["vectors"]:
            vector = json.loads((path / name).read_text())
            if is_scan_public_attestation(vector["attestation"]):  # timestamped only through an anchor (SCAN-028)
                anchor_roots = tsa.load_certificates([str(path / vector["tsa_cert"])]) if "tsa_cert" in vector else ()
                report = verify_scan_public_attestation(vector["attestation"], trusted_keys=trusted,
                                                        tsa_roots=anchor_roots, **vector["expected"],
                                                        **vector.get("options", {}))
            else:
                report = verify_scan_attestation(vector["attestation"], trusted_keys=trusted, tsa_roots=roots,
                                                 require_timestamp=True, **vector["expected"],
                                                 **vector.get("options", {}))
            assert _result(report) == (vector["expect"]["valid"], vector["expect"]["failed_layers"]), name
        return
    if kind == "scan_check":
        roots = tsa.load_certificates([str(path / "tsa.pem")])
        for name in expect["vectors"]:
            vector = json.loads((path / name).read_text())
            report = verify_scan_check(vector["check"], trusted_keys=trusted, tsa_roots=roots, require_timestamp=True)
            assert _result(report) == (vector["expect"]["valid"], vector["expect"]["failed_layers"]), name
        return
    if kind == "monitor_record_proof":
        roots = tsa.load_certificates([str(path / "tsa.pem")])
        for name, want in expect["vectors"].items():
            report = verify_monitor_record_proof(json.loads((path / name).read_text()), trusted_keys=trusted,
                                                 tsa_roots=roots, require_timestamp=True)
            assert _result(report) == (want["valid"], want["failed_layers"]), name
        return
    if kind == "monitor_event_proof":
        for name in expect["vectors"]:
            vector = json.loads((path / name).read_text())
            roots = tsa.load_certificates([str(path / vector["tsa_cert"])]) if "tsa_cert" in vector else ()
            report = verify_monitor_event_proof(vector["proof"], trusted_keys=trusted, tsa_roots=roots,
                                                **vector.get("options", {}))
            assert _result(report) == (vector["expect"]["valid"], vector["expect"]["failed_layers"]), name
        return
    if kind == "seal":
        seal = json.loads((path / expect.get("seal", "seal.json")).read_text())
        report = verify_seal(seal.get("seal", seal), [(n, (path / n).read_bytes()) for n in expect["files"]],
                             trusted_keys=trusted)
    else:
        archive = path / expect["export"] if "export" in expect else None
        report = verify_bundle(
            (path / expect.get("bundle", "bundle.zip")).read_bytes(), trusted_keys=trusted,
            tsa_roots=tsa.load_certificates([str(path / expect.get("tsa_cert", "tsa.pem"))]),
            export_archive=archive.read_bytes() if archive else None,
            require_timestamp=expect.get("require_timestamp", False),
        )
    assert _result(report) == (expect["valid"], expect["failed_layers"]), report.failures


@pytest.mark.parametrize("path", RECORD_VECTORS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_each_record_vector_hashes_to_its_record_hash(path):
    vector = json.loads(path.read_text())
    assert hashlib.sha256(canonicalize(vector["record"])).hexdigest() == vector["record_hash"]
