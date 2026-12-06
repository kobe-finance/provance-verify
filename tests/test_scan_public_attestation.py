"""provance-verify against real public Scan attestations made by provance-api's tests (SCAN-018).

conformance/scan/conformance-scan_public_attestation*.json are written by
provance-api's tests/scan/test_scan_public_attestation.py with
PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>: the document
GET /v1/scan/public/{owner}/{repo}/attestation served for a public repository
(passing), and three failing vectors made from it by the same test:

- tampered_predicate: the predicate's findings hash changed, the signature kept;
- wrong_key: the envelope signed by a key that is not in the key set;
- wrong_repository: the right document, expected to be about another repository.

A public attestation is the signed Statement (its record, chain and
checkpoint carry the organisation's id), so layers envelope, statement,
results and expected run, and a warning says what was not checked.

Version 2 adds the anchor (SCAN-028): conformance-scan_public_attestation-anchored*.json
are written by provance-api's tests/scan/test_scan_public_anchor_route.py in the
same run. The passing one checks to the RFC 3161 timestamp of the checkpoint
that commits the run's public leaf (anchor-tsa.pem); the failing ones name
another commit in the leaf, forge the inclusion path, sign the checkpoint with
a key not in the key set, or forge the consistency proof (layer ``anchor``).
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest

from provance_verify import cli
from provance_verify import keys as keyset
from provance_verify import tsa
from provance_verify.bundle import BundleError
from provance_verify.scan import PUBLIC_LAYERS, verify_scan_public_attestation

SET = Path(__file__).parent.parent / "conformance" / "scan"
KEYS = SET / "provance-keys.json"
VECTORS = sorted(SET.glob("conformance-scan_public_attestation*.json"))


def _vector(name: str = "conformance-scan_public_attestation.json") -> dict:
    return json.loads((SET / name).read_text())


ANCHORED = "conformance-scan_public_attestation-anchored.json"
ANCHOR_TSA = SET / "anchor-tsa.pem"


def _verify(document: dict, **expected):
    return verify_scan_public_attestation(document, trusted_keys=keyset.load_key_set(KEYS), **expected)


def _verify_vector(vector: dict):
    roots = tsa.load_certificates([str(SET / vector["tsa_cert"])]) if "tsa_cert" in vector else ()
    return _verify(vector["attestation"], tsa_roots=roots, **vector["expected"], **vector.get("options", {}))


def test_there_are_the_passing_and_failing_vectors():
    assert [p.name for p in VECTORS] == [
        "conformance-scan_public_attestation-anchored-forged_consistency.json",
        "conformance-scan_public_attestation-anchored-forged_inclusion.json",
        "conformance-scan_public_attestation-anchored-unknown_key.json",
        "conformance-scan_public_attestation-anchored-wrong_leaf.json",
        "conformance-scan_public_attestation-anchored.json",
        "conformance-scan_public_attestation-before_engine_version.json",
        "conformance-scan_public_attestation-tampered_predicate.json",
        "conformance-scan_public_attestation-wrong_key.json",
        "conformance-scan_public_attestation-wrong_repository.json",
        "conformance-scan_public_attestation.json"]


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_each_vector_gives_its_expected_result(path):
    vector = json.loads(path.read_text())
    report = _verify_vector(vector)
    assert report.valid is vector["expect"]["valid"], report.failures
    assert sorted(report.failures) == vector["expect"]["failed_layers"], report.failures
    anchored = vector["attestation"].get("anchor") is not None
    assert report.checked[:len(PUBLIC_LAYERS)] == list(PUBLIC_LAYERS)
    assert ("anchor" in report.checked) is anchored


def test_the_engine_version_is_reported_and_an_older_statement_without_it_verifies():
    # SCAN-032: the predicate names the detector engine; a Statement signed before it does not.
    current = _verify(_vector()["attestation"])
    assert current.valid and any(", engine 1." in line for line in current.summary), current.summary
    older = _vector("conformance-scan_public_attestation-before_engine_version.json")
    payload = json.loads(base64.b64decode(older["attestation"]["envelope"]["payload"]))
    assert "detector_engine_version" not in payload["predicate"]
    report = _verify(older["attestation"], **older["expected"])
    assert report.valid and any("engine not recorded" in line for line in report.summary), report.summary


def test_the_public_document_carries_no_record_chain_or_checkpoint():
    document = _vector()["attestation"]
    assert set(document) == {"format", "format_version", "run_id", "predicate_type", "key_id", "envelope", "verify",
                             "anchor"}
    assert (document["format_version"], document["anchor"]) == (1, None)  # no checkpoint covered the run yet
    report = _verify(document)
    assert report.valid, report.failures
    assert any("was scanned by Provance Scan" in line for line in report.summary)
    assert any("withheld" in warning for warning in report.warnings)


def test_a_statement_changed_to_another_commit_fails_the_signature():
    document = copy.deepcopy(_vector()["attestation"])
    statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
    statement["subject"][0]["digest"]["gitCommit"] = "f" * 40
    document["envelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    assert sorted(_verify(document).failures) == ["envelope"]


def test_self_reported_results_fail_unless_allowed():
    """The API never serves a CLI run publicly; the verifier still refuses one by default."""
    document = _vector()["attestation"]
    statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
    statement["predicate"]["trigger"] = "cli"
    tampered = copy.deepcopy(document)
    tampered["envelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    assert "results" in _verify(tampered).failures


def test_a_full_attestation_is_not_a_public_one():
    full = json.loads((SET / "conformance-scan_attestation.json").read_text())["attestation"]
    with pytest.raises(BundleError):
        _verify(full)
    with pytest.raises(BundleError):
        _verify({**_vector()["attestation"], "format_version": 3})  # 1 and 2 are read (SCAN-028)


def test_the_cli_verifies_a_public_attestation_file(tmp_path, capsys):
    vector = _vector()
    path = tmp_path / "public.json"
    path.write_text(json.dumps(vector["attestation"]))
    repository = vector["expected"]["repository"]
    assert cli.main([str(path), "--keys", str(KEYS), "--repository", repository]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "[ok] envelope" in out and "warning:" in out
    assert "[ok] record" not in out
    assert cli.main([str(path), "--keys", str(KEYS), "--repository", "acme-labs/another"]) == 1
    # No anchor: nothing to timestamp, so requiring one fails the check (SCAN-028; it was an input error).
    assert cli.main([str(path), "--keys", str(KEYS), "--require-timestamp"]) == 1
    capsys.readouterr()
    assert cli.main([str(path), "--keys", str(KEYS), "--tsa-cert", str(SET / "tsa.pem"), "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert list(printed["layers"]) == list(PUBLIC_LAYERS)
    assert any("--tsa-cert was not used" in w for w in printed["warnings"])


def test_an_anchored_attestation_is_committed_by_a_timestamped_checkpoint():
    vector = _vector(ANCHORED)
    document = vector["attestation"]
    assert document["format_version"] == 2
    report = _verify_vector(vector)
    assert report.valid, report.failures
    assert "anchor" in report.checked and "timestamp" in report.checked
    assert any(line.startswith("Anchored:") for line in report.summary), report.summary
    assert not any("withheld" in warning for warning in report.warnings), report.warnings
    # The same document without the anchoring TSA's root cannot be checked to the timestamp.
    assert "timestamp" in _verify(document, require_timestamp=True, **vector["expected"]).failures
    # An anchor for another run's Statement does not carry over.
    other = copy.deepcopy(document)
    other["anchor"]["leaf"]["statement_sha256"] = "0" * 64
    assert "anchor" in _verify_vector({**vector, "attestation": other}).failures


def test_the_cli_verifies_an_anchored_attestation_to_the_timestamp(tmp_path, capsys):
    vector = _vector(ANCHORED)
    path = tmp_path / "anchored.json"
    path.write_text(json.dumps(vector["attestation"]))
    args = [str(path), "--keys", str(KEYS), "--repository", vector["expected"]["repository"]]
    assert cli.main([*args, "--tsa-cert", str(ANCHOR_TSA), "--require-timestamp"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "[ok] anchor" in out and "[ok] timestamp" in out
    assert cli.main([*args, "--tsa-cert", str(SET / "other-tsa.pem"), "--require-timestamp"]) == 1
    capsys.readouterr()
    forged = copy.deepcopy(vector["attestation"])
    forged["anchor"]["inclusion_path"] = ["0" * 64, *forged["anchor"]["inclusion_path"]]
    path.write_text(json.dumps(forged))
    assert cli.main([*args, "--tsa-cert", str(ANCHOR_TSA)]) == 1
