"""provance-verify against real Scan check proofs made by provance-api's tests (SCAN-042, WP-SV9).

conformance/scan-check is written by provance-api's tests/scan/test_scan_check_proof.py with
PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>: the document GET /v1/scan/checks/{id}/proof serves for a passing, a
failing and an overridden check, and two failing vectors made from them by the same test:

- tampered_override: an override's record changed (its hash no longer recomputes, and it no longer names
  the check's head commit);
- swapped_head: the head attestation replaced by another run's, which verifies on its own but is not the
  run the check judged.

Each vector says which layers must fail. Further tampering below is done here.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from provance_verify import cli, tsa
from provance_verify import keys as keyset
from provance_verify.bundle import BundleError
from provance_verify.jcs import canonicalize
from provance_verify.scan import CHECK_LAYERS, verify_scan_check

SET = Path(__file__).parent.parent / "conformance" / "scan-check"
KEYS = SET / "provance-keys.json"
VECTORS = sorted(SET.glob("conformance-scan_check*.json"))


def _check(name: str = "overridden") -> dict:
    return copy.deepcopy(json.loads((SET / f"conformance-scan_check-{name}.json").read_text())["check"])


def _verify(document: dict, *, roots=None, require_timestamp=True):
    return verify_scan_check(document, trusted_keys=keyset.load_key_set(KEYS),
                             tsa_roots=tsa.load_certificates([str(SET / "tsa.pem")]) if roots is None else roots,
                             require_timestamp=require_timestamp)


def _failed(report) -> list[str]:
    return sorted(report.failures)


def _rehash(line: dict) -> None:
    """Recompute a record line's hash after changing its record (as an insider rewriting it would)."""
    line["record_hash"] = hashlib.sha256(canonicalize(line["record"])).hexdigest()


def test_there_are_the_passing_overridden_and_failing_vectors():
    assert [p.name for p in VECTORS] == [
        "conformance-scan_check-failing.json", "conformance-scan_check-overridden.json",
        "conformance-scan_check-passing.json", "conformance-scan_check-swapped_head.json",
        "conformance-scan_check-tampered_override.json"]


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_each_conformance_vector_gives_its_expected_result(path):
    vector = json.loads(path.read_text())
    assert vector["document_format"] == "provance-scan-check"
    report = _verify(vector["check"])
    assert (report.valid, _failed(report)) == (vector["expect"]["valid"], vector["expect"]["failed_layers"]), \
        report.failures
    assert report.checked == list(CHECK_LAYERS)


def test_a_check_proof_says_what_was_decided_and_who_overrode_it():
    report = _verify(_check())
    assert report.valid, report.failures
    result = _check()["result"]
    assert report.summary[0].startswith(f"Check {result['check_id']} (pull_request, pull request "
                                        f"#{result['pull_number']}) at head commit {result['head_sha']}: "
                                        f"conclusion {result['conclusion']}")
    assert report.summary[-1] == "Overridden by a person 1 time(s) at this head commit."
    assert _verify(_check("passing")).summary[-1] == "Not overridden."


def test_a_changed_result_is_not_the_records_subject():
    document = _check()
    document["result"]["conclusion"] = "success"
    assert _failed(_verify(document)) == ["check"]


def test_the_check_record_and_its_proof_are_checked_like_an_attestations():
    changed = _check()
    changed["record"]["record"]["outcome"]["conclusion"] = "success"
    assert "record" in _failed(_verify(changed))
    rewritten = _check()
    rewritten["record"]["record"]["outcome"]["conclusion"] = "success"
    _rehash(rewritten["record"])
    assert _failed(_verify(rewritten)) == ["chain"]
    regrown = _check()
    regrown["chain"]["tree_size"] += 1
    assert "checkpoint" in _failed(_verify(regrown))
    other = tsa.load_certificates([str(SET / "other-tsa.pem")])
    assert "timestamp" in _failed(_verify(_check(), roots=other))


def test_a_head_attestation_that_does_not_verify_fails_its_own_layer():
    document = _check()
    statement = json.loads(base64.b64decode(document["head_attestation"]["envelope"]["payload"]))
    statement["predicate"]["findings"]["total"] += 1
    document["head_attestation"]["envelope"]["payload"] = base64.b64encode(canonicalize(statement)).decode()
    failed = _failed(_verify(document))
    # The changed Statement fails the attestation's envelope and record, and is not the one the check record names.
    assert failed == ["check", "head_attestation"], failed


def test_a_proof_that_withholds_the_head_attestation_the_record_names_fails():
    document = _check()
    document["head_attestation"] = None
    assert _failed(_verify(document)) == ["check"]


def test_an_override_must_be_a_persons_for_this_check_at_its_head():
    for change in (lambda o: o["record"]["record"]["actor"].update(type="api_key"),
                   lambda o: o["record"]["record"]["inputs"][0].update(id="00000000-0000-0000-0000-000000000000"),
                   lambda o: o["record"]["record"]["subject"].update(sha256="0" * 64),
                   lambda o: o["record"]["record"]["outcome"].update(blocking_sha256="0" * 64)):
        document = _check()
        change(document["overrides"][0])
        _rehash(document["overrides"][0]["record"])
        failed = _failed(_verify(document))
        # A rewritten override record is no longer the leaf its checkpoint pinned, and it says something else.
        assert failed == ["check", "override_chain"], failed
    moved = _check()
    moved["overrides"][0]["head_sha"] = "b" * 40
    assert _failed(_verify(moved)) == ["check"]


def test_an_override_of_other_blocking_results_is_a_warning():
    document = _check()
    document["overrides"][0]["blocking_sha256"] = "0" * 64
    report = _verify(document)
    assert "check" in _failed(report)  # its record pins the blocking results it overrode
    assert any("other blocking results" in w for w in report.warnings)


def test_a_document_that_is_not_a_check_proof_is_refused():
    with pytest.raises(BundleError):
        _verify({"format": "provance-scan-check", "format_version": 2})


def test_the_cli_verifies_a_check_proof(tmp_path, capsys):
    path = tmp_path / "check-proof.json"
    path.write_text(json.dumps(_check()))
    base = [str(path), "--keys", str(KEYS), "--tsa-cert", str(SET / "tsa.pem"), "--require-timestamp"]
    assert cli.main(base) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "[ok] head_attestation" in out and "[ok] override_record" in out
    assert cli.main(base + ["--repository", "acme-labs/api"]) == 2
    tampered = json.loads((SET / "conformance-scan_check-swapped_head.json").read_text())["check"]
    path.write_text(json.dumps(tampered))
    assert cli.main(base) == 1
