"""provance-verify against real Scan attestations made by provance-api's tests (SCAN-007, WP-SC6).

conformance/scan is written by provance-api's
tests/scan/test_scan_attestation.py with PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>:
the document GET /v1/scan/runs/{id}/attestation served for a completed run
(conformance-scan_attestation.json), and three failing vectors made from it by
the same test:

- tampered_predicate: the predicate's findings hash changed, the signature
  kept (the signature and the record's pin of the payload both fail);
- wrong_commit: the subject's commit changed and the envelope re-signed with
  Provance's own key, as an insider could (the checkpointed record still fails,
  and so does the expected commit);
- wrong_key: the envelope signed by a key that is not in the key set.

Two more are a ``provance scan`` CLI upload's attestation (SCAN-022 M3),
whose predicate type marks its results self-reported
(https://provancelabs.org/attestations/scan-self-reported/v0, trigger cli):
cli fails layer ``results`` by default, and cli-allowed is the same document
verified with ``allow_self_reported`` (the vector's ``options``).

Scan v1 (SCAN-042, plan §7): the passing vector is a scan/v1 Statement, which
also carries the run's obligation results (hashes and counts) and the
detector engine version. v0 is a run attested before v1 (still verified);
v1-no_obligations and v1-bad_counts fail layer ``statement`` (its obligations
member is missing, or its counts do not add up); v1-extensions carries the
policy's run-time extensions hash (SCAN-049, passing) and v1-bad_extensions a
malformed one (``statement`` fails).

Each vector says which layers must fail. Further tampering below is done
here, by an insider who also re-signs what a key can re-sign.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from provance_verify import cli, tsa
from provance_verify import keys as keyset
from provance_verify.bundle import BundleError
from provance_verify.jcs import canonicalize
from provance_verify.scan import (
    SCAN_PREDICATE_V0,
    SCAN_PREDICATE_V1,
    SELF_REPORTED_PREDICATE_V1,
    verify_scan_attestation,
)

SET = Path(__file__).parent.parent / "conformance" / "scan"
KEYS = SET / "provance-keys.json"
VECTORS = sorted(SET.glob("conformance-scan_attestation*.json"))


def _vector(name: str = "conformance-scan_attestation.json") -> dict:
    return json.loads((SET / name).read_text())


def _verify(document: dict, *, trusted=None, roots=None, expected: dict | None = None, require_timestamp=True,
            allow_self_reported=False):
    return verify_scan_attestation(
        document, trusted_keys=trusted or keyset.load_key_set(KEYS),
        tsa_roots=tsa.load_certificates([str(SET / "tsa.pem")]) if roots is None else roots,
        require_timestamp=require_timestamp, allow_self_reported=allow_self_reported, **(expected or {}),
    )


def _failed(report) -> list[str]:
    return sorted(report.failures)


def test_there_are_the_passing_failing_and_self_reported_vectors():
    assert [p.name for p in VECTORS] == [
        "conformance-scan_attestation-before_engine_version.json",
        "conformance-scan_attestation-cli-allowed.json",
        "conformance-scan_attestation-cli-before_provenance-allowed.json", "conformance-scan_attestation-cli.json",
        "conformance-scan_attestation-tampered_predicate.json", "conformance-scan_attestation-v0.json",
        "conformance-scan_attestation-v1-bad_counts.json", "conformance-scan_attestation-v1-bad_extensions.json",
        "conformance-scan_attestation-v1-extensions.json", "conformance-scan_attestation-v1-no_obligations.json",
        "conformance-scan_attestation-wrong_commit.json", "conformance-scan_attestation-wrong_key.json",
        "conformance-scan_attestation.json"]


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_each_conformance_vector_gives_its_expected_result(path):
    vector = json.loads(path.read_text())
    assert vector["record_type"] == "scan_attestation"
    report = _verify(vector["attestation"], expected=vector["expected"], **vector.get("options", {}))
    assert report.valid is vector["expect"]["valid"], report.failures
    assert _failed(report) == vector["expect"]["failed_layers"], report.failures


def test_the_passing_vector_is_a_scan_attestation_record_and_statement():
    vector = _vector()
    document = vector["attestation"]
    # The record line's record is the vector's record, and its hash recomputes from the RFC 8785 form.
    assert document["record"]["record"] == vector["record"]
    assert hashlib.sha256(canonicalize(vector["record"])).hexdigest() == vector["record_hash"]
    payload = base64.b64decode(document["envelope"]["payload"])
    assert vector["record"]["subject"]["sha256"] == hashlib.sha256(payload).hexdigest()
    statement = json.loads(payload)
    assert statement["predicateType"] == SCAN_PREDICATE_V1 == document["predicate_type"]
    assert statement["subject"] == [{"name": f"git+https://github.com/{vector['expected']['repository']}",
                                     "digest": {"gitCommit": vector["expected"]["commit"]}}]
    predicate = statement["predicate"]
    assert set(predicate) >= {"run_id", "detector_set_version", "sbom_generator_version", "findings", "sbom",
                              "ai_provenance", "cursor_agent_trace", "skipped_links", "scanned_at"}
    assert predicate["ai_provenance"]["status"] == "partial"  # a partial read is attested as partial
    report = _verify(document)
    assert report.valid and any("AI-code provenance: partial" in line for line in report.summary), report.summary
    # SCAN-015: what the tree's Agent Trace records attest is in the predicate, and the summary says it.
    assert predicate["cursor_agent_trace"]["status"] == "found"
    assert "Cursor Agent Trace: found (2 record(s))." in report.summary, report.summary


def test_the_detector_engine_version_is_attested_and_older_attestations_still_verify():
    # SCAN-032: the predicate names the engine that produced the findings, and the summary says it.
    statement = json.loads(base64.b64decode(_vector()["attestation"]["envelope"]["payload"]))
    engine = statement["predicate"]["detector_engine_version"]
    report = _verify(_vector()["attestation"])
    assert report.valid and any(f", engine {engine})" in line for line in report.summary), report.summary
    # An attestation made before the member existed verifies every layer, and says the engine is not recorded.
    older = _vector("conformance-scan_attestation-before_engine_version.json")
    payload = json.loads(base64.b64decode(older["attestation"]["envelope"]["payload"]))
    assert "detector_engine_version" not in payload["predicate"]
    report = _verify(older["attestation"], expected=older["expected"])
    assert report.valid, report.failures
    assert any("engine not recorded" in line for line in report.summary), report.summary


@pytest.mark.parametrize("value", [None, "", 1, {"version": "1.0.0"}])
def test_an_engine_version_that_is_not_a_string_fails_the_statement(value):
    document = copy.deepcopy(_vector()["attestation"])
    statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
    statement["predicate"]["detector_engine_version"] = value
    document["envelope"]["payload"] = base64.b64encode(canonicalize(statement)).decode()
    report = _verify(document)
    assert "statement" in _failed(report)
    assert any("detector_engine_version is not a version string" in f for f in report.failures["statement"])


def test_a_server_scan_says_its_trigger_and_that_provance_scanned_it():
    report = _verify(_vector()["attestation"])
    assert report.valid and report.summary[0] == (
        "Trigger: push; results: provance_scanned (scanned by Provance from GitHub).")
    assert "results" in report.checked


def test_a_cli_run_says_git_ai_was_not_read_and_carries_the_clis_agent_trace_summary():
    """SCAN-045: a CLI run's predicate says why it has no git-ai data; its Agent Trace summary is attested."""
    vector = _vector("conformance-scan_attestation-cli-allowed.json")
    predicate = json.loads(base64.b64decode(vector["attestation"]["envelope"]["payload"]))["predicate"]
    assert predicate["ai_provenance"] == {"status": "not_read", "reason": "cli_run"}
    trace = predicate["cursor_agent_trace"]
    report = _verify(vector["attestation"], expected=vector["expected"], allow_self_reported=True)
    assert report.valid, report.failures
    assert "AI-code provenance: not_read (cli_run)." in report.summary, report.summary
    assert f"Cursor Agent Trace: {trace['status']} ({trace['records']} record(s))." in report.summary
    # A CLI upload attested before SCAN-045 (both members null) still verifies every layer.
    older = _vector("conformance-scan_attestation-cli-before_provenance-allowed.json")
    payload = json.loads(base64.b64decode(older["attestation"]["envelope"]["payload"]))["predicate"]
    assert payload["ai_provenance"] is None and payload["cursor_agent_trace"] is None
    report = _verify(older["attestation"], expected=older["expected"], allow_self_reported=True)
    assert report.valid, report.failures
    assert not any(line.startswith(("AI-code provenance", "Cursor Agent Trace")) for line in report.summary)


def test_cli_results_are_self_reported_and_fail_unless_allowed():
    vector = _vector("conformance-scan_attestation-cli.json")
    document = vector["attestation"]
    statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
    assert statement["predicateType"] == SELF_REPORTED_PREDICATE_V1 == document["predicate_type"]
    assert statement["predicate"]["trigger"] == "cli"
    refused = _verify(document, expected=vector["expected"])
    assert _failed(refused) == ["results"] and "--allow-self-reported" in refused.failures["results"][0]
    assert refused.summary == ["Trigger: cli; results: self_reported (reported by the uploader's CLI, "
                               "not scanned by Provance)."]
    allowed = _verify(document, expected=vector["expected"], allow_self_reported=True)
    assert allowed.valid, allowed.failures
    assert any("Provance did not scan this commit" in line for line in allowed.summary), allowed.summary


def test_the_trigger_and_the_predicate_type_must_agree():
    """An insider re-signing a statement cannot pass CLI results off as Provance's scan, or the reverse."""
    for name, predicate_type, trigger in (("conformance-scan_attestation-cli.json", SCAN_PREDICATE_V1, "cli"),
                                          ("conformance-scan_attestation.json", SELF_REPORTED_PREDICATE_V1, "push")):
        document = copy.deepcopy(_vector(name)["attestation"])
        statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
        statement["predicateType"] = predicate_type
        assert statement["predicate"]["trigger"] == trigger
        document["envelope"]["payload"] = base64.b64encode(canonicalize(statement)).decode()
        failed = _failed(_verify(document, allow_self_reported=True))
        assert "results" in failed and "record" in failed, failed


def test_the_expected_repository_and_commit_are_checked():
    vector = _vector()
    assert _verify(vector["attestation"], expected=vector["expected"]).valid
    report = _verify(vector["attestation"], expected={"repository": "acme-labs/other"})
    assert _failed(report) == ["expected"]
    report = _verify(vector["attestation"], expected={"commit": "f" * 40})
    assert _failed(report) == ["expected"]


def test_an_insider_cannot_change_the_record_the_chain_or_the_checkpoint():
    document = _vector()["attestation"]

    changed = copy.deepcopy(document)
    changed["record"]["record"]["outcome"]["findings_total"] = 0
    assert "record" in _failed(_verify(changed))

    # A consistent rewrite of the record (its hash recomputed) is no longer the leaf the checkpoint pinned.
    rewritten = copy.deepcopy(document)
    rewritten["record"]["record"]["outcome"]["findings_total"] = 0
    rewritten["record"]["record_hash"] = hashlib.sha256(canonicalize(rewritten["record"]["record"])).hexdigest()
    assert _failed(_verify(rewritten)) == ["chain"]

    moved = copy.deepcopy(document)
    moved["record"]["position"] += 1
    assert _failed(_verify(moved)) == ["chain"]

    # Another tree for the chain: the checkpoint's signed entry does not match it.
    regrown = copy.deepcopy(document)
    regrown["chain"]["tree_size"] += 1
    assert "checkpoint" in _failed(_verify(regrown))

    # A checkpoint re-signed by an insider's key that the published key set does not hold.
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    resigned = copy.deepcopy(document)
    statement = resigned["checkpoint"]["statement"]
    resigned["checkpoint"]["signature"] = {
        "algorithm": "Ed25519", "key_id": keyset.key_id_for(raw), "canonicalization": "RFC 8785 (JCS)",
        "value": base64.b64encode(private.sign(canonicalize(statement))).decode()}
    assert _failed(_verify(resigned)) == ["checkpoint"]

    # Trusting that key too, a re-signed checkpoint statement still fails its RFC 3161 timestamp.
    trusted = {**keyset.load_key_set(KEYS), keyset.key_id_for(raw): keyset.TrustedKey(
        keyset.key_id_for(raw), private.public_key(), "current", None)}
    statement["chains_root"] = "0" * 64
    resigned["checkpoint"]["signature"]["value"] = base64.b64encode(private.sign(canonicalize(statement))).decode()
    failed = _failed(_verify(resigned, trusted=trusted))
    assert "timestamp" in failed and "checkpoint" in failed


def test_the_timestamp_needs_the_tsa_you_trust():
    document = _vector()["attestation"]
    other = tsa.load_certificates([str(SET / "other-tsa.pem")])
    assert _failed(_verify(document, roots=other)) == ["timestamp"]
    # Without a TSA certificate the timestamp is not checked: a warning, or a failure when required.
    report = _verify(document, roots=[], require_timestamp=False)
    assert report.valid and any("not checked" in w for w in report.warnings)
    assert _failed(_verify(document, roots=[], require_timestamp=True)) == ["timestamp"]


def test_a_document_that_is_not_a_scan_attestation_is_refused():
    with pytest.raises(BundleError):
        _verify({"format": "provance-scan-attestation", "format_version": 2})


def test_the_cli_verifies_an_attestation_file(tmp_path, capsys):
    vector = _vector()
    path = tmp_path / "attestation.json"
    path.write_text(json.dumps(vector["attestation"]))
    base = [str(path), "--keys", str(KEYS), "--tsa-cert", str(SET / "tsa.pem"), "--require-timestamp"]
    assert cli.main(base + ["--repository", vector["expected"]["repository"],
                            "--commit", vector["expected"]["commit"]]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "[ok] record" in out and "[ok] timestamp" in out
    assert cli.main(base + ["--commit", "f" * 40]) == 1
    assert "[FAILED] expected" in capsys.readouterr().out
    wrong_key = tmp_path / "wrong-key.json"
    wrong_key.write_text(json.dumps(_vector("conformance-scan_attestation-wrong_key.json")["attestation"]))
    assert cli.main([str(wrong_key), "--keys", str(KEYS), "--tsa-cert", str(SET / "tsa.pem")]) == 1
    # --commit is for an attestation only.
    bundle = Path(__file__).parent.parent / "conformance" / "studio" / "bundle.zip"
    assert cli.main([str(bundle), "--keys", str(KEYS), "--commit", "f" * 40]) == 2
    assert cli.main([str(bundle), "--keys", str(KEYS), "--allow-self-reported"]) == 2
    capsys.readouterr()

    # A CLI upload's attestation: refused by default, verified with --allow-self-reported; the trigger is shown.
    uploaded = tmp_path / "cli.json"
    uploaded.write_text(json.dumps(_vector("conformance-scan_attestation-cli.json")["attestation"]))
    cli_base = [str(uploaded), "--keys", str(KEYS), "--tsa-cert", str(SET / "tsa.pem"), "--require-timestamp"]
    assert cli.main(cli_base) == 1
    out = capsys.readouterr().out
    assert out.startswith("NOT VERIFIED") and "Trigger: cli; results: self_reported" in out
    assert "[FAILED] results" in out
    assert cli.main(cli_base + ["--allow-self-reported"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "Trigger: cli; results: self_reported" in out


def _resigned(statement_change, name: str = "conformance-scan_attestation.json") -> dict:
    """The vector with its Statement changed and re-encoded (the signature and record no longer match it)."""
    document = copy.deepcopy(_vector(name)["attestation"])
    statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
    statement_change(statement)
    document["envelope"]["payload"] = base64.b64encode(canonicalize(statement)).decode()
    return document


def test_a_v1_statement_attests_its_obligation_results_and_the_summary_says_them():
    vector = _vector()
    obligations = json.loads(base64.b64decode(vector["attestation"]["envelope"]["payload"]))["predicate"][
        "obligations"]
    assert obligations["total"] == sum(obligations["by_status"].values()) == sum(obligations["by_obligation"].values())
    report = _verify(vector["attestation"], expected=vector["expected"])
    assert report.valid, report.failures
    assert any(line.startswith(f"Obligation results: {obligations['total']} (by status: ")
               and obligations["sha256"] in line and obligations["set_version"] in line for line in report.summary)
    extended = _vector("conformance-scan_attestation-v1-extensions.json")
    report = _verify(extended["attestation"], expected=extended["expected"])
    assert report.valid and any("policy extensions SHA-256" in line for line in report.summary), report.summary


@pytest.mark.parametrize("change, message", [
    (lambda p: p.pop("detector_engine_version"), "lacks its detector_engine_version"),
    (lambda p: p.pop("obligations"), "lacks its obligations"),
    (lambda p: p.update(obligations=None), "null for trigger 'push'"),
    (lambda p: p["obligations"].update(total=p["obligations"]["total"] + 1), "do not add up"),
    (lambda p: p["obligations"]["by_obligation"].update(extra=1), "do not add up"),
    (lambda p: p["obligations"].update(sha256="A" * 64), "sha256 is not a SHA-256"),
    (lambda p: p["obligations"].update(extensions_sha256="a" * 63), "extensions_sha256 is not null or a SHA-256"),
    (lambda p: p["obligations"].update(unknown=1), "the obligations are not"),
    (lambda p: p["obligations"].update(total=True), "are not counts"),
    (lambda p: p.update(pull_request={"number": 1, "base_sha": "a" * 40}), "names a pull request"),
])
def test_a_v1_statement_whose_own_members_do_not_hold_fails_the_statement(change, message):
    report = _verify(_resigned(lambda statement: change(statement["predicate"])))
    assert "statement" in _failed(report) and "results" not in _failed(report), report.failures
    assert any(message in failure for failure in report.failures["statement"]), report.failures["statement"]


@pytest.mark.parametrize("trigger, pull_request, ok", [
    ("pull_request", {"number": 9, "base_sha": "c" * 40}, True),
    ("merge_group", {"number": None, "base_sha": "c" * 40}, True),
    ("pull_request", None, False),  # a pull request's run names it
    ("pull_request", {"number": None, "base_sha": "c" * 40}, False),  # null only for a merge queue
    ("merge_group", {"number": 9, "base_sha": "nope"}, False),
    ("pull_request", {"number": 9, "base_sha": "c" * 40, "title": "x"}, False),
])
def test_a_pull_request_run_names_its_pull_request_and_is_provances_own_scan(trigger, pull_request, ok):
    def change(statement):
        statement["predicate"]["trigger"] = trigger
        if pull_request is not None:
            statement["predicate"]["pull_request"] = pull_request
    failed = _failed(_verify(_resigned(change)))
    assert "results" not in failed  # v1 counts pull_request and merge_group runs as Provance's scan
    assert ("statement" not in failed) is ok, failed


def test_v0_keeps_its_rules_pull_request_triggers_and_no_obligations_member():
    v0 = _vector("conformance-scan_attestation-v0.json")
    statement = json.loads(base64.b64decode(v0["attestation"]["envelope"]["payload"]))
    assert statement["predicateType"] == SCAN_PREDICATE_V0 and "obligations" not in statement["predicate"]
    assert _verify(v0["attestation"], expected=v0["expected"]).valid
    # A v0 predicate never covered pull requests: such a trigger is not Provance's own scan under v0.
    document = _resigned(lambda st: st["predicate"].update(trigger="pull_request"),
                         "conformance-scan_attestation-v0.json")
    assert "results" in _failed(_verify(document))


def test_a_cli_upload_may_report_no_obligations():
    document = _resigned(lambda st: st["predicate"].update(obligations=None), "conformance-scan_attestation-cli.json")
    report = _verify(document, allow_self_reported=True)
    assert "statement" not in _failed(report), report.failures
