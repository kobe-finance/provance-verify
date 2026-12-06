"""provance-verify on the Engine's rule records: rule_set, rule_score, gap_decision and matrix_approval.

The fixtures are real bundles written by provance-api's
tests/engine/test_rule_approvals.py with PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>
(RULE-007, PHASE-2.1 WP7):

- rules: a project chain with a confirmed rule set, a score, two decisions on
  its high-severity gap (accept, then fix) and the signed matrix approval;
  every layer passes. With it, one record vector per record type
  (``conformance-<type>.json``).
- rules-tampered-statement: a matrix approval whose statement was changed
  after it was signed and recorded as it is (so its record hash holds):
  only layer ``rules`` fails.
- rules-decision-after-approval: a decision on the approved score recorded on
  the chain after the approval (the API refuses this; a writer that broke the
  rule): only layer ``rules`` fails.

Carried gap decisions (A-409, SDK-019), written from provance-api
feat/gap-decisions-carry 6a1aec4:

- rules-carried: tests/engine/test_rule_gap_carry.py: a decision on the first
  score, approved; a new score carries it (``source`` ``carried``, naming the
  original by ``carried_from``); a person confirms it (``confirmed``) and the
  second approval signs the confirmed decision; every layer passes.
- rules-carried-original-missing: a carried decision whose original is not on
  the chain (a writer that broke the rule): only layer ``rules`` fails.
- rules-carried-unconfirmed-approval: an approval signing the high-severity
  gap's carried decision before any person confirmed it (the API refuses it
  with 409 carried_decisions_unconfirmed): only layer ``rules`` fails.

The last two were written by the same API test harness, recording straight on
the ledger as the tampered and late-decision vectors above are.

Each failing set has ``expect.json`` (``{valid, failed_layers}``), the result a
verifier must give.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from provance_verify import cli
from provance_verify import keys as keyset
from provance_verify.jcs import canonicalize
from provance_verify.rules import MATRIX_APPROVAL_STATEMENT, RULE_RECORD_TYPES
from tests.test_verify import FIXTURES, Insider, World, _failed

RECORD_TYPES = ("rule_set", "rule_score", "gap_decision", "matrix_approval")


def _sha(value) -> str:
    return hashlib.sha256(canonicalize(value)).hexdigest()


def _by_type(world: World, record_type: str) -> list[dict]:
    return [r for r in world.records() if r["record"]["record_type"] == record_type]


def test_a_rule_chain_with_a_signed_matrix_approval_verifies():
    rules = World("rules")
    report = rules.verify(require_timestamp=True)
    assert report.valid, report.failures
    assert "rules" in report.checked
    assert {r["record"]["record_type"] for r in rules.records()} == {*RECORD_TYPES, "seal"}
    assert any("compliance matrix approval" in line for line in report.summary)
    assert cli.main([str(rules.paths["bundle.zip"]), "--keys", str(rules.keys_path),
                     "--tsa-cert", str(rules.paths["tsa.pem"]), "--require-timestamp"]) == 0


@pytest.mark.parametrize("name", ["rules-tampered-statement", "rules-decision-after-approval",
                                  "rules-carried-original-missing", "rules-carried-unconfirmed-approval"])
def test_the_failing_vectors_give_their_expected_result(name):
    world = World(name)
    expect = json.loads(world.paths["expect.json"].read_text())
    report = world.verify(require_timestamp=True)
    assert (report.valid, sorted(report.failures)) == (expect["valid"], sorted(expect["failed_layers"]))
    assert cli.main([str(world.paths["bundle.zip"]), "--keys", str(world.keys_path),
                     "--tsa-cert", str(world.paths["tsa.pem"])]) == 1


def test_a_tampered_statement_fails_its_signature_and_a_late_decision_is_named():
    tampered = World("rules-tampered-statement").verify()
    assert any("bad_signature" in f for f in tampered.failures["rules"])
    late = World("rules-decision-after-approval").verify()
    assert any("recorded after the approval" in f for f in late.failures["rules"])


@pytest.mark.parametrize("record_type", RECORD_TYPES)
def test_the_record_vectors(record_type):
    vector = json.loads((FIXTURES / "rules" / f"conformance-{record_type}.json").read_text())
    record = vector["record"]
    assert vector["record_type"] == record_type == record["record_type"] and record_type in RULE_RECORD_TYPES
    assert _sha(record) == vector["record_hash"]
    assert record["chain_id"].startswith("engine:") and record["format_version"] == 2
    if record_type == "gap_decision":
        assert record["subject"]["sha256"] == _sha(record["outcome"])
        assert record["outcome"]["decision"] in {"fix", "accept", "not_applicable"}
        assert record["inputs"][0]["kind"] == "engine_rule_score"
    if record_type == "matrix_approval":
        statement, signature = record["outcome"]["statement"], record["outcome"]["signature"]
        assert statement["type"] == MATRIX_APPROVAL_STATEMENT and record["subject"]["sha256"] == _sha(statement)
        trusted = keyset.load_key_set(FIXTURES / "rules" / "provance-keys.json")
        assert keyset.verify_block(statement, signature, trusted, signed_at=statement["approved_at"]).valid
        changed = copy.deepcopy(statement)
        changed["gaps"]["high"] = 0
        assert not keyset.verify_block(changed, signature, trusted, signed_at=statement["approved_at"]).valid
    # Hashes, ids and versions only: no rule text, no reason text.
    assert "reason\": \"" not in json.dumps(record["outcome"])


def test_a_decision_changed_in_the_bundle_breaks_the_approval_even_when_resigned():
    rules = World("rules")
    insider = Insider(rules)
    records = rules.records()
    decision = [r for r in records if r["record"]["record_type"] == "gap_decision"][-1]
    decision["record"]["outcome"]["decision"] = "accept"
    decision["record"]["subject"]["sha256"] = _sha(decision["record"]["outcome"])
    rules.put_records(records)
    insider.resign_manifest()
    failed = _failed(insider.verify())
    assert {"records", "rules"} <= failed


def test_a_changed_matrix_statement_fails_records_and_rules():
    rules = World("rules")
    records = rules.records()
    approval = next(r for r in records if r["record"]["record_type"] == "matrix_approval")
    approval["record"]["outcome"]["statement"]["undecided_gaps"] = ["ism:anything"]
    rules.put_records(records)
    insider = Insider(rules)
    insider.resign_manifest()
    failed = _failed(insider.verify())
    assert {"records", "rules"} <= failed


def test_an_approval_signed_by_a_key_outside_the_key_set_fails():
    rules = World("rules")
    insider = Insider(rules)
    records = rules.records()
    approval = next(r for r in records if r["record"]["record_type"] == "matrix_approval")
    outcome = approval["record"]["outcome"]
    outcome["signature"] = insider.sign(outcome["statement"])
    rules.put_records(records)
    insider.resign_manifest()
    # Trusting only Provance's own keys, the approval's signature is from an unknown key.
    report = rules.verify()
    assert any("unknown_key" in f for f in report.failures.get("rules", []))


def test_bundles_without_rule_records_pass_the_rules_layer():
    report = World("studio").verify()
    assert report.valid and "rules" in report.checked


# ---------------------------------------------------------------------------
# Carried gap decisions (A-409, SDK-019)
# ---------------------------------------------------------------------------


def _decision_records(world: World) -> list[dict]:
    return _by_type(world, "gap_decision")


def test_a_carried_decision_confirmed_before_approval_verifies():
    carried = World("rules-carried")
    report = carried.verify(require_timestamp=True)
    assert report.valid, report.failures
    sources = [r["record"]["outcome"].get("source") for r in _decision_records(carried)]
    assert sources == [None, "carried", "confirmed"]
    first, copy_, confirmed = (r["record"] for r in _decision_records(carried))
    assert copy_["outcome"]["carried_from"]["decision_id"] == first["subject"]["id"]
    assert copy_["outcome"]["carried_from"]["sha256"] == first["subject"]["sha256"]
    assert confirmed["outcome"]["supersedes"] == copy_["subject"]["id"]
    approvals = _by_type(carried, "matrix_approval")
    assert [e.get("source") for e in approvals[-1]["record"]["outcome"]["statement"]["gap_decisions"]] == ["confirmed"]
    assert any("2 compliance matrix approval(s)" in line for line in report.summary)
    assert cli.main([str(carried.paths["bundle.zip"]), "--keys", str(carried.keys_path),
                     "--tsa-cert", str(carried.paths["tsa.pem"]), "--require-timestamp"]) == 0


def test_the_carried_failing_vectors_name_what_is_wrong():
    missing = World("rules-carried-original-missing").verify()
    assert any("which is not in the bundle" in f for f in missing.failures["rules"])
    unconfirmed = World("rules-carried-unconfirmed-approval").verify()
    assert any("not confirmed by a person" in f for f in unconfirmed.failures["rules"])


def _insider_edit(world: World, edit):
    """Change the bundle's rule records as a key holder could, keeping every record hash and the manifest valid."""
    insider = Insider(world)
    records = world.records()
    edit(records, insider)
    for r in records:
        r["record_hash"] = _sha(r["record"])
    world.put_records(records)
    insider.resign_manifest()
    return insider.verify()


def _carried(records: list[dict]) -> dict:
    return next(r["record"] for r in records if r["record"]["record_type"] == "gap_decision"
                and r["record"]["outcome"].get("source") == "carried")


def _reseal_subject(record: dict) -> None:
    record["subject"]["sha256"] = _sha(record["outcome"])


def _other_hash(records, _):
    carried = _carried(records)
    carried["outcome"]["carried_from"]["sha256"] = "0" * 64
    carried["inputs"][1]["sha256"] = "0" * 64
    _reseal_subject(carried)


def _other_verdict(records, _):
    carried = _carried(records)
    carried["outcome"]["decision"] = "fix"
    _reseal_subject(carried)


def _other_reason(records, _):
    carried = _carried(records)
    carried["outcome"]["reason_sha256"] = "1" * 64
    _reseal_subject(carried)


def _no_input(records, _):
    _carried(records)["inputs"] = _carried(records)["inputs"][:1]


def _unknown_source(records, _):
    carried = _carried(records)
    carried["outcome"]["source"] = "imported"
    _reseal_subject(carried)


@pytest.mark.parametrize(("edit", "words"), [
    (_other_hash, "with another SHA-256 than the bundled decision's"),
    (_other_verdict, "rule, decision or reason hash differs"),
    (_other_reason, "rule, decision or reason hash differs"),
    (_no_input, "does not name decision"),
    (_unknown_source, "is not carried or confirmed"),
])
def test_a_carried_decision_that_is_not_an_exact_copy_of_its_original_fails(edit, words):
    report = _insider_edit(World("rules-carried"), edit)
    assert any(words in f for f in report.failures.get("rules", [])), report.failures


def _drop_signed_source(records, insider):
    approval = [r for r in records if r["record"]["record_type"] == "matrix_approval"][-1]["record"]
    statement = approval["outcome"]["statement"]
    statement["gap_decisions"][0].pop("source")
    approval["outcome"]["signature"] = insider.sign(statement)
    approval["subject"]["sha256"] = _sha(statement)


def test_an_approval_signing_a_carried_high_gap_fails_even_when_the_statement_omits_the_source():
    """The bundled decision record says carried, whatever the signed entry says (an insider re-signs it)."""
    report = _insider_edit(World("rules-carried-unconfirmed-approval"), _drop_signed_source)
    assert any("not confirmed by a person" in f for f in report.failures.get("rules", [])), report.failures


def test_rule_bundles_without_carried_decisions_pass_unchanged():
    for name in ("rules", "matrix-approval-statement"):
        report = World(name).verify(require_timestamp=True)
        assert report.valid, (name, report.failures)
