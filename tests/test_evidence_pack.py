"""provance-verify on evidence-pack bundles: layer ``evidence_pack`` and format-1 legacy lines (EVD-005, EVD-008).

The fixtures are real bundles written by provance-api's
tests/engine/evidence_packs/test_evidence_pack_exports.py with
PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>, from an Engine project with every
evidence source (filed artefacts, a rule score and its signed approval, Scan
attestations, a sealed Synthetic batch) and two provider statements:

- evidence-pack: the pack's bundle, including format-1 artefact, Concept
  Prompt and intake records as legacy lines; every layer passes;
- evidence-pack-tampered-status: a section's status changed in pack.json and
  the manifest re-signed by the producer's key: only ``evidence_pack`` fails;
- evidence-pack-removed-record: a cited record (and its attestation) removed,
  re-signed: ``seal`` and ``evidence_pack`` fail;
- evidence-pack-wrong-seal: a seal signed over all but the last cited record
  (with its output attestation), re-signed: ``seal`` and ``evidence_pack``
  fail;
- evidence-pack-tampered-citation: a citation in pack.json names another
  bundled record's hash, re-signed: only ``evidence_pack`` fails (EVD-025);
- evidence-pack-edited-statement: a provider statement's text edited in
  statements.json (its hash kept), re-signed: only ``evidence_pack`` fails
  (EVD-025);
- evidence-pack-cra: a CRA pack (Annex VII and the Annex I evidence view)
  citing the named release's attested Scan run and SBOM, written by
  provance-api's tests/engine/evidence_packs/test_cra_pack.py; Annex I
  Part II(5) to (7) show the Annex VII 2(b) statement (EVD-011); every
  layer passes (EVD-012).
- evidence-pack-carried: an AI Act pack whose rule review cites gap
  decisions carried twice from earlier scores; the bundle holds each carried
  decision and the decision it copies, so every layer passes, ``rules``
  included (EVD-023; tests/engine/evidence_packs/test_evidence_pack_exports.py).
- evidence-pack-history: an AI Act pack whose history kinds (artefact
  versions, Studio messages, Scan attestations, Synthetic batch seals) cite only their latest
  records and state how many earlier ones their chains hold; every layer
  passes (EVD-026; tests/engine/evidence_packs/test_evidence_pack_bounds.py);
- evidence-pack-earlier-overstated: a pack, signed as Provance signs every
  pack, stating more earlier records than the chain holds before the oldest
  record cited: only ``evidence_pack`` fails (EVD-026, same test file).

Each set has ``expect.json`` (``{valid, failed_layers}``), the result a
verifier must give.
"""

from __future__ import annotations

import json

import pytest

from provance_verify import cli, evidence_pack
from tests.test_verify import Insider, World, _failed

VECTORS = ("evidence-pack-tampered-status", "evidence-pack-removed-record", "evidence-pack-wrong-seal",
           "evidence-pack-earlier-overstated", "evidence-pack-tampered-citation", "evidence-pack-edited-statement")
HISTORY_KINDS = {"engine.artefact_history", "engine.studio", "scan.attestation_history", "synthetic.batches"}


def _legacy_file(world: World) -> str:
    return next(n for n in world.files if n.startswith("legacy/"))


def _legacy(world: World) -> list[dict]:
    return [json.loads(x) for x in world.files[_legacy_file(world)].decode().splitlines()]


def _put_legacy(world: World, lines: list[dict]) -> None:
    world.files[_legacy_file(world)] = ("\n".join(json.dumps(x) for x in lines) + "\n").encode()


def test_an_evidence_pack_bundle_verifies_with_its_legacy_lines():
    world = World("evidence-pack")
    report = world.verify(require_timestamp=True)
    assert report.valid, report.failures
    assert "evidence_pack" in report.checked
    manifest = world.json("manifest.json")
    assert manifest["scope"] == "evidence_pack"
    pack = world.json("pack/pack.json")
    legacy = [c for c in pack["citations"] if c["format_version"] == 1]
    assert legacy and len(_legacy(world)) == len(legacy)
    assert {x["record_type"] for x in _legacy(world)} >= {"artifact", "concept_prompt", "intake"}
    assert any(line.startswith("Evidence pack ") for line in report.summary)
    assert any(f"({len(legacy)} format-1 record(s) recomputed" in line for line in report.summary)
    assert cli.main([str(world.paths["bundle.zip"]), "--keys", str(world.keys_path),
                     "--tsa-cert", str(world.paths["tsa.pem"]), "--require-timestamp"]) == 0


def test_a_pack_citing_carried_gap_decisions_verifies_with_the_decisions_they_copy():
    world = World("evidence-pack-carried")
    expect = json.loads(world.paths["expect.json"].read_text())
    report = world.verify(require_timestamp=True)
    assert (report.valid, sorted(report.failures)) == (expect["valid"], sorted(expect["failed_layers"]))
    assert {"rules", "evidence_pack"} <= set(report.checked)
    decisions = {r["record"]["subject"]["id"]: r["record"]["outcome"] for r in world.records()
                 if r["record"]["record_type"] == "gap_decision"}
    carried = [o for o in decisions.values() if o.get("source") == "carried"]
    assert carried and all(o["carried_from"]["decision_id"] in decisions for o in carried)
    cited = {c["record_id"] for c in world.json("pack/pack.json")["citations"]}
    assert any(r["record_id"] not in cited for r in world.records()
               if r["record"]["record_type"] == "gap_decision")  # originals travel uncited


def test_a_cra_evidence_pack_bundle_verifies():
    world = World("evidence-pack-cra")
    expect = json.loads(world.paths["expect.json"].read_text())
    report = world.verify(require_timestamp=True)
    assert (report.valid, sorted(report.failures)) == (expect["valid"], sorted(expect["failed_layers"]))
    assert report.valid, report.failures
    assert "evidence_pack" in report.checked
    assert world.json("manifest.json")["scope"] == "evidence_pack"
    assert world.json("pack/pack.json")["pack_type"] == "cra"
    assert cli.main([str(world.paths["bundle.zip"]), "--keys", str(world.keys_path),
                     "--tsa-cert", str(world.paths["tsa.pem"]), "--require-timestamp"]) == 0


@pytest.mark.parametrize("name", VECTORS)
def test_the_failing_vectors_give_their_expected_result(name):
    world = World(name)
    expect = json.loads(world.paths["expect.json"].read_text())
    report = world.verify(require_timestamp=True)
    assert (report.valid, sorted(report.failures)) == (expect["valid"], sorted(expect["failed_layers"]))
    assert report.summary == []
    assert cli.main([str(world.paths["bundle.zip"]), "--keys", str(world.keys_path),
                     "--tsa-cert", str(world.paths["tsa.pem"])]) == 1


def test_each_vector_names_what_is_wrong():
    status = World("evidence-pack-tampered-status").verify().failures["evidence_pack"]
    assert any("pack.json is not the pack that was recorded" in f for f in status)
    assert any("does not follow from its evidence and statement" in f for f in status)
    removed = World("evidence-pack-removed-record").verify().failures["evidence_pack"]
    assert any("does not resolve to a record in this bundle" in f for f in removed)
    seal = World("evidence-pack-wrong-seal").verify().failures["evidence_pack"]
    assert any("the seal does not cover exactly the records the pack cites" in f for f in seal)
    citation = World("evidence-pack-tampered-citation").verify().failures["evidence_pack"]
    assert any("does not resolve to a record in this bundle with that hash" in f for f in citation)
    edited = World("evidence-pack-edited-statement").verify().failures["evidence_pack"]
    assert edited and all("its text does not match its SHA-256" in f for f in edited)


def _shared(world: World) -> tuple[dict, list[dict]]:
    pack = world.json("pack/pack.json")
    two_b = next(s for s in pack["sections"] if s["id"] == "annex_vii.2.b")
    return two_b, [r for r in pack["evidence_view"] if r.get("statement_from")]


def test_one_cra_statement_serves_annex_vii_2b_and_annex_i_part_ii_5_to_7():
    # EVD-011: the provider writes the disclosure policy, contact and update distribution once, in 2(b).
    world = World("evidence-pack-cra")
    two_b, sharing = _shared(world)
    assert [r["id"] for r in sharing] == ["annex_i.part_ii.5", "annex_i.part_ii.6", "annex_i.part_ii.7"]
    assert all(r["statement_from"] == "annex_vii.2.b" and r["statement"] == two_b["statement"] for r in sharing)
    statements = world.json("pack/statements.json")["statements"]
    assert [s["section_id"] for s in statements if s["statement_id"] == two_b["statement"]["statement_id"]] == [
        "annex_vii.2.b"]  # stored once
    assert world.verify().valid


@pytest.mark.parametrize("change", [
    "drop_statement_from",  # a sharing row shown as if 2(b)'s statement were its own
    "point_elsewhere",      # statement_from names a section that does not show the statement
])
def test_a_statement_shown_for_a_section_it_was_not_written_for_fails(change):
    world = World("evidence-pack-cra")
    insider = Insider(world)
    pack = world.json("pack/pack.json")
    row = next(r for r in pack["evidence_view"] if r["id"] == "annex_i.part_ii.6")
    if change == "drop_statement_from":
        del row["statement_from"]
    else:
        row["statement_from"] = "annex_vii.4"
    world.put("pack/pack.json", pack)
    insider.resign_manifest()
    failures = world.verify(trusted=insider.trusted).failures["evidence_pack"]
    assert any("annex_i.part_ii.6: its provider statement was written for another section" in f for f in failures)


def test_a_statement_moved_to_another_section_in_statements_json_fails():
    # statements.json is not part of the pack's hash: its section ids are checked against the sections.
    world = World("evidence-pack-cra")
    insider = Insider(world)
    statements = world.json("pack/statements.json")
    moved = next(s for s in statements["statements"] if s["section_id"] == "annex_vii.2.b")
    moved["section_id"] = "annex_i.part_ii.5"
    world.put("pack/statements.json", statements)
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert _failed(report) == {"evidence_pack"}
    failures = report.failures["evidence_pack"]
    assert any("section annex_vii.2.b: its provider statement was written for another section" in f
               for f in failures)
    assert all("written for another section" in f for f in failures)


def _earlier_entries(world: World) -> list[tuple[dict, dict]]:
    pack = world.json("pack/pack.json")
    return [(section, e) for section in [*pack["sections"], *pack["evidence_view"]] for e in section["evidence"]
            if e.get("earlier")]


def test_a_pack_whose_history_kinds_cite_their_latest_records_verifies():
    world = World("evidence-pack-history")
    expect = json.loads(world.paths["expect.json"].read_text())
    report = world.verify(require_timestamp=True)
    assert (report.valid, sorted(report.failures)) == (expect["valid"], sorted(expect["failed_layers"]))
    assert report.valid, report.failures
    entries = _earlier_entries(world)
    assert {e["kind"] for _, e in entries} == HISTORY_KINDS
    for section, e in entries:
        for earlier in e["earlier"]:
            assert earlier["count"] > 0
            # The count is stated as a fact that cites nothing.
            assert any(f"{earlier['count']:,} earlier {earlier['record_type']}" in line and "[[record:" not in line
                       for line in section["lines"])


def test_an_overstated_count_of_earlier_records_fails_the_evidence_pack_layer():
    failures = World("evidence-pack-earlier-overstated").verify().failures
    assert sorted(failures) == ["evidence_pack"]
    assert any("more than the chain holds before the oldest record it cites" in f
               for f in failures["evidence_pack"])


def test_an_earlier_count_must_be_a_positive_count_of_the_cited_type_on_the_cited_chain():
    world = World("evidence-pack-history")
    section, evidence = _earlier_entries(world)[0]
    earlier = evidence["earlier"][0]
    pack = world.json("pack/pack.json")
    index = {c["key"]: c for c in pack["citations"]}
    records = {r["record_id"]: r for name in world.files if name.startswith("records/")
               for r in map(json.loads, world.files[name].decode().splitlines())}
    legacy = {(x["chain_id"], x["seq"]): x for name in world.files if name.startswith("legacy/")
              for x in map(json.loads, world.files[name].decode().splitlines())}
    assert evidence_pack._earlier_fits(earlier, evidence, index, records, legacy)
    for bad in ({**earlier, "count": 0}, {**earlier, "count": True}, {**earlier, "count": "3"},
                {**earlier, "record_type": "upload"}, {**earlier, "chain_id": "engine:other"}):
        assert not evidence_pack._earlier_fits(bad, evidence, index, records, legacy), bad


def test_the_legacy_rule_recomputes_every_format_1_record():
    world = World("evidence-pack")
    for line in _legacy(world):
        assert evidence_pack.legacy_fields_unambiguous(line)
        assert evidence_pack.legacy_hash(line) == line["record_hash"]
        assert line["chain_id"] == f"engine:{line['project_id']}"


def test_a_changed_legacy_line_fails_even_when_the_manifest_is_re_signed():
    world = World("evidence-pack")
    insider = Insider(world)
    lines = _legacy(world)
    lines[-1]["details"] = lines[-1]["details"].replace('"', "'", 2)
    _put_legacy(world, lines)
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert {"evidence_pack", "seal"} <= _failed(report)
    assert any("does not match its hash" in f for f in report.failures["evidence_pack"])


def test_a_legacy_line_whose_fields_could_be_read_two_ways_is_refused():
    world = World("evidence-pack")
    line = dict(_legacy(world)[0])
    line["details"] = '{"model": "x|y"}'
    line["record_hash"] = evidence_pack.legacy_hash(line)
    assert evidence_pack.legacy_fields_unambiguous(line)
    # The same hashed text read with the '|' in the details moved into the subject id: the hash holds, so
    # only the fields' shapes can tell them apart.
    moved = {**line, "subject_id": f"{line['subject_id']}|{line['content_sha256']}",
             "content_sha256": '{"model": "x', "details": 'y"}'}
    assert evidence_pack.legacy_hash(moved) == line["record_hash"]
    assert not evidence_pack.legacy_fields_unambiguous(moved)
    # In a bundle, such a line fails the layer even when the manifest is re-signed.
    world = World("evidence-pack")
    insider = Insider(world)
    lines = _legacy(world)
    lines[0]["subject_id"] += "|x"
    _put_legacy(world, lines)
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert any("can be read one way only" in f for f in report.failures["evidence_pack"])


def test_a_legacy_line_moved_to_another_position_fails():
    world = World("evidence-pack")
    insider = Insider(world)
    lines = _legacy(world)
    lines[0]["position"] = lines[0]["position"] + 1
    _put_legacy(world, lines)
    insider.resign_manifest()
    assert any("is not on" in f for f in world.verify(trusted=insider.trusted).failures["evidence_pack"])


def test_a_changed_statement_or_document_fails_even_when_the_manifest_is_re_signed():
    world = World("evidence-pack")
    insider = Insider(world)
    statements = world.json("pack/statements.json")
    statements["statements"][0]["text"] += " (edited)"
    world.put("pack/statements.json", statements)
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert _failed(report) == {"evidence_pack"}
    assert any("does not match its SHA-256" in f for f in report.failures["evidence_pack"])

    world = World("evidence-pack")
    insider = Insider(world)
    world.files["pack/document.md"] = world.files["pack/document.md"].replace(b"Evidenced", b"Verified", 1)
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert _failed(report) == {"evidence_pack"}
    assert any("is not the document the manifest lists" in f for f in report.failures["evidence_pack"])


def test_a_statement_text_made_consistent_still_fails_against_the_pack_and_its_record():
    import hashlib

    world = World("evidence-pack")
    insider = Insider(world)
    statements = world.json("pack/statements.json")
    first = statements["statements"][0]
    first["text"] = "Something the provider never said."
    first["text_sha256"] = hashlib.sha256(first["text"].encode()).hexdigest()
    world.put("pack/statements.json", statements)
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert any("not the ones the pack's sections name" in f for f in report.failures["evidence_pack"])


def test_the_status_rule():
    def section(**kw):
        base = {"provider_only": False, "statement": None, "gaps": [],
                "evidence": [{"required": True, "citations": [{"key": "a"}]},
                             {"required": False, "citations": []}]}
        return {**base, **kw}

    assert evidence_pack.expected_status(section()) == "evidenced"
    assert evidence_pack.expected_status(section(gaps=[{"code": "provider_supplies"}])) == "partly_evidenced"
    assert evidence_pack.expected_status(section(statement={"kind": "statement"},
                                                 gaps=[{"code": "provider_supplies"}])) == "evidenced"
    assert evidence_pack.expected_status(section(evidence=[{"required": True, "citations": []}])) == "gap"
    assert evidence_pack.expected_status(section(evidence=[{"required": True, "citations": []}],
                                                 statement={"kind": "statement"})) == "provider_statement"
    assert evidence_pack.expected_status(section(statement={"kind": "not_applicable"})) == "not_applicable"
    assert evidence_pack.expected_status(section(provider_only=True)) == "gap"
    assert evidence_pack.expected_status(section(evidence=[{"required": True, "citations": [{"key": "a"}]},
                                                           {"required": True, "citations": []}])) == "partly_evidenced"


def test_bundles_without_a_pack_pass_the_evidence_pack_layer():
    for name in ("studio", "rules", "batch"):
        report = World(name).verify()
        assert report.valid and "evidence_pack" in report.checked, name
