"""Standard forms (Record Spec 14): SLSA Provenance v1, the evidence pack's in-toto Statement and OSCAL documents,
and rule release and pack version statements (SPEC-006, SPEC-010, SPEC-007, PACK-006).

The conformance runner checks every set against its expect.json; these tests
add what a set cannot show on its own: a bundle whose record attestations are
written as SLSA Provenance v1 (re-signed by an ``Insider``) verifies, and one
whose build type names another record type does not; the evidence-pack files
are optional (a bundle without them verifies) but checked when listed; and
the CLI and the browser's dispatcher read rule statements as they read every
other kind.
"""

from __future__ import annotations

import base64
import copy
import json

from provance_verify import cli, dispatch, pack_forms, slsa
from provance_verify import keys as keyset
from provance_verify.rule_statements import is_rule_statement, rules_sha256, verify_rule_statement
from tests.test_verify import FIXTURES, Insider, World, _failed

RULES = FIXTURES / "rule-statements"


def _rewrite_attestations(world: World, insider: Insider, change) -> None:
    """Every record attestation passed through ``change`` and re-signed by the insider; the manifest re-signed."""
    lines, changed = [], 0
    for raw in world.files["attestations.dsse.jsonl"].decode().splitlines():
        statement = json.loads(base64.b64decode(json.loads(raw)["payload"]))
        if statement["predicateType"] == slsa.GENERATION_PREDICATE:
            statement = change(statement)
            changed += 1
        lines.append(json.dumps(insider.envelope(statement)))
    assert changed, "the set has record attestations to rewrite"
    world.files["attestations.dsse.jsonl"] = ("\n".join(lines) + "\n").encode()
    insider.resign_manifest()


# ---------------------------------------------------------------------------
# SLSA Provenance v1 (SPEC-006)
# ---------------------------------------------------------------------------


def test_record_attestations_written_as_slsa_provenance_verify():
    for name in ("rules", "studio", "evidence-pack"):  # sets signed under the provancelabs.org predicates
        world = World(name)
        insider = Insider(world)
        _rewrite_attestations(world, insider, slsa.to_slsa)
        report = insider.verify()
        assert report.valid, (name, report.failures)


def test_an_slsa_attestation_whose_build_type_names_another_record_type_fails():
    world = World("rules")
    insider = Insider(world)

    def wrong(statement):
        out = slsa.to_slsa(statement)
        out["predicate"]["buildDefinition"]["buildType"] = slsa.build_type("not_a_record_type")
        return out

    _rewrite_attestations(world, insider, wrong)
    report = insider.verify()
    assert _failed(report) == {"attestations"}
    assert any("build type" in m for m in report.failures["attestations"])


def test_an_slsa_attestation_that_disagrees_with_its_record_fails_as_the_generation_one_does():
    world = World("rules")
    insider = Insider(world)

    def lie(statement):
        out = slsa.to_slsa(statement)
        out["predicate"]["buildDefinition"]["internalParameters"]["outcome"] = {"changed": True}
        return out

    _rewrite_attestations(world, insider, lie)
    assert _failed(insider.verify()) == {"attestations"}


def test_another_build_type_is_not_read_as_provance_and_the_mapping_is_one_to_one():
    vector = json.loads((FIXTURES / "slsa-generation" / "conformance-slsa-upload.json").read_text())
    other = copy.deepcopy(vector["slsa"])
    other["predicate"]["buildDefinition"]["buildType"] = "https://example.org/buildtypes/x/v1"
    assert not slsa.is_provance_slsa(other) and slsa.from_slsa(other) is None
    assert slsa.from_slsa(slsa.to_slsa(vector["generation"])) == vector["generation"]
    run = vector["slsa"]["predicate"]["runDetails"]
    assert run["metadata"]["invocationId"] == f"provance:record/{vector['generation']['predicate']['record']['record_id']}"
    assert None not in run["builder"]["version"].values()


# ---------------------------------------------------------------------------
# The evidence pack's in-toto Statement and OSCAL documents (SPEC-010, SPEC-007)
# ---------------------------------------------------------------------------


def test_a_pack_bundle_without_the_standard_forms_still_verifies():
    assert pack_forms.INTOTO_FILE not in World("evidence-pack").files
    assert World("evidence-pack").verify().valid


def _drop_document(world: World, insider: Insider, path: str) -> None:
    manifest = world.json("manifest.json")
    about = manifest["subject"]["evidence_pack"]
    about["documents"] = [d for d in about["documents"] if d["path"] != path]
    world.put("manifest.json", manifest)
    del world.files[path]
    insider.resign_manifest()


def test_the_oscal_results_listed_without_the_plan_fail():
    world = World("evidence-pack-standard-forms")
    insider = Insider(world)
    _drop_document(world, insider, pack_forms.OSCAL_AP_FILE)
    report = insider.verify()
    assert _failed(report) == {"evidence_pack"} and any("without the other" in m for m in report.failures["evidence_pack"])


def test_the_intoto_statement_is_checked_with_your_key_set_only():
    world = World("evidence-pack-standard-forms")
    manifest = world.json("manifest.json")
    about = manifest["subject"]["evidence_pack"]
    result = world.json(about["pack_file"])
    data = world.files[pack_forms.INTOTO_FILE]
    failures: list[str] = []
    assert pack_forms.check_intoto(data, result, about, world.trusted, manifest["created_at"], failures.append)
    assert failures == []
    assert pack_forms.check_intoto(data, result, about, {}, manifest["created_at"], failures.append) is None
    assert failures == [f"{pack_forms.INTOTO_FILE}: signature unknown_key"]


# ---------------------------------------------------------------------------
# Rule releases and pack versions (PACK-006)
# ---------------------------------------------------------------------------


def _doc(name: str) -> dict:
    return json.loads((RULES / name).read_text())


def test_rules_sha256_is_the_rfc_8785_hash_of_the_digest_views_in_position_order():
    release = _doc("rule-release.json")
    assert rules_sha256(list(reversed(release["rules"]))) == release["statement"]["rules_sha256"]


def test_a_key_not_in_your_set_and_a_release_given_alone_with_its_pack_fail():
    trusted = keyset.load_key_set(RULES / "provance-keys.json")
    assert _failed(verify_rule_statement(_doc("rule-release.json"), trusted_keys={})) == {"signature"}
    release_with_release = {**_doc("rule-release.json"), "release": _doc("rule-release.json")}
    assert _failed(verify_rule_statement(release_with_release, trusted_keys=trusted)) == {"release"}
    unordered = _doc("rule-pack-version-alone.json")
    unordered["statement"]["members"].reverse()
    assert "statement" in _failed(verify_rule_statement(unordered, trusted_keys=trusted))


def test_the_cli_and_the_browser_read_rule_statements(capsys):
    keys = str(RULES / "provance-keys.json")
    assert cli.main([str(RULES / "rule-pack-version.json"), "--keys", keys]) == 0
    assert "Rule pack" in capsys.readouterr().out
    assert cli.main([str(RULES / "rule-release-edited-rule.json"), "--keys", keys]) == 1
    capsys.readouterr()
    assert cli.main([str(RULES / "rule-release.json"), "--keys", keys, "--require-timestamp"]) == 2
    content = (RULES / "rule-release.json").read_bytes()
    assert dispatch.kind_of(content) == "rule_statement" and is_rule_statement(json.loads(content))
    out = dispatch.verify_for_browser(content, (RULES / "provance-keys.json").read_text(), [])
    assert out["kind"] == "rule_statement" and out["report"]["valid"] is True
