"""provance-verify on AI register snapshot bundles: layer ``register`` (ORG-007, ORG-008).

The fixtures are real bundles written by provance-api's
tests/platform/ai_register/test_register_snapshots.py with
PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>, from a register of three systems (a
confirmed tier, a lower-tier override with the second person's approval, no
decision):

- register-snapshot: every layer passes;
- register-snapshot-tampered-tier: a decision's tier changed in
  snapshot.json, re-signed by the producer's key: only ``register`` fails;
- register-snapshot-removed-entry: an entry removed from snapshot.json,
  re-signed: only ``register`` fails.
"""

from __future__ import annotations

import json

import pytest

from provance_verify import cli
from provance_verify.jcs import canonicalize
from tests.test_verify import Insider, World, _failed

VECTORS = ("register-snapshot-tampered-tier", "register-snapshot-removed-entry")
SNAPSHOT = "register/snapshot.json"


def _changed(change) -> tuple[World, object]:
    world = World("register-snapshot")
    insider = Insider(world)
    document = world.json(SNAPSHOT)
    change(world, document)
    world.put(SNAPSHOT, document)
    insider.resign_manifest()
    return world, insider.verify()


def _hash(value) -> str:
    import hashlib

    return hashlib.sha256(canonicalize(value)).hexdigest()


def _with(document, *roles):
    return next(e for e in document["entries"] if all(r in e["records"] for r in roles))


def test_a_register_snapshot_bundle_verifies():
    world = World("register-snapshot")
    report = world.verify(require_timestamp=True)
    assert report.valid, report.failures
    assert "register" in report.checked
    assert any("The register snapshot" in line and "3 AI system(s)" in line for line in report.summary)
    assert cli.main([str(world.paths["bundle.zip"]), "--keys", str(world.keys_path),
                     "--tsa-cert", str(world.paths["tsa.pem"])]) == 0


@pytest.mark.parametrize("name", VECTORS)
def test_the_failing_vectors_give_their_expected_result(name):
    world = World(name)
    expect = json.loads(world.paths["expect.json"].read_text())
    report = world.verify(require_timestamp=True)
    assert (report.valid, sorted(report.failures)) == (expect["valid"], sorted(expect["failed_layers"]))
    assert report.summary == []


def test_each_vector_names_what_is_wrong():
    tier = World("register-snapshot-tampered-tier").verify().failures["register"]
    assert any("snapshot.json is not the snapshot that was sealed" in f for f in tier)
    assert any("its decision does not match its content hash" in f for f in tier)
    removed = World("register-snapshot-removed-entry").verify().failures["register"]
    assert any("the seal's leaves are not exactly the snapshot's records" in f for f in removed)


def test_a_change_made_consistent_still_fails_against_the_records():
    def purpose(world, document):  # the content re-hashed, the manifest's result hash updated
        entry = document["entries"][0]
        entry["content"]["purpose"] = "Something else"
        entry["content_sha256"] = _hash(entry["content"])
        manifest = world.json("manifest.json")
        manifest["subject"]["register_snapshot"]["result_sha256"] = _hash(document)
        world.put("manifest.json", manifest)

    world, report = _changed(purpose)
    assert _failed(report) == {"register"}
    failures = report.failures["register"]
    assert any("does not cite this snapshot's document" in f for f in failures)
    assert any("its ai_system record does not name this version and content" in f for f in failures)


def test_a_tier_shown_must_be_the_one_decided_and_an_approval_must_stay():
    def shown(world, document):
        _with(document, "decision")["tier"]["tier"] = "prohibited"  # no fixture decision is prohibited

    _, report = _changed(shown)
    assert any("the tier shown is not the one decided" in f for f in report.failures["register"])

    def dropped(world, document):
        entry = _with(document, "approval")
        entry["tier"]["approval"] = None
        del entry["records"]["approval"]

    _, report = _changed(dropped)
    failures = report.failures["register"]
    assert any("needed a second person is listed without the approval" in f for f in failures)
    assert any("the seal's leaves are not exactly" in f for f in failures)


def test_a_decision_moved_to_another_entry_fails():
    def moved(world, document):
        decided = _with(document, "decision")
        other = next(e for e in document["entries"] if e["tier"] is None)
        other["tier"], other["records"]["decision"] = decided["tier"], decided["records"]["decision"]
        if "approval" in decided["records"]:
            other["records"]["approval"] = decided["records"]["approval"]
        decided["tier"] = None
        for role in ("decision", "approval"):
            decided["records"].pop(role, None)

    _, report = _changed(moved)
    failures = report.failures["register"]
    assert any("does not match its content hash" in f or "does not name this decision" in f for f in failures)


def test_bundles_of_other_scopes_pass_the_register_layer():
    report = World("evidence-pack").verify()
    assert "register" not in report.failures and "register" in report.checked
