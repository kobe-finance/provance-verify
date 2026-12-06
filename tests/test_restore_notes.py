"""Restore notes in a bundle (PROV-042): after a database restore every chain holds a signed restore_note record,
and a bundle carries those on its chains; provance-verify checks each note's signature and that it is the statement
its record names (layer ``checkpoints``).

The fixture is conformance/batch-restore-note, written by provance-api's tests/synthetic/test_evidence_bundle.py
with PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>.
"""

from __future__ import annotations

import base64
import json

from tests.test_verify import Insider, World, _failed


def _note_lines(world: World) -> list[tuple[str, int, dict]]:
    out = []
    for name in sorted(world.files):
        if not name.startswith("records/"):
            continue
        for number, line in enumerate(world.files[name].decode().splitlines()):
            rec = json.loads(line)
            if rec["record"]["record_type"] == "restore_note":
                out.append((name, number, rec))
    return out


def test_a_bundle_after_a_restore_carries_and_checks_its_restore_notes():
    world = World("batch-restore-note")
    report = world.verify(require_timestamp=True)
    assert report.valid, report.failures
    notes = _note_lines(world)
    assert notes and len({rec["record"]["chain_id"] for _, _, rec in notes}) == len(notes)  # one per chain
    assert any("restore note record(s) after a database restore" in line for line in report.summary)


def test_a_forged_restore_note_fails_even_when_its_record_and_manifest_are_made_consistent():
    """An insider rewrites a note's reason and recomputes nothing but the manifest: the record no longer matches its
    hash (records, chains), and the note's statement no longer matches its record or signature (checkpoints)."""
    world = World("batch-restore-note")
    insider = Insider(world)
    name, number, rec = _note_lines(world)[0]
    lines = world.files[name].decode().splitlines()
    rec["record"]["outcome"]["statement"]["reason"] = "Nothing happened"
    lines[number] = json.dumps(rec)
    world.files[name] = ("\n".join(lines) + "\n").encode()
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert "checkpoints" in _failed(report)
    assert any("its statement is not the one the record names" in f for f in report.failures["checkpoints"])


def test_a_restore_note_signed_by_an_unknown_key_fails():
    world = World("batch-restore-note")
    insider = Insider(world)
    name, number, rec = _note_lines(world)[0]
    lines = world.files[name].decode().splitlines()
    signature = rec["record"]["outcome"]["signature"]
    signature["key_id"] = "0" * 16
    signature["value"] = base64.b64encode(b"\x00" * 64).decode()
    lines[number] = json.dumps(rec)
    world.files[name] = ("\n".join(lines) + "\n").encode()
    insider.resign_manifest()
    report = world.verify(trusted=insider.trusted)
    assert any("its signature does not verify (unknown_key)" in f for f in report.failures["checkpoints"])
