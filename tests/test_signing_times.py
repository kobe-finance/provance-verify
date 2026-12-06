"""Signing times checked against a retired key, and malformed times anywhere (SDK-014).

A retired key verifies only what was made before its ``retired_at``. A time
that is missing, unreadable or has no time zone cannot be placed against it:
the signature is reported ``malformed``, as the API reports it
(platform/provenance/keys.py, verify_signature), and the CLI never crashes.
Before SDK-014 a time without a time zone raised TypeError out of the CLI.
"""

from __future__ import annotations

import base64
import datetime
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from provance_verify import cli, der
from provance_verify import keys as keyset
from provance_verify.jcs import canonicalize
from tests.test_verify import Insider, World

RETIRED_AT = "2026-06-01T00:00:00+00:00"


def _retired_key() -> tuple[Ed25519PrivateKey, dict[str, keyset.TrustedKey], dict]:
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entry = {"key_id": keyset.key_id_for(raw), "public_key": base64.b64encode(raw).decode(), "status": "retired",
             "retired_at": RETIRED_AT}
    return private, keyset.parse_key_set({"keys": [entry]}, "test"), entry


def _block(private: Ed25519PrivateKey, key_id: str, data: dict) -> dict:
    return {"algorithm": "Ed25519", "key_id": key_id, "canonicalization": "RFC 8785 (JCS)",
            "value": base64.b64encode(private.sign(canonicalize(data))).decode()}


@pytest.mark.parametrize("made_at", [
    "2026-01-01T00:00:00",          # no time zone (SDK-014)
    "2026-01-01 00:00:00",          # no time zone, space separator
    "2026-01-01",                   # a date only
    "not a time",
    "",
    None,
    1767225600,                     # a number, not a string
    "2026-13-01T00:00:00Z",         # no 13th month
])
def test_a_malformed_time_against_a_retired_key_is_malformed_not_a_crash(made_at):
    private, trusted, entry = _retired_key()
    data = {"made_at": made_at, "n": 1}
    result = keyset.verify_block(data, _block(private, entry["key_id"], data), trusted, signed_at=made_at)
    assert (result.valid, result.reason) == (False, "malformed")


@pytest.mark.parametrize(("made_at", "reason"), [
    ("2026-01-01T00:00:00Z", "valid"),
    ("2026-01-01T10:00:00+10:00", "valid"),
    ("2026-06-01T00:00:00+00:00", "valid"),          # at retirement, not after it
    ("2026-06-01T00:00:01Z", "key_retired"),
    ("2026-06-01T09:00:01+09:00", "key_retired"),
])
def test_a_time_with_a_time_zone_is_compared_with_retirement(made_at, reason):
    private, trusted, entry = _retired_key()
    data = {"made_at": made_at}
    assert keyset.verify_block(data, _block(private, entry["key_id"], data), trusted,
                               signed_at=made_at).reason == reason


def test_a_current_key_needs_no_time():
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = keyset.key_id_for(raw)
    trusted = keyset.parse_key_set({"keys": [{"key_id": key_id, "public_key": base64.b64encode(raw).decode()}]}, "t")
    data = {"made_at": "2026-01-01T00:00:00"}
    assert keyset.verify_block(data, _block(private, key_id, data), trusted, signed_at="2026-01-01T00:00:00").valid


@pytest.mark.parametrize("retired_at", ["2026-06-01T00:00:00", "2026-06-01", "yesterday", 20260601])
def test_a_key_set_with_a_retired_at_without_a_time_zone_is_refused(retired_at):
    _, _, entry = _retired_key()
    with pytest.raises(keyset.KeySetError, match="retired_at"):
        keyset.parse_key_set({"keys": [{**entry, "retired_at": retired_at}]}, "test")


def _naive_manifest(world: World, insider: Insider, tmp_path: Path) -> Path:
    """The bundle's manifest re-made at a time without a time zone, signed by a key retired since."""
    manifest = world.json("manifest.json")
    manifest["created_at"] = "2026-01-01T00:00:00"
    world.put("manifest.json", manifest)
    insider.resign_manifest()
    raw = insider.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    keys_path = tmp_path / "keys.json"
    published = json.loads(world.keys_path.read_text())
    published["keys"].append({"key_id": insider.key_id, "public_key": base64.b64encode(raw).decode(),
                              "status": "retired", "retired_at": RETIRED_AT})
    keys_path.write_text(json.dumps(published))
    return keys_path


def test_the_cli_reports_a_bundle_signed_at_a_time_without_a_time_zone_as_malformed(tmp_path, capsys):
    from tests.test_verify import _zip

    world = World("export")
    insider = Insider(world)
    keys_path = _naive_manifest(world, insider, tmp_path)
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(_zip(world.files))
    assert cli.main([str(bundle), "--keys", str(keys_path), "--tsa-cert", str(world.paths["tsa.pem"])]) == 1
    out = capsys.readouterr().out
    assert out.startswith("NOT VERIFIED") and f"malformed (key {insider.key_id})" in out


def test_the_cli_reports_an_approval_statement_signed_without_a_time_zone_as_malformed(tmp_path, capsys):
    from tests.test_approval_statement import _saved

    private, _, entry = _retired_key()
    _, document = _saved()
    statement = {**document["statement"], "approved_at": "2026-01-01T00:00:00"}
    saved = {"statement": statement, "signature": _block(private, entry["key_id"], statement)}
    path, keys_path = tmp_path / "approval.json", tmp_path / "keys.json"
    path.write_text(json.dumps(saved))
    keys_path.write_text(json.dumps({"keys": [entry]}))
    assert cli.main([str(path), "--keys", str(keys_path)]) == 1
    assert "malformed" in capsys.readouterr().out


@pytest.mark.parametrize("text", [b"20261301000000Z", b"2026010100000AZ", b"20260101000000.x1Z",
                                  b"\xff2026010100000Z", b"20260101000000"])
def test_a_malformed_timestamp_token_time_is_a_der_error(text):
    node = der.parse_one(bytes([der.GENERALIZED_TIME, len(text)]) + text)
    with pytest.raises(der.DERError):
        der.generalized_time(node)


def test_a_well_formed_timestamp_token_time_reads():
    text = b"20261126125520.5Z"
    moment = der.generalized_time(der.parse_one(bytes([der.GENERALIZED_TIME, len(text)]) + text))
    assert moment.isoformat() == "2026-11-26T12:55:20.500000+00:00"


# ---------------------------------------------------------------------------
# DSSE envelopes and a retired key (SPEC-002, spec 5.4). An envelope is checked
# against the time its producer signed it: in a bundle, the manifest's
# created_at (every envelope is signed while the bundle is made, just before
# the manifest); in a Scan attestation, the record's recorded_at; in a public
# Scan attestation, the Statement's scanned_at. Before SPEC-002 a bundle's
# envelopes were checked with no time, so a key retired after the bundle was
# made failed every one of them as malformed.
# ---------------------------------------------------------------------------


def _retired(published: dict, retired_at: str) -> dict:
    out = json.loads(json.dumps(published))
    for key in out["keys"]:
        key["status"], key["retired_at"] = "retired", retired_at
    return out


def _trusting(published: dict, tmp_path: Path) -> dict[str, keyset.TrustedKey]:
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(published))
    return keyset.load_key_set(path)


def test_a_bundle_made_before_its_key_was_retired_verifies_every_envelope(tmp_path):
    world = World("export")
    created_at = world.json("manifest.json")["created_at"]
    assert created_at < "2026-10-20T00:00:00Z"
    report = world.verify(trusted=_trusting(_retired(json.loads(world.keys_path.read_text()),
                                                     "2026-10-20T00:00:00+00:00"), tmp_path))
    assert report.failures == {}, report.failures


def test_a_bundle_envelope_is_checked_against_the_manifests_created_at(tmp_path):
    world = World("export")
    manifest = world.json("manifest.json")
    seal = world.json("seal.json")["statement"]["sealed_at"]
    # Retired after the seal and the checkpoint were signed, before the bundle was made: the manifest, the
    # assurance statement (signed with the bundle) and every envelope fail as key_retired, never as malformed.
    retired_at = "2026-10-19T02:40:24.580000+00:00"
    assert seal < retired_at.replace("+00:00", "Z") < manifest["created_at"]
    report = world.verify(trusted=_trusting(_retired(json.loads(world.keys_path.read_text()), retired_at), tmp_path))
    assert set(report.failures) == {"manifest", "attestations", "assurance"}, report.failures
    signatures = [f for f in report.failures["attestations"] if ": signature " in f]
    assert len(signatures) == len(world.files["attestations.dsse.jsonl"].decode().splitlines())
    assert all(f.endswith("signature key_retired") for f in signatures), signatures


def _well_after(moment: str) -> str:
    """A retirement time 30 days after a vector's own signing time (never a fixed date: vectors are re-signed)."""
    return (datetime.datetime.fromisoformat(moment.replace("Z", "+00:00")) + datetime.timedelta(days=30)).isoformat()


def _scan_vector(name: str) -> dict:
    return json.loads((Path(__file__).parent.parent / "conformance" / "scan" / name).read_text())["attestation"]


def test_a_scan_envelope_is_checked_against_its_records_recorded_at(tmp_path):
    from provance_verify import tsa
    from provance_verify.scan import verify_scan_attestation

    scan_set = Path(__file__).parent.parent / "conformance" / "scan"
    published = json.loads((scan_set / "provance-keys.json").read_text())
    roots = tsa.load_certificates([str(scan_set / "tsa.pem")])
    document = _scan_vector("conformance-scan_attestation.json")
    recorded_at = document["record"]["record"]["recorded_at"]

    later = verify_scan_attestation(document, trusted_keys=_trusting(_retired(published, _well_after(recorded_at)),
                                                                       tmp_path), tsa_roots=roots)
    assert later.failures == {}, later.failures
    # Retired a moment before the record: the envelope is key_retired (the record's time, not the Statement's).
    before = (datetime.datetime.fromisoformat(recorded_at.replace("Z", "+00:00")) - datetime.timedelta(milliseconds=1)).isoformat()
    assert before.replace("+00:00", "Z") < recorded_at
    report = verify_scan_attestation(document, trusted_keys=_trusting(_retired(published, before), tmp_path),
                                     tsa_roots=roots)
    assert any("key_retired" in f for f in report.failures["envelope"]), report.failures


def test_a_public_scan_envelope_is_checked_against_its_scanned_at(tmp_path):
    from provance_verify.scan import verify_scan_public_attestation

    published = json.loads((Path(__file__).parent.parent / "conformance" / "scan" / "provance-keys.json").read_text())
    document = _scan_vector("conformance-scan_public_attestation.json")
    statement = json.loads(base64.b64decode(document["envelope"]["payload"]))
    scanned_at = statement["predicate"]["scanned_at"]
    ok = verify_scan_public_attestation(
        document, trusted_keys=_trusting(_retired(published, _well_after(scanned_at)), tmp_path))
    assert "envelope" not in ok.failures, ok.failures
    refused = verify_scan_public_attestation(
        document, trusted_keys=_trusting(_retired(published, "2020-01-01T00:00:00+00:00"), tmp_path))
    assert any("key_retired" in f for f in refused.failures["envelope"]), (scanned_at, refused.failures)
