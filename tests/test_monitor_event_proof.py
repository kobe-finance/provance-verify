"""provance-verify against Monitor event proofs made by provance-api's tests (MON-006, WP-M9).

conformance/monitor/ is written by provance-api's tests/monitor/test_monitor_proof_vectors.py with
PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from provance_verify import cli
from provance_verify import keys as keyset
from provance_verify import tsa
from provance_verify.bundle import BundleError
from provance_verify.monitor import ANCHORED_LAYERS, LAYERS, is_monitor_event_proof, verify_monitor_event_proof

SET = Path(__file__).parent.parent / "conformance" / "monitor"
KEYS = SET / "provance-keys.json"
VECTORS = sorted(SET.glob("conformance-monitor_event_proof*.json"))


def _proof(name: str = "conformance-monitor_event_proof.json") -> dict:
    return json.loads((SET / name).read_text())["proof"]


TSA = SET / "tsa.pem"
OLD = "conformance-monitor_event_proof-before_format.json"


def _verify(document: dict, **options):
    return verify_monitor_event_proof(document, trusted_keys=keyset.load_key_set(KEYS),
                                      tsa_roots=tsa.load_certificates([str(TSA)]), **options)


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_each_vector_gives_its_expected_result(path):
    vector = json.loads(path.read_text())
    report = _verify(vector["proof"], **vector.get("options", {}))
    assert (report.valid, sorted(report.failures)) == (vector["expect"]["valid"], vector["expect"]["failed_layers"])
    assert report.checked == list(ANCHORED_LAYERS if "format" in vector["proof"] else LAYERS)


def test_a_proof_with_its_checkpoint_verifies_to_the_timestamp_and_an_older_one_says_what_it_lacks():
    report = _verify(_proof(), require_timestamp=True)
    assert report.valid and any(line.startswith("Monitor event ") for line in report.summary)
    assert not any("not in this proof" in w for w in report.warnings)
    no_tsa = verify_monitor_event_proof(_proof(), trusted_keys=keyset.load_key_set(KEYS), require_timestamp=True)
    assert "timestamp" in no_tsa.failures
    older = _verify(_proof(OLD))
    assert older.valid and older.checked == list(LAYERS)
    assert any("RFC 3161 time are not in this proof" in w for w in older.warnings)
    with pytest.raises(BundleError):
        _verify({**_proof(), "format_version": 2})


def test_another_events_leaf_or_a_swapped_system_fails():
    other = copy.deepcopy(_proof())
    other["proof"]["leaf"] = "0" * 64
    assert "inclusion" in _verify(other).failures
    moved = copy.deepcopy(_proof())
    moved["window"]["system_id"] = "00000000-0000-4000-8000-000000000000"
    assert sorted(_verify(moved).failures) == ["event"]  # the seal is checked against the event's own system


def test_only_a_monitor_window_proof_is_read():
    assert is_monitor_event_proof(_proof())
    with pytest.raises(BundleError):
        _verify({**_proof(), "seal": {**_proof()["seal"], "scope": "batch"}})


def test_the_cli_verifies_an_event_proof(tmp_path, capsys):
    path = tmp_path / "proof.json"
    path.write_text(json.dumps(_proof()))
    assert cli.main([str(path), "--keys", str(KEYS), "--tsa-cert", str(TSA), "--require-timestamp"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "[ok] inclusion" in out and "[ok] seal" in out and "[ok] timestamp" in out
    path.write_text(json.dumps(_proof(OLD)))
    assert cli.main([str(path), "--keys", str(KEYS), "--require-timestamp"]) == 2
    path.write_text(json.dumps(_proof("conformance-monitor_event_proof-forged_path.json")))
    assert cli.main([str(path), "--keys", str(KEYS)]) == 1
