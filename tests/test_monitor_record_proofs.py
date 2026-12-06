"""provance-verify against real Monitor window, incident and report proofs (MON-012, WP-M9).

conformance/monitor-window, monitor-incident and monitor-report are written by provance-api's
tests/monitor/test_monitor_record_proofs.py with PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>: an empty hour's seal
(tree size 0) and an hour of 3 events, and a copy whose seal claims 1 event in the empty hour; an incident
opened, triaged, reported and closed, and a copy whose triage names another classification; a post-market
report, and a copy whose content counts another number of sealed hours. Each set's expect.json names the
layers that fail. Further tampering is done here.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from provance_verify import cli, tsa
from provance_verify import keys as keyset
from provance_verify.bundle import BundleError
from provance_verify.jcs import canonicalize
from provance_verify.monitor_records import verify_monitor_record_proof

CONFORMANCE = Path(__file__).parent.parent / "conformance"


def _load(name: str) -> dict:
    set_name = {"window": "monitor-window", "incident": "monitor-incident", "report": "monitor-report"}[
        name.split("-")[0].split(".")[0]]
    return copy.deepcopy(json.loads((CONFORMANCE / set_name / name).read_text()))


def _verify(document: dict, *, set_name: str = "monitor-window", roots=None):
    path = CONFORMANCE / set_name
    return verify_monitor_record_proof(document, trusted_keys=keyset.load_key_set(path / "provance-keys.json"),
                                       tsa_roots=tsa.load_certificates([str(path / "tsa.pem")]) if roots is None
                                       else roots, require_timestamp=True)


def _failed(report) -> list[str]:
    return sorted(report.failures)


def _rehash(line: dict) -> None:
    line["record_hash"] = hashlib.sha256(canonicalize(line["record"])).hexdigest()


def test_an_empty_hour_is_proved_and_differs_from_no_seal():
    document = _load("window-empty.json")
    assert document["seal"]["tree_size"] == 0 and document["seal"]["merkle_root"] == hashlib.sha256(b"").hexdigest()
    report = _verify(document)
    assert report.valid and "(an hour with no events)" in report.summary[0], report.failures
    # A seal statement of size 0 with any other root is refused, even signed (the empty tree has one root).
    other = copy.deepcopy(document)
    other["seal"]["statement"]["merkle_root"] = "0" * 64
    other["seal"]["merkle_root"] = "0" * 64
    assert "seal" in _failed(_verify(other))


def test_a_window_seal_must_be_this_systems_hour_and_its_record_must_name_it():
    moved = _load("window-events.json")
    moved["window_start"] = "2026-01-01T00:00:00+00:00"
    assert _failed(_verify(moved)) == ["seal"]
    rewritten = _load("window-events.json")
    rewritten["record"]["record"]["subject"]["version"] = 4
    _rehash(rewritten["record"])
    assert _failed(_verify(rewritten)) == ["chain", "record"]  # not the leaf the checkpoint pinned, nor this seal


def test_an_incident_follows_its_workflow_from_open():
    document = _load("incident.json")
    assert _verify(document, set_name="monitor-incident").valid
    reordered = copy.deepcopy(document)
    reordered["actions"] = [reordered["actions"][0], reordered["actions"][2], reordered["actions"][1],
                            reordered["actions"][3]]
    assert "incident" in _failed(_verify(reordered, set_name="monitor-incident"))
    dropped = copy.deepcopy(document)
    del dropped["actions"][0]
    assert "incident" in _failed(_verify(dropped, set_name="monitor-incident"))
    other = copy.deepcopy(document)
    other["incident_id"] = "00000000-0000-4000-8000-000000000001"
    assert "incident" in _failed(_verify(other, set_name="monitor-incident"))


def test_a_report_must_be_this_systems_period_and_its_record_must_name_it():
    document = _load("report.json")
    assert _verify(document, set_name="monitor-report").valid
    other = copy.deepcopy(document)
    other["period"] = "1999-01"
    assert "report" in _failed(_verify(other, set_name="monitor-report"))
    stale = _load("report.json")
    assert "timestamp" in _failed(_verify(stale, set_name="monitor-report", roots=[]))


@pytest.mark.parametrize("document", [{"format": "provance-monitor-window-proof", "format_version": 2},
                                      {"format": "provance-monitor-incident-proof"}])
def test_an_unknown_format_version_is_refused(document):
    with pytest.raises(BundleError):
        _verify(document)


def test_the_cli_verifies_each_kind(tmp_path, capsys):
    for set_name, name in (("monitor-window", "window-events.json"), ("monitor-incident", "incident.json"),
                           ("monitor-report", "report.json")):
        path = CONFORMANCE / set_name
        args = [str(path / name), "--keys", str(path / "provance-keys.json"), "--tsa-cert", str(path / "tsa.pem"),
                "--require-timestamp"]
        assert cli.main(args) == 0, name
        assert capsys.readouterr().out.startswith("VERIFIED")
        assert cli.main(args + ["--commit", "a" * 40]) == 2
    path = CONFORMANCE / "monitor-incident"
    assert cli.main([str(path / "incident-changed-triage.json"), "--keys", str(path / "provance-keys.json"),
                     "--tsa-cert", str(path / "tsa.pem")]) == 1
