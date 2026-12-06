"""provance-verify on a matrix approval statement saved on its own (SDK-018).

conformance/matrix-approval-statement is written by provance-api's
tests/engine/test_rule_approvals.py with PROVANCE_WRITE_BUNDLE_FIXTURES (SDK-021):
the answer of POST .../rule-score/{id}/approve saved exactly as the Rules page
saves it (provance-web components/rules/MatrixReview.tsx signedStatementFile:
id, project_id, score_id, statement, statement_sha256, signature, key_id,
ledger_record_id, approved_by, approved_at) as ``matrix-approval-<score>.json``,
and the project's evidence bundle, which records the same approval.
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

from provance_verify import cli
from provance_verify import keys as keyset
from provance_verify.approval import NOT_PROVEN, is_approval_statement, verify_approval_statement
from provance_verify.jcs import canonicalize
from tests.test_verify import FIXTURES, World

SET = FIXTURES / "matrix-approval-statement"


def _saved() -> tuple[Path, dict]:
    (path,) = SET.glob("matrix-approval-*.json")
    return path, json.loads(path.read_text())


def _trusted():
    return keyset.load_key_set(SET / "provance-keys.json")


def _write(tmp_path: Path, document: dict, name: str = "approval.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document))
    return path


def _sha(value) -> str:
    return hashlib.sha256(canonicalize(value)).hexdigest()


class _Signer:
    """A key the person's key set holds (as current, or retired at ``retired_at``)."""

    def __init__(self, retired_at: str | None = None) -> None:
        self.private = Ed25519PrivateKey.generate()
        raw = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = keyset.key_id_for(raw)
        self.entry = {"key_id": self.key_id, "public_key": base64.b64encode(raw).decode(),
                      "status": "retired" if retired_at else "current", "retired_at": retired_at}

    def sign(self, statement: dict) -> dict:
        return {"algorithm": "Ed25519", "key_id": self.key_id, "canonicalization": "RFC 8785 (JCS)",
                "value": base64.b64encode(self.private.sign(canonicalize(statement))).decode()}

    def resign(self, document: dict) -> dict:
        document = copy.deepcopy(document)
        document["signature"] = self.sign(document["statement"])
        document["key_id"] = self.key_id
        document["statement_sha256"] = _sha(document["statement"])
        return document

    def key_set(self, tmp_path: Path) -> Path:
        path = tmp_path / "keys.json"
        path.write_text(json.dumps({"keys": [self.entry]}))
        return path


def test_the_saved_statement_verifies_offline_and_says_what_it_does_not_prove(capsys):
    path, document = _saved()
    assert is_approval_statement(document)
    assert set(document) == {"id", "project_id", "score_id", "statement", "statement_sha256", "signature", "key_id",
                             "ledger_record_id", "approved_by", "approved_at"}
    report = verify_approval_statement(document, trusted_keys=_trusted())
    assert report.valid, report.failures
    assert report.checked == ["signature", "statement", "file"]
    assert NOT_PROVEN in report.summary
    assert cli.main([str(path), "--keys", str(SET / "provance-keys.json")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED") and "NOT proven by this file alone" in out
    assert f"signed by key {document['key_id']}" in out


def test_the_saved_statement_is_the_one_its_bundle_records():
    _, document = _saved()
    world = World("matrix-approval-statement")
    assert world.verify(require_timestamp=True).valid
    (record,) = [r for r in world.records() if r["record"]["record_type"] == "matrix_approval"]
    assert record["record_id"] == document["ledger_record_id"]
    assert record["record"]["outcome"]["statement"] == document["statement"]
    assert record["record"]["subject"]["sha256"] == document["statement_sha256"] == _sha(document["statement"])


def test_the_cli_answers_json_for_a_saved_statement(capsys):
    path, _ = _saved()
    assert cli.main([str(path), "--keys", str(SET / "provance-keys.json"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True and set(out["layers"]) == {"signature", "statement", "file"}
    assert any(line.startswith("NOT proven by this file alone") for line in out["summary"])


def test_a_changed_statement_fails_its_signature(tmp_path):
    path, document = _saved()
    changed = copy.deepcopy(document)
    changed["statement"]["gaps"]["high"] = 0
    report = verify_approval_statement(changed, trusted_keys=_trusted())
    assert "signature" in report.failures and any("bad_signature" in f for f in report.failures["signature"])
    assert "file" in report.failures  # statement_sha256 no longer matches
    assert NOT_PROVEN not in report.summary
    assert cli.main([str(_write(tmp_path, changed)), "--keys", str(SET / "provance-keys.json")]) == 1


def test_a_key_outside_your_key_set_is_unknown(tmp_path):
    _, document = _saved()
    forged = _Signer().resign(document)
    report = verify_approval_statement(forged, trusted_keys=_trusted())
    assert any("unknown_key" in f for f in report.failures["signature"])


def test_a_key_retired_before_the_approval_fails_and_one_retired_after_verifies(tmp_path):
    _, document = _saved()
    approved_at = document["statement"]["approved_at"]
    before = _Signer(retired_at="2020-01-01T00:00:00+00:00")
    report = verify_approval_statement(before.resign(document),
                                       trusted_keys=keyset.load_key_set(before.key_set(tmp_path)))
    assert any("key_retired" in f for f in report.failures["signature"])
    after = _Signer(retired_at="2999-01-01T00:00:00Z")
    report = verify_approval_statement(after.resign(document),
                                       trusted_keys=keyset.load_key_set(after.key_set(tmp_path)))
    assert report.valid, (approved_at, report.failures)


@pytest.mark.parametrize(("member", "value"), [
    ("id", "00000000-0000-0000-0000-000000000000"),
    ("score_id", "00000000-0000-0000-0000-000000000000"),
    ("project_id", "00000000-0000-0000-0000-000000000000"),
    ("approved_at", "2020-01-01T00:00:00Z"),
    ("approved_by", None),
    ("key_id", "0000000000000000"),
    ("statement_sha256", "0" * 64),
])
def test_an_unsigned_member_that_disagrees_with_the_statement_fails(member, value):
    _, document = _saved()
    changed = {**document, member: value}
    report = verify_approval_statement(changed, trusted_keys=_trusted())
    assert set(report.failures) == {"file"} and member in report.failures["file"][0]


def test_only_the_statement_and_its_signature_are_needed():
    _, document = _saved()
    report = verify_approval_statement({"statement": document["statement"], "signature": document["signature"]},
                                       trusted_keys=_trusted())
    assert report.valid, report.failures


def test_a_statement_signing_an_unconfirmed_carried_high_gap_fails(tmp_path):
    _, document = _saved()
    signer = _Signer()
    statement = copy.deepcopy(document["statement"])
    statement["gap_decisions"][0]["source"] = "carried"
    assert statement["gap_decisions"][0]["severity"] == "high"
    carried = signer.resign({**document, "statement": statement})
    report = verify_approval_statement(carried, trusted_keys=keyset.load_key_set(signer.key_set(tmp_path)))
    assert set(report.failures) == {"statement"}
    assert "not confirmed by a person" in report.failures["statement"][0]
    statement["gap_decisions"][0]["source"] = "confirmed"
    confirmed = signer.resign({**document, "statement": statement})
    assert verify_approval_statement(confirmed, trusted_keys=keyset.load_key_set(signer.key_set(tmp_path))).valid


def test_a_saved_statement_refuses_the_options_it_cannot_use(tmp_path, capsys):
    path, _ = _saved()
    keys = str(SET / "provance-keys.json")
    for extra in (["--export", str(path)], ["--repository", "a/b"], ["--allow-self-reported"],
                  ["--require-timestamp"]):
        assert cli.main([str(path), "--keys", keys, *extra]) == 2
    assert "not for a matrix approval statement" in capsys.readouterr().err
    assert cli.main([str(path), "--keys", keys, "--tsa-cert", str(SET / "tsa.pem")]) == 0
    assert "--tsa-cert was not used" in capsys.readouterr().out


def test_other_json_is_not_taken_for_an_approval_statement(tmp_path):
    _, document = _saved()
    assert not is_approval_statement({"statement": {"type": "something else"}, "signature": {}})
    assert not is_approval_statement({"statement": document["statement"]})  # no signature
    assert not is_approval_statement([document])
    # Not a bundle, not an attestation, not a statement: the input cannot be read.
    assert cli.main([str(_write(tmp_path, {"statement": {}})), "--keys", str(SET / "provance-keys.json")]) == 2
