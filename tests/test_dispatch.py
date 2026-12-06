"""provance_verify.dispatch chooses and verifies each file as the CLI does (TRUST-005, the browser's entry point)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from provance_verify import cli, dispatch
from provance_verify import keys as keyset
from provance_verify import tsa

CONFORMANCE = Path(__file__).parent.parent / "conformance"


def _cases():
    """(set, file, tsa) for every single-file input of the conformance sets the CLI verifies on its own."""
    for path in sorted(p for p in CONFORMANCE.iterdir() if p.is_dir()):
        expect = json.loads((path / "expect.json").read_text())
        kind = expect.get("kind", "bundle")
        if kind == "bundle" and "export" not in expect:
            yield path, expect.get("bundle", "bundle.zip"), expect.get("tsa_cert", "tsa.pem"), None
        elif kind in ("monitor_record_proof",):
            for name in expect["vectors"]:
                yield path, name, "tsa.pem", None


@pytest.mark.parametrize("path, name, cert, wrapped", list(_cases()), ids=lambda v: getattr(v, "name", str(v)))
def test_dispatch_gives_the_cli_result(path, name, cert, wrapped, capsys):
    args = [str(path / name), "--keys", str(path / "provance-keys.json")]
    if (path / cert).exists():
        args += ["--tsa-cert", str(path / cert)]
    status = cli.main(args + ["--json"])
    shown = json.loads(capsys.readouterr().out)
    content = (path / name).read_bytes()
    _, report = dispatch.verify_file(content, trusted_keys=keyset.load_key_set(path / "provance-keys.json"),
                                     tsa_roots=tsa.load_certificates([str(path / cert)]) if (path / cert).exists()
                                     else ())
    assert (status == 0) is report.valid and shown["layers"] == report.as_dict()["layers"]


def test_the_browser_call_takes_text_inputs_and_reports_unreadable_ones():
    path = CONFORMANCE / "monitor-report"
    out = dispatch.verify_for_browser((path / "report.json").read_bytes(), (path / "provance-keys.json").read_text(),
                                      [(path / "tsa.pem").read_text()], {"require_timestamp": True})
    assert out["kind"] == "monitor_record_proof" and out["report"]["valid"] is True
    assert "error" in dispatch.verify_for_browser(b"not a bundle", (path / "provance-keys.json").read_text(), [])
    assert "error" in dispatch.verify_for_browser((path / "report.json").read_bytes(), "{}", [])
