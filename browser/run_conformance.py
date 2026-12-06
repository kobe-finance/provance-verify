"""Run every provance-verify conformance set and print each result as JSON (native or Pyodide)."""
import json, sys, time
from pathlib import Path


def main(src: str, conformance: str) -> dict:
    sys.path.insert(0, src)
    from provance_verify import keys as keyset, tsa
    from provance_verify.bundle import verify_bundle
    from provance_verify.monitor import verify_monitor_event_proof
    from provance_verify.monitor_records import verify_monitor_record_proof
    from provance_verify.rule_statements import verify_rule_statement
    from provance_verify.slsa import from_slsa, to_slsa
    from provance_verify.scan import (is_scan_public_attestation, verify_scan_attestation, verify_scan_check,
                                      verify_scan_public_attestation)
    from provance_verify.seal import verify_seal

    def res(r):
        return [r.valid, sorted(r.failures)]

    out, t0 = {}, time.perf_counter()
    for path in sorted(p for p in Path(conformance).iterdir() if p.is_dir()):
        expect = json.loads((path / "expect.json").read_text())
        kind = expect.get("kind", "bundle")
        if kind == "tsa_token":
            for name, want in expect["tokens"].items():
                roots = tsa.load_certificates([str(path / want["tsa_cert"])])
                try:
                    tsa.verify_token((path / name).read_bytes(), digest=bytes.fromhex(expect["digest"]),
                                     nonce=expect["nonce"], trusted=roots)
                    reason = "valid"
                except tsa.TokenError as e:
                    reason = e.reason
                out[f"{path.name}/{name}"] = reason
            continue
        if kind == "slsa_mapping":
            for name in expect["vectors"]:
                v = json.loads((path / name).read_text())
                out[f"{path.name}/{name}"] = to_slsa(v["generation"]) == v["slsa"] and from_slsa(v["slsa"]) == v["generation"]
            continue
        trusted = keyset.load_key_set(path / "provance-keys.json")
        if kind == "rule_statement":
            for name in expect["vectors"]:
                out[f"{path.name}/{name}"] = res(verify_rule_statement(json.loads((path / name).read_text()),
                                                                       trusted_keys=trusted))
            continue
        if kind == "scan_attestation":
            roots = tsa.load_certificates([str(path / "tsa.pem")])
            for name in expect["vectors"]:
                v = json.loads((path / name).read_text())
                if is_scan_public_attestation(v["attestation"]):
                    ar = tsa.load_certificates([str(path / v["tsa_cert"])]) if "tsa_cert" in v else ()
                    r = verify_scan_public_attestation(v["attestation"], trusted_keys=trusted, tsa_roots=ar,
                                                       **v["expected"], **v.get("options", {}))
                else:
                    r = verify_scan_attestation(v["attestation"], trusted_keys=trusted, tsa_roots=roots,
                                                require_timestamp=True, **v["expected"], **v.get("options", {}))
                out[f"{path.name}/{name}"] = res(r)
            continue
        if kind == "scan_check":
            roots = tsa.load_certificates([str(path / "tsa.pem")])
            for name in expect["vectors"]:
                v = json.loads((path / name).read_text())
                out[f"{path.name}/{name}"] = res(verify_scan_check(v["check"], trusted_keys=trusted, tsa_roots=roots,
                                                                   require_timestamp=True))
            continue
        if kind == "monitor_record_proof":
            roots = tsa.load_certificates([str(path / "tsa.pem")])
            for name in expect["vectors"]:
                r = verify_monitor_record_proof(json.loads((path / name).read_text()), trusted_keys=trusted,
                                                tsa_roots=roots, require_timestamp=True)
                out[f"{path.name}/{name}"] = res(r)
            continue
        if kind == "monitor_event_proof":
            for name in expect["vectors"]:
                v = json.loads((path / name).read_text())
                roots = tsa.load_certificates([str(path / v["tsa_cert"])]) if "tsa_cert" in v else ()
                out[f"{path.name}/{name}"] = res(verify_monitor_event_proof(v["proof"], trusted_keys=trusted,
                                                                            tsa_roots=roots, **v.get("options", {})))
            continue
        if kind == "seal":
            seal = json.loads((path / expect.get("seal", "seal.json")).read_text())
            from provance_verify.tables import ReaderMissing
            try:
                r = verify_seal(seal.get("seal", seal), [(n, (path / n).read_bytes()) for n in expect["files"]],
                                trusted_keys=trusted)
            except ReaderMissing as e:  # the CLI's input error (exit 2): an optional table reader is absent
                out[path.name] = ["reader_missing", str(e)]
                continue
        else:
            archive = path / expect["export"] if "export" in expect else None
            r = verify_bundle((path / expect.get("bundle", "bundle.zip")).read_bytes(), trusted_keys=trusted,
                              tsa_roots=tsa.load_certificates([str(path / expect.get("tsa_cert", "tsa.pem"))]),
                              export_archive=archive.read_bytes() if archive else None,
                              require_timestamp=expect.get("require_timestamp", False))
        out[path.name] = res(r)
    return {"results": out, "seconds": round(time.perf_counter() - t0, 2), "python": sys.version.split()[0],
            "platform": sys.platform}


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1], sys.argv[2]), sort_keys=True))
