# provance-verify in the browser (Pyodide)

The Trust centre runs the unchanged `provance_verify` package in the visitor's browser on Pyodide
(CPython compiled to WebAssembly), so the browser result is the reference result (A-553, A-571, TRUST-005).

- `fetch_pyodide.sh <empty dir>`: downloads the pinned Pyodide 314.0.8 core runtime (Python 3.14) and the `cryptography`
  wheels it needs, and checks each file against the SHA-256 pinned in the script (the wheels' hashes are
  the ones in Pyodide's own `pyodide-lock.json`). Nothing is fetched from a CDN at run time: the trust host
  serves these files itself.
- `run_conformance.py <src> <conformance dir>`: runs every conformance set and prints the results as JSON.
  The same script runs natively and inside Pyodide.
- `run_pyodide.mjs <pyodide dir> <src> <conformance dir> <this dir>`: loads Pyodide under Node, mounts the
  verifier and the sets read-only, and runs the script.
- `compare.py native.json pyodide.json`: the two runs must agree on every set.
- `worker.js` (a Web Worker) and `worker_core.mjs`: what the trust page runs when a visitor clicks Verify. Send
  `{type: "init", pyodideURL, packageURL}`, then `{type: "verify", file, keySet, tsaPems, options}`; the answer is
  `{kind, report, seconds}` (the report as `provance-verify --json` prints it) or `{error}`. It calls
  `provance_verify.dispatch.verify_for_browser`, which chooses the file's kind exactly as the CLI does
  (`tests/test_dispatch.py` checks the same result for every conformance set). Pyodide and the package are served by
  the trust host; nothing else is fetched.
- `build_package.sh <out dir>`: `provance_verify.zip`, the committed package the worker unpacks, and its SHA-256.
- `test_worker.mjs <pyodide dir> <provance_verify.zip> <conformance dir>`: the worker's core under Node, on a bundle,
  a failing bundle and two Monitor proofs, against their expect.json.

CI (`verify-browser` in `.github/workflows/ci.yml`) fetches the pinned Pyodide, runs the native and Pyodide
comparison and the worker test on every change.

```bash
sh verify/browser/fetch_pyodide.sh /tmp/pyodide
python verify/browser/run_conformance.py verify verify/conformance > native.json
node verify/browser/run_pyodide.mjs /tmp/pyodide/pyodide verify verify/conformance verify/browser > pyodide.json
python verify/browser/compare.py native.json pyodide.json
```

Measured 2026-11-30 with Pyodide 314.0.8 (Node 22, Apple silicon): 82 results, 79 identical, including every
bundle, Scan attestation (the anchored ones to the timestamp), Scan check proof, Monitor event, hour, incident and
report proof and TSA token set. The other 3 are standalone table seals (`--seal`), which read rows with the optional
`openpyxl` or `pyarrow`, not in the browser build, so it reports the reader as missing, as the CLI does without the
extra. Load 0.97 s (the worker with the packed verifier 1.2 s); the whole suite 0.4 s.

Licences: Pyodide MPL-2.0; cryptography Apache-2.0 or BSD; cffi MIT; pycparser BSD; six MIT. Pyodide 314.0.8
builds cryptography 47.0.0 with OpenSSL 3.6.2 linked into its wheel (checked in the runtime:
`backend.openssl_version_text()`), a supported OpenSSL (TRUST-013). Pyodide 0.27.7, used before, linked OpenSSL
1.1.1w, past upstream end of life.
