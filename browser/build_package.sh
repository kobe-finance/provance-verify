#!/usr/bin/env sh
# Pack the verifier for the browser worker: <out dir>/provance_verify.zip (the provance_verify package, as committed)
# and its SHA-256, which the trust host serves beside Pyodide (TRUST-005).
set -eu
OUT="${1:?usage: build_package.sh <out dir>}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT"
rm -f "$OUT/provance_verify.zip"
(cd "$HERE" && git ls-files -z provance_verify | xargs -0 zip -q -X "$OUT/provance_verify.zip")
shasum -a 256 "$OUT/provance_verify.zip"
