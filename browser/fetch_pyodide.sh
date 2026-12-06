#!/bin/sh
# Fetch the pinned, self-hosted Pyodide runtime the in-browser verifier uses (TRUST-005, A-553, A-571),
# into an empty directory, and check every file against the hash pinned here. Nothing is executed.
# Usage: sh verify/browser/fetch_pyodide.sh <empty dir>
set -eu
VERSION=314.0.8
OUT=${1:?usage: fetch_pyodide.sh <empty dir>}
mkdir -p "$OUT"
[ -z "$(ls -A "$OUT")" ] || { echo "$OUT is not empty" >&2; exit 2; }
check() { [ "$(shasum -a 256 "$1" | cut -d' ' -f1)" = "$2" ] || { echo "hash mismatch: $1" >&2; exit 1; }; }
# Where the pins come from (read 2026-11-30; TRUST-013: 314.x builds cryptography against OpenSSL 3, linked into
# its wheel, so there is no separate OpenSSL file):
# - pyodide-core: the SHA-256 GitHub publishes for the release asset
#   (https://api.github.com/repos/pyodide/pyodide/releases/tags/314.0.8, asset pyodide-core-314.0.8.tar.bz2, "digest").
# - the wheels: the sha256 of each package in that release's pyodide-lock.json. After the core tarball is checked,
#   its own pyodide-lock.json must name the same hashes (below), so each CDN file is tied to the release.
curl -sSfL -o "$OUT/pyodide-core-$VERSION.tar.bz2" \
  "https://github.com/pyodide/pyodide/releases/download/$VERSION/pyodide-core-$VERSION.tar.bz2"
check "$OUT/pyodide-core-$VERSION.tar.bz2" ff3e5f9d9bc8e98ff30b99515535fc24d375994f47a978c61975d653e162ca37
tar -xjf "$OUT/pyodide-core-$VERSION.tar.bz2" -C "$OUT" && rm "$OUT/pyodide-core-$VERSION.tar.bz2"
LOCK="$OUT/pyodide/pyodide-lock.json"
in_lock() {
  python3 -c 'import json,sys; p=json.load(open(sys.argv[1]))["packages"]; sys.exit(0 if any(v["file_name"]==sys.argv[2] and v["sha256"]==sys.argv[3] for v in p.values()) else 1)' "$LOCK" "$1" "$2" \
    || { echo "not the release's lock entry: $1" >&2; exit 1; }
}
# cryptography and its dependencies, as pyodide-lock.json names them (the lock's own hashes).
while read -r file sha; do
  in_lock "$file" "$sha"
  curl -sSfL -o "$OUT/pyodide/$file" "https://cdn.jsdelivr.net/pyodide/v$VERSION/full/$file"
  check "$OUT/pyodide/$file" "$sha"
done <<'WHEELS'
cryptography-47.0.0-cp314-abi3-pyemscripten_2026_0_wasm32.whl 0b41491ced2cf85046559cac2502e875492cbef6d332addafa680e41be27f0ad
cffi-2.0.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl 9ae1a61096321cef7248e02293f42d000fa87b73a3e795705a2444290590459d
pycparser-3.0-py3-none-any.whl 0b4cbc12c42e25df55343342fb0da45b189181e4f360602f9721db2016fc3a4b
six-1.17.0-py2.py3-none-any.whl 228c50f73aa7addf2c2ccf2979c256802a59ab69cad8152b31b9443cc8140f42
WHEELS
echo "Pyodide $VERSION in $OUT/pyodide"
