"""Compare the native and Pyodide conformance runs (run_conformance.py output); exit 1 on any difference
other than the table-seal sets, which need the optional Excel and Parquet readers (TRUST-005)."""
import json
import sys

# Standalone table seals (--seal) read rows with openpyxl or pyarrow: not in the browser build (yet).
NEEDS_TABLE_READERS = {"convert-xlsx", "dispatch-tables", "dispatch-tables-jsonl-line"}

native, pyodide = (json.load(open(p))["results"] for p in sys.argv[1:3])
differ = sorted(k for k in native.keys() | pyodide.keys() if native.get(k) != pyodide.get(k))
unexpected = [k for k in differ if not (k in NEEDS_TABLE_READERS and pyodide.get(k, [None])[0] == "reader_missing")]
print(f"{len(native)} results, {len(native) - len(differ)} identical, {len(differ) - len(unexpected)} need table "
      f"readers, {len(unexpected)} unexpected")
for k in unexpected:
    print(f"  {k}: native {native.get(k)} | pyodide {pyodide.get(k)}")
sys.exit(1 if unexpected else 0)
