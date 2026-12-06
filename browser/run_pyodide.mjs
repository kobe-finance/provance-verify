// Load the self-hosted Pyodide, install cryptography from the local wheels, mount the verifier and the
// conformance sets read-only through NODEFS, and run the same harness as the native run.
const [, , pyodideDir, src, conformance, harness] = process.argv;
const { loadPyodide } = await import(pyodideDir + "/pyodide.mjs");
const t0 = performance.now();
const py = await loadPyodide({ indexURL: pyodideDir + "/" });
await py.loadPackage("cryptography", { messageCallback: () => {} });
const loaded = performance.now();
for (const [dir, at] of [[src, "/verify"], [conformance, "/conformance"], [harness, "/harness"]]) {
  py.FS.mkdirTree(at);
  py.FS.mount(py.FS.filesystems.NODEFS, { root: dir }, at);
}
const out = py.runPython(`
import sys; sys.path.insert(0, "/harness")
import json, run_conformance
json.dumps(run_conformance.main("/verify", "/conformance"), sort_keys=True)`);
const r = JSON.parse(out);
r.load_seconds = Math.round(loaded - t0) / 1000;
console.log(JSON.stringify(r));
