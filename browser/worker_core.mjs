// provance-verify in the browser (TRUST-005, A-553 §4.5): load the self-hosted Pyodide, its cryptography wheel and
// the verifier package (a zip of provance_verify, made by build_package.sh), then verify files with the same code
// the CLI runs (provance_verify.dispatch). Shared by worker.js (a Web Worker) and test_worker.mjs (Node).
export async function createVerifier({ loadPyodide, indexURL, packageZip }) {
  const t0 = performance.now();
  const py = await loadPyodide({ indexURL });
  await py.loadPackage("cryptography", { messageCallback: () => {} });
  const site = py.runPython("import sysconfig; sysconfig.get_paths()['purelib']");
  py.unpackArchive(_bytes(packageZip), "zip", { extractDir: site });
  const version = py.runPython("import provance_verify; provance_verify.__version__");
  const loadSeconds = Math.round(performance.now() - t0) / 1000;
  return {
    version,
    loadSeconds,
    // file: ArrayBuffer or Uint8Array; keySet: the key set's JSON text; tsaPems: PEM texts; options: require_timestamp,
    // repository, commit, allow_self_reported. Returns {kind, report, seconds} or {error}.
    verify(file, keySet, tsaPems = [], options = {}) {
      const t = performance.now();
      py.globals.set("_file", _bytes(file));
      py.globals.set("_keys", keySet);
      py.globals.set("_tsa", tsaPems);
      py.globals.set("_options", JSON.stringify(options));
      const out = py.runPython(`
import json
from provance_verify.dispatch import verify_for_browser
json.dumps(verify_for_browser(bytes(_file.to_py()), _keys, list(_tsa.to_py()), json.loads(_options)))`);
      for (const name of ["_file", "_keys", "_tsa", "_options"]) py.globals.delete(name);
      return { ...JSON.parse(out), seconds: Math.round(performance.now() - t) / 1000 };
    },
  };
}

// An ArrayBuffer, a typed array or a Node Buffer as a plain Uint8Array (Pyodide takes no Buffer).
function _bytes(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  return new Uint8Array(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength));
}
