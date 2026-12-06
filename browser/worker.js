// The Web Worker the trust page starts when a visitor clicks Verify (TRUST-005). Messages:
//   {id, type: "init", pyodideURL, packageURL}  -> {id, ready: true, version, loadSeconds}
//   {id, type: "verify", file, keySet, tsaPems, options} -> {id, kind, report, seconds} | {id, error}
// pyodideURL and packageURL are on the trust host itself (no CDN; plan §4.5); nothing else is fetched.
import { createVerifier } from "./worker_core.mjs";

let verifier = null;

self.onmessage = async (event) => {
  const message = event.data || {};
  try {
    if (message.type === "init") {
      const { loadPyodide } = await import(message.pyodideURL + "pyodide.mjs");
      const zip = await (await fetch(message.packageURL)).arrayBuffer();
      verifier = await createVerifier({ loadPyodide, indexURL: message.pyodideURL, packageZip: zip });
      self.postMessage({ id: message.id, ready: true, version: verifier.version, loadSeconds: verifier.loadSeconds });
    } else if (message.type === "verify") {
      if (!verifier) throw new Error("the verifier is not loaded: send init first");
      self.postMessage({ id: message.id, ...verifier.verify(message.file, message.keySet, message.tsaPems,
                                                           message.options) });
    } else {
      throw new Error(`unknown message type ${message.type}`);
    }
  } catch (error) {
    self.postMessage({ id: message.id, error: String(error && error.message ? error.message : error) });
  }
};
