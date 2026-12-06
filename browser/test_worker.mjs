// The worker's core under Node (TRUST-005): load Pyodide and the packed verifier, verify conformance files, and
// compare each result with its expect.json. Usage: node test_worker.mjs <pyodide dir> <provance_verify.zip> <conformance>
import { readFileSync } from "node:fs";
import { createVerifier } from "./worker_core.mjs";

const [, , pyodideDir, zipPath, conformance] = process.argv;
const { loadPyodide } = await import(pyodideDir + "/pyodide.mjs");
const verifier = await createVerifier({ loadPyodide, indexURL: pyodideDir + "/", packageZip: readFileSync(zipPath) });
const cases = [["export", "bundle.zip", "tsa.pem", "expect"], ["rules-tampered-statement", "bundle.zip", "tsa.pem", "expect"],
  ["monitor-report", "report.json", "tsa.pem", "vectors"], ["monitor-report", "report-changed-count.json", "tsa.pem", "vectors"]];
let failed = 0;
for (const [set, file, cert, how] of cases) {
  const dir = `${conformance}/${set}`;
  const expect = JSON.parse(readFileSync(`${dir}/expect.json`, "utf8"));
  const want = how === "expect" ? { valid: expect.valid, failed_layers: expect.failed_layers } : expect.vectors[file];
  const got = verifier.verify(readFileSync(`${dir}/${file}`), readFileSync(`${dir}/provance-keys.json`, "utf8"),
    [readFileSync(`${dir}/${cert}`, "utf8")], { require_timestamp: !!expect.require_timestamp || how === "vectors" });
  const layers = Object.entries(got.report.layers).filter(([, v]) => !v.ok).map(([k]) => k).sort();
  const ok = got.report.valid === want.valid && JSON.stringify(layers) === JSON.stringify(want.failed_layers);
  if (!ok) failed += 1;
  console.log(`${ok ? "ok" : "FAILED"} ${set}/${file}: ${got.kind} valid=${got.report.valid} failed=${layers} (${got.seconds}s)`);
}
const bad = verifier.verify(new TextEncoder().encode("not a bundle"), "{}", []);
if (!bad.error) { failed += 1; console.log("FAILED an unreadable input gave no error"); }
console.log(JSON.stringify({ version: verifier.version, loadSeconds: verifier.loadSeconds, failed }));
process.exit(failed ? 1 : 0);
