// Runs the engine away from the page, so the page stays responsive.
// The file is read here and is never sent anywhere.
import { createAnalyzer } from "./analyzer.mjs";

let analyzer;

async function loadAnalyzer() {
  const load = async (name) => {
    const response = await fetch(new URL(`./generated/${name}`, import.meta.url));
    if (!response.ok) throw new Error(`${name} returned ${response.status}`);
    return response;
  };
  const [pyodide, sources, evtxWheel] = await Promise.all([
    import("./generated/pyodide.mjs").then(({ loadPyodide }) =>
      loadPyodide({ indexURL: new URL("./generated/", import.meta.url).href })),
    load("engine.json").then((response) => response.json()),
    load("python_evtx.whl").then((response) => response.arrayBuffer()),
  ]);
  return createAnalyzer(pyodide, sources, new Uint8Array(evtxWheel));
}

self.onmessage = async ({ data: file }) => {
  let analyze;
  try {
    analyzer ??= loadAnalyzer();
    analyze = await analyzer;
  } catch (error) {
    analyzer = undefined;
    console.error(error);
    self.postMessage({ error: "engine_not_loaded" });
    return;
  }
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    self.postMessage(analyze(bytes, (done, total) => self.postMessage({ progress: { done, total } })));
  } catch (error) {
    console.error(error);
    self.postMessage({ error: "failed" });
  }
};
