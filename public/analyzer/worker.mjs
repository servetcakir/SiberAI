// Runs the engine away from the page, so the page stays responsive.
// The file is read here and is never sent anywhere.
import { createAnalyzer } from "./analyzer.mjs";

let analyzer;

async function loadAnalyzer() {
  const [{ loadPyodide }, response] = await Promise.all([
    import("./generated/pyodide.mjs"),
    fetch(new URL("./generated/engine.json", import.meta.url)),
  ]);
  if (!response.ok) throw new Error(`The engine files returned ${response.status}`);
  const [pyodide, sources] = await Promise.all([
    loadPyodide({ indexURL: new URL("./generated/", import.meta.url).href }),
    response.json(),
  ]);
  return createAnalyzer(pyodide, sources);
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
