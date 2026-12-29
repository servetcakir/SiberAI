// Copies the engine and Pyodide (Python for the browser) into public/, so the
// "Analyze a file" page can run the engine without a server.
import { createHash } from "node:crypto";
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const output = path.join(root, "public/analyzer/generated");
const pyodide = path.join(root, "node_modules/pyodide");
const PYODIDE_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"];
// Reads .evtx files. The same version is in requirements.txt.
const EVTX_WHEEL = {
  url: "https://files.pythonhosted.org/packages/32/12/f16a7a2f118a07649633b8f72803b932c8d9f0d24a2822cc08a1879ddf6f/python_evtx-0.8.1-py3-none-any.whl",
  sha256: "46336b854dbe0a1e75873ae30db5f583c9d2262ff1d21bdb6b1e624ecfa18ddb",
};
// These need other packages or a database file, and file analysis does not use them.
const NOT_NEEDED = new Set(["tests", "api", "ml", "__pycache__"]);

async function pythonFiles(folder) {
  const entries = await readdir(path.join(root, folder), { withFileTypes: true });
  const found = await Promise.all(entries.map((entry) => {
    const name = `${folder}/${entry.name}`;
    if (entry.isDirectory()) return NOT_NEEDED.has(entry.name) ? [] : pythonFiles(name);
    return entry.name.endsWith(".py") ? [name] : [];
  }));
  return found.flat().sort();
}

const isExpected = (data) => createHash("sha256").update(data).digest("hex") === EVTX_WHEEL.sha256;

/** Download the wheel once, and check that it is the expected file. */
async function evtxWheel() {
  const cache = path.join(root, "node_modules/.cache/siberai");
  const cached = path.join(cache, "python_evtx.whl");
  const saved = await readFile(cached).catch(() => null);
  if (saved && isExpected(saved)) return saved;
  const response = await fetch(EVTX_WHEEL.url);
  if (!response.ok) throw new Error(`python-evtx returned ${response.status}`);
  const wheel = Buffer.from(await response.arrayBuffer());
  if (!isExpected(wheel)) throw new Error("python-evtx is not the expected file");
  await mkdir(cache, { recursive: true });
  await writeFile(cached, wheel);
  return wheel;
}

const files = await pythonFiles("engine");
const wheel = await evtxWheel();
const sources = await Promise.all(files.map(async (name) => [name, await readFile(path.join(root, name), "utf8")]));

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await writeFile(path.join(output, "engine.json"), JSON.stringify(Object.fromEntries(sources)));
await writeFile(path.join(output, "python_evtx.whl"), wheel);
await Promise.all(PYODIDE_FILES.map((name) => copyFile(path.join(pyodide, name), path.join(output, name))));
console.log(`Prepared ${files.length} engine files and Pyodide in ${path.relative(root, output)}`);
