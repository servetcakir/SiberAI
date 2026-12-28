// Copies the engine and Pyodide (Python for the browser) into public/, so the
// "Analyze a file" page can run the engine without a server.
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const output = path.join(root, "public/analyzer/generated");
const pyodide = path.join(root, "node_modules/pyodide");
const PYODIDE_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"];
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

const files = await pythonFiles("engine");
const sources = await Promise.all(files.map(async (name) => [name, await readFile(path.join(root, name), "utf8")]));

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await writeFile(path.join(output, "engine.json"), JSON.stringify(Object.fromEntries(sources)));
await Promise.all(PYODIDE_FILES.map((name) => copyFile(path.join(pyodide, name), path.join(output, name))));
console.log(`Prepared ${files.length} engine files and Pyodide in ${path.relative(root, output)}`);
