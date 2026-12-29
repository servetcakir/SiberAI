// Loads the SiberAI engine into Python running in the browser. The tests use the same code in Node.

const SETUP = `
import json
from engine.file_analysis import analyze_file
from engine.ingestion.event_file import EventFileError

def run(data, on_progress):
    try:
        return json.dumps({"result": analyze_file(data.to_bytes(), on_progress)})
    except EventFileError as error:
        return json.dumps({"error": error.code})

run
`;

/**
 * @param pyodide a loaded Pyodide instance
 * @param {Record<string, string>} sources engine files by path
 * @param {Uint8Array} evtxWheel the python-evtx package
 * @returns {(data: Uint8Array, onProgress: (done: number, total: number) => void) => object}
 */
export function createAnalyzer(pyodide, sources, evtxWheel) {
  pyodide.unpackArchive(evtxWheel, "wheel");
  // python-evtx uses this package only to print bytes, which the engine never does.
  pyodide.FS.writeFile("hexdump.py", "");
  for (const [name, source] of Object.entries(sources)) {
    pyodide.FS.mkdirTree(name.slice(0, name.lastIndexOf("/")));
    pyodide.FS.writeFile(name, source);
  }
  const run = pyodide.runPython(SETUP);
  return (data, onProgress) => JSON.parse(run(data, onProgress));
}
