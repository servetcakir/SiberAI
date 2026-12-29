// Checks that the engine gives the same result in browser Python as in normal Python.
// The demo snapshot was written by normal Python for the same events.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { loadPyodide } from "pyodide";
import { createAnalyzer } from "../public/analyzer/analyzer.mjs";

const read = (name) => readFile(new URL(`../${name}`, import.meta.url));
const json = async (name) => JSON.parse(await read(name));

/** Leave out times taken from the clock. */
function withoutClock(value) {
  if (Array.isArray(value)) return value.map(withoutClock);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([key]) => key !== "created_at" && key !== "updated_at")
      .map(([key, item]) => [key, withoutClock(item)]),
  );
}

const pyodide = await loadPyodide();
const analyze = createAnalyzer(
  pyodide,
  await json("public/analyzer/generated/engine.json"),
  new Uint8Array(await read("public/analyzer/generated/python_evtx.whl")),
);

test("the sample file gives the demo incidents", async () => {
  const snapshot = await json("src/lib/demo-snapshot.json");
  const progress = [];
  const { result } = analyze(new Uint8Array(await read("public/sample-sysmon.xml")), (...step) => progress.push(step));
  assert.deepEqual(result.summary, snapshot.summary);
  assert.deepEqual(withoutClock(result.incidents), withoutClock(snapshot.incidents));
  assert.deepEqual(progress.at(-1), [27, 27]);
});

test("a file without events gives a reason, and the next file still works", async () => {
  assert.deepEqual(analyze(new TextEncoder().encode("hello"), () => {}), { error: "no_events" });
  const { result } = analyze(new Uint8Array(await read("public/sample-sysmon.xml")), () => {});
  assert.equal(result.incidents.length, 2);
});

test("a Windows .evtx file gives the same incidents", async () => {
  pyodide.FS.writeFile("evtx_builder.py", String(await read("engine/tests/evtx_builder.py")));
  const bytes = pyodide.runPython(`
from evtx_builder import build_evtx
from engine.demo import SNAPSHOT_START, demo_events
build_evtx(demo_events(SNAPSHOT_START))
`).toJs();
  const { result } = analyze(bytes, () => {});
  const snapshot = await json("src/lib/demo-snapshot.json");
  assert.deepEqual(result.summary, snapshot.summary);
  assert.deepEqual(withoutClock(result.incidents), withoutClock(snapshot.incidents));
});
