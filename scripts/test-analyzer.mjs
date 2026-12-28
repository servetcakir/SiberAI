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

const analyze = createAnalyzer(await loadPyodide(), await json("public/analyzer/generated/engine.json"));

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
