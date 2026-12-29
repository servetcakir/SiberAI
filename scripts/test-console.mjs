// Checks the incident filters and the report file, using the demo incidents.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { filterIncidents, filtersFromUrl, filtersToUrl, NO_FILTERS, START_FILTERS } from "../src/lib/incident-filter.ts";
import { buildReport } from "../src/lib/report.ts";

const { incidents } = JSON.parse(await readFile(new URL("../src/lib/demo-snapshot.json", import.meta.url)));
const details = incidents.map((item) => item.detail);
const createdAt = new Date("2026-12-30T10:00:00Z");

test("incidents are found by rule, computer, severity and status", () => {
  const hosts = (filters, list = details) => filterIncidents(list, { ...NO_FILTERS, ...filters }).map((item) => item.host);
  assert.deepEqual(hosts({}), ["PC-01", "PC-03"]);
  // This rule is not the title of its incident.
  assert.deepEqual(hosts({ query: "  BACKUPS removed " }), ["PC-01"]);
  assert.deepEqual(hosts({ query: "backups pc-03" }), []);
  assert.deepEqual(hosts({ host: "pc-03" }), ["PC-03"]);
  assert.deepEqual(hosts({ severity: "critical" }), ["PC-01"]);
  const reviewed = [{ ...details[0], status: "false_alarm" }, details[1]];
  assert.deepEqual(hosts({ status: "false_alarm" }, reviewed), ["PC-01"]);
  assert.deepEqual(filterIncidents(reviewed, START_FILTERS).map((item) => item.host), ["PC-03"]);
});

test("filters survive in the address, and unknown values are ignored", () => {
  const filters = { query: "a&b=c", severity: "high", host: "PC 1", status: "closed" };
  assert.deepEqual(filtersFromUrl(new URLSearchParams(filtersToUrl(filters))), filters);
  assert.deepEqual(filtersFromUrl(new URLSearchParams(filtersToUrl(NO_FILTERS))), NO_FILTERS);
  assert.equal(filtersToUrl(START_FILTERS), "");
  assert.deepEqual(filtersFromUrl(new URLSearchParams("severity=x&status=toString")), START_FILTERS);
});

test("the report holds the whole incident", () => {
  const report = buildReport({ title: "Analysis of a.evtx", notes: ["27 events"], incidents, createdAt });
  for (const text of ["Analysis of a.evtx", "27 events", "Dec 30, 2026", "PC-01", "PC-03", "Malicious", "95/100", "Decoded command", "vssadmin delete shadows /all /quiet", "T1003.001"]) {
    assert.ok(report.includes(text), text);
  }
  assert.equal(report.match(/<article>/g).length, 2);
});

test("text from a log cannot become part of the report's page", () => {
  const attack = `"'><img src=x onerror=alert(1)></style></title><script>alert(1)</script>&lt;`;
  const poison = (value) => {
    if (typeof value === "string") return /^\d{4}-\d\d-\d\dT/.test(value) ? value : attack;
    if (Array.isArray(value)) return value.map(poison);
    if (value === null || typeof value !== "object") return value;
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, poison(item)]));
  };
  // These come from fixed lists in the engine.
  const poisoned = incidents.map(({ detail, analysis }) => ({
    detail: { ...poison(detail), status: detail.status, verdict: detail.verdict }, analysis: poison(analysis),
  }));
  const tags = (report) => new Set(report.match(/<\/?[a-z!][^\s>]*/gi));
  const options = { notes: ["note"], createdAt };
  const clean = tags(buildReport({ ...options, title: "a", incidents }));
  const report = buildReport({ ...options, title: attack, incidents: poisoned });
  assert.deepEqual([...tags(report)].filter((tag) => !clean.has(tag)), []);
  assert.ok(!report.includes(`"'>`));
  assert.ok(report.includes("&lt;script&gt;alert(1)&lt;/script&gt;&amp;lt;"));
});

test("the report loads nothing from the internet", () => {
  const report = buildReport({ title: "a", incidents, createdAt });
  assert.match(report, /Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"/);
  assert.doesNotMatch(report, /<(script|img|link|iframe)|src=|url\(|@import/i);
});
