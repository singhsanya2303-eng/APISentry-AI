import { test } from "node:test";
import assert from "node:assert/strict";
import { health } from "../src/services/health.js";
const current = { count: 10, end: 9999 };
const state = (d) => health({ current, ...d }, 10000).map((x) => x.state);
test("traffic distinguishes missing, empty, stale, current and failed scans", () => {
  assert.equal(state({ current: null })[0], "Waiting");
  assert.equal(state({ current: { ...current, count: 0 } })[0], "Empty");
  assert.equal(state({ current: { ...current, end: 1 } })[0], "Stale");
  assert.equal(state({})[0], "Current");
  assert.equal(state({ problem: "private" })[0], "Failed");
});
test("gaps, errors and configuration are distinct", () => {
  assert.deepEqual(
    state({
      current: { ...current, truncated: true, missing: 1 },
      models_enabled: true,
    }),
    ["Current", "Partial", "Partial", "Configured"],
  );
  assert.ok(
    state({
      models_enabled: true,
      models: [{ at: 9998, summary: "Unavailable" }],
    }).includes("Failed"),
  );
  assert.equal(state({ mode: "Simulation" })[0], "Demo");
  assert.ok(
    state({ delivery: [{ state: "failed", count: 2 }] }).includes("Failed"),
  );
});

test("SDK reports backlog, stale events, missing decisions and failed bindings", () => {
  for (const status of ["Missing", "Mismatch", "Retrying", "Backlog"]) {
    assert.equal(state({capture: {state: status}})[0], status);
  }
  assert.equal(state({capture: {state: "Connected", latest: 10}})[0], "No recent event");
  assert.deepEqual(state({capture: {state: "Connected", latest: 9998}}).slice(0,2), ["Connected", "Partial"]);
});

test("backlog, missed windows and uncertain mail cannot appear as full coverage", () => {
  const states = state({
    capture: {state:"Backlog", pending: 32, lost: 1},
    delivery: [{state:"uncertain",count:1}],
    interruptions: {count:1,longest:1200,uncovered:300},
  });
  for (const status of ["Backlog","Loss recorded","Partial","Uncertain"])
    assert.ok(states.includes(status));
  assert.ok(!states.includes("Scanned"));
});
