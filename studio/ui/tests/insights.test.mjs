import { test } from "node:test";
import assert from "node:assert/strict";
import { related, dailySummary } from "../src/services/insights.js";
test("signals only correlate within one subject and route", () => {
  const a = { kind: "Object access", subject: "a", route: "GET /orders/{id}" };
  const b = { ...a, kind: "Policy mismatch" };
  assert.equal(
    related([a, a, { ...b, subject: "b" }, { ...b, route: "GET /products" }])
      .length,
    0,
  );
  assert.equal(related([a, b, b])[0].length, 2);
  assert.equal(
    related([
      { ...a, subject: "" },
      { ...b, subject: "" },
    ]).length,
    0,
  );
});
test("daily summary keeps numeric peaks without exposing routes or injected fields", () => {
  const days = dailySummary([
    { day: "2026-12-12", peak: 10, routes: "private", name: "private" },
    { day: "private" },
  ]);
  assert.equal(days.length, 1);
  assert.equal(days[0].peak, 10);
  assert.ok(!JSON.stringify(days).includes("private"));
});
