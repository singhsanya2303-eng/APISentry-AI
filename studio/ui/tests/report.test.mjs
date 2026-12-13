import { test } from "node:test";
import assert from "node:assert/strict";
import { report } from "../src/services/report.js";
const marker = "private-example";
const scan = {
  end: 120,
  count: 7,
  flags: 1,
  errors: 3,
  actor: marker,
  missing: 2,
};
const data = {
  current: scan,
  history: [scan],
  mode: "Simulation",
  incidents: [
    {
      id: "0123456789ab",
      kind: "Object access",
      state: "Open",
      subject: marker,
      route: marker,
      value: 3,
    },
  ],
  dsn: marker,
};
test("combined report includes counts and excludes credentials, samples and routes", () => {
  const review = {
    checks: [
      { label: "BOLA Detection", phase: "review", hits: 2, note: marker },
    ],
    evidence: marker,
    finished: 7,
  };
  const r = report(data, review);
  assert.equal(r.latestReview.checks[0].hits, 2);
  assert.equal(r.incidents[0].id, "0123456789ab");
  assert.equal(r.history[0].count, 7);
  assert.ok(!JSON.stringify(r).includes(marker));
});
test("unexpected values and nested data cannot enter numeric or category fields", () => {
  const r = report(
    {
      ...data,
      mode: marker,
      history: [{ count: { secret: marker } }],
      incidents: [{ kind: marker, id: marker, value: marker }],
    },
    {
      checks: [{ label: marker, hits: [marker], phase: marker }],
      total: marker,
    },
    true,
  );
  assert.equal(r.snapshotOffline, true);
  assert.ok(!JSON.stringify(r).includes(marker));
});
test("no snapshot or review is distinct from zero findings", () => {
  const r = report({ ...data, current: null, problem: marker }, null);
  assert.equal(r.scan, null);
  assert.equal(r.latestReview, null);
  assert.equal(r.sourceError, true);
});

test("report projects only public access counts and known reasons", () => {
  const r = report({...data,current:{...scan,decisions:{shared:2,admin:marker,actor:marker}}},
    {checks:[{label:"Bot Detection",phase:"limited",reasons:["unknown_clients",marker]}]});
  assert.deepEqual(r.latestReview.checks[0].reasons,["unknown_clients"]);
  assert.equal(r.access.shared,2);
  assert.equal(r.access.admin,null);
  assert.ok(!JSON.stringify(r).includes(marker));
});

test("reliability export includes bounded fields only", () => {
  const r=report({...data,capture:{lost:1,pending:23,dsn:marker},
    interruptions:{count:1,uncovered:300}, delivery:[{state:"uncertain",count:1,body:marker}]});
  assert.equal(r.reliability.uncoveredSeconds,300);
  assert.equal(r.reliability.emailUncertain,true);
  assert.equal(r.reliability.pendingAtSync,23);
  assert.ok(!JSON.stringify(r).includes(marker));
});
