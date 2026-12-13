import test from "node:test";
import assert from "node:assert/strict";
import {
  parseSamples,
  plan,
  execute,
  summarize,
} from "../src/services/review.js";
const now = Date.parse("2026-01-15T12:00:00Z");
const signal = () => new AbortController().signal;
const valid = {
  features: { num: 2 },
  payloads: ["sample"],
  feature_vectors: [[0], [1], [2]],
};
test("common UTC cutoff and non-overlapping baseline", () => {
  const jobs = plan(60, {}, now);
  assert.equal(jobs.filter((j) => j.phase === "queued").length, 7);
  assert.equal(jobs[0].path, "/api/v1/security/bola/window");
  assert.deepEqual(jobs[0].options.params, {
    minutes: 60,
    end_time: new Date(now).toISOString(),
  });
  const trend = jobs.find((x) => x.id === "trend").options.params;
  assert.ok(
    trend.baseline_start < trend.baseline_end &&
      trend.baseline_end < trend.target_start,
  );
  assert.equal(trend.target_start, "2026-01-15T11:00:00.000Z");
  assert.equal(jobs[1].options.params.end_time, jobs[0].options.params.end_time);
  assert.ok(
    jobs.every((x) => !x.path.includes("enforce") && !x.path.includes("admin")),
  );
});
test("all ten with samples, separate input bodies", () => {
  const jobs = plan(15, parseSamples(JSON.stringify(valid)), now);
  assert.equal(jobs.filter((x) => x.phase === "queued").length, 10);
  assert.deepEqual(jobs.at(-1).options.body, { payloads: valid.payloads });
  assert.deepEqual(jobs.at(-2).options.body, { features: valid.features });
  assert.equal(jobs.filter((x) => x.options.method === "POST").length, 3);
});
for (const invalid of [
  "bad",
  "null",
  '{"features":{"a":"text"}}',
  '{"payloads":[]}',
  '{"feature_vectors":[[1],[2],[3,4]]}',
  '{"unrecognized":true}',
]) {
  test("invalid sample rejected " + invalid, () =>
    assert.throws(() => parseSamples(invalid)),
  );
}
test("two workers, no automatic replay, isolated errors and sanitized messages", async () => {
  let live = 0,
    peak = 0,
    seen = 0;
  const states = {};
  const report = await execute(
    plan(60, {}),
    async (path, opts) => {
      assert.equal(opts.retry, false);
      peak = Math.max(peak, ++live);
      seen++;
      await new Promise((r) => setTimeout(r, 2));
      live--;
      if (path.includes("bola"))
        return {
          evidences: [],
          analyzed_event_count: 3,
          missing_actor_count: 0,
        };
      throw Error("sensitive-marker");
    },
    signal(),
    (id, v) => (states[id] = v),
  );
  assert.equal(peak, 2);
  assert.equal(seen, 7);
  assert.deepEqual(Object.keys(report), ["BOLA Detection"]);
  assert.equal(states.bot.phase, "failed");
  assert.ok(!JSON.stringify(states).includes("sensitive-marker"));
});
test("stop does not launch queued jobs or accept stale results", async () => {
  const c = new AbortController();
  let calls = 0;
  const out = await execute(
    plan(60, {}),
    async () => {
      calls++;
      c.abort();
      return {};
    },
    c.signal,
    () => {},
  );
  assert.equal(calls, 1);
  assert.deepEqual(out, {});
});
for (const status of [401, 429]) {
  test("stop queue on " + status, async () => {
    let calls = 0;
    await execute(
      plan(60, {}),
      async () => {
        calls++;
        throw { status };
      },
      signal(),
      () => {},
    );
    assert.equal(calls, 2);
  });
}
test("empty, missing identity, capped and suspicious are distinct", () => {
  assert.equal(
    summarize("rate", { analyzed_event_count: 0, evidences: [] }).phase,
    "empty",
  );
  assert.equal(
    summarize("login", { analyzed_event_count: 500, evidences: [] }).phase,
    "limited",
  );
  assert.equal(
    summarize("bola", {
      analyzed_event_count: 3,
      missing_actor_count: 3,
      evidences: [],
    }).phase,
    "limited",
  );
  assert.equal(
    summarize("risk", {
      total_events_analyzed: 4,
      results: [{ risk_level: "CRITICAL" }],
    }).phase,
    "review",
  );
  assert.equal(
    summarize("bot", {
      total_events_analyzed: 9,
      summary: { suspicious_automation_candidates: 0 },
      limits: { truncated: true },
    }).phase,
    "limited",
  );
});
test("advisory recommendation is surfaced, missing policy limits confidence", () => {
  const d = {
    detection: { total_events_analyzed: 5 },
    mitigation: {
      outcomes: [
        { status: "persisted", decision: { decision: "monitor" } },
        { status: "policy_unavailable" },
      ],
    },
  };
  assert.equal(summarize("advice", d).hits, 1);
  assert.ok(summarize("advice", d).limited);
});
test("unexpected schema cannot produce clean verdict", () => {
  for (const id of [
    "risk",
    "login",
    "rate",
    "bola",
    "bot",
    "trend",
    "advice",
    "cluster",
    "payload",
    "token",
  ])
    assert.throws(() => summarize(id, {}));
  assert.throws(() => summarize("trend", { predictions: [{}] }));
});

test("coverage reasons remain distinct when counts are empty or models are unavailable", async () => {
  const bot = summarize("bot", {total_events_analyzed: 0, summary: {
    suspicious_automation_candidates: 0, unknown_clients: 2, malformed_records_skipped: 1,
  }});
  assert.equal(bot.phase,"limited");
  assert.match(bot.note,/2 unknown clients/);
  assert.ok(bot.reasons.includes("unknown_clients"));
  const advice = summarize("advice",{detection:{total_events_analyzed:2},mitigation:{outcomes:[{status:"policy_unavailable"}]}});
  assert.ok(advice.reasons.includes("missing_policy"));
  const states = {};
  await execute([{id:"payload",label:"HTTP",phase:"queued"}], async () => {
    throw Object.assign(Error("private"), {status:503});
  }, signal(), (id,v) => (states[id]=v));
  assert.equal(states.payload.phase,"failed");
  assert.deepEqual(states.payload.reasons,["service_unavailable"]);
});
