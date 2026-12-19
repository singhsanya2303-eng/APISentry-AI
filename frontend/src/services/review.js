// Keep the run independent from React so the request contracts can be tested offline.
export const checks = [
  [
    "bola",
    "BOLA Detection",
    "bola/window",
    "Compare stored identities and object permissions.",
  ],
  [
    "login",
    "Brute-Force",
    "bruteforce/window",
    "Review failed sign-ins and subsequent successes.",
  ],
  [
    "rate",
    "Rate Anomaly",
    "rate-anomaly/window",
    "Compare traffic bursts with expected client quotas.",
  ],
  [
    "risk",
    "Behavioral Risk",
    "behavior/window",
    "Review elevated client scores and contributing signals.",
  ],
  [
    "bot",
    "Bot Detection",
    "bot/analyze",
    "Separate approved automation from unexpected clients.",
  ],
  [
    "trend",
    "Traffic Trend",
    "traffic-trends/analyze",
    "Compare anomalous intervals with release and traffic history.",
  ],
  [
    "advice",
    "Bot Mitigation",
    "mitigation/analyze",
    "Review the decision history. No policy is applied here.",
  ],
  [
    "cluster",
    "Clustering",
    "clustering/analyze",
    "Check outlier vectors against normal samples.",
  ],
  [
    "token",
    "Token Classification",
    "token-classifier/predict",
    "Review input features before interpreting the label.",
  ],
  [
    "payload",
    "HTTP Payload Classifier",
    "payload-classifier/predict",
    "Review flagged samples and model uncertainty.",
  ],
].map(([id, label, path, hint], i) => ({
  id,
  label,
  path: "/api/v1/security/" + path,
  hint,
  optional: i >= 7,
}));

const finite = (v) => typeof v === "number" && Number.isFinite(v);
export function parseSamples(text) {
  if (!text.trim()) return {};
  if (text.length > 64000) throw Error("Use a sample smaller than 64 KB.");
  let x;
  try {
    x = JSON.parse(text);
  } catch {
    throw Error("Check the JSON syntax.");
  }
  if (
    !x ||
    Array.isArray(x) ||
    typeof x !== "object" ||
    Object.keys(x).some(
      (k) => !["feature_vectors", "features", "payloads"].includes(k),
    )
  )
    throw Error("Allowed keys are feature_vectors, features and payloads.");
  const { feature_vectors: v, features: f, payloads: p } = x;
  const result = {};
  if (v !== undefined) {
    if (
      !Array.isArray(v) ||
      v.length < 3 ||
      v.length > 500 ||
      !v.every(
        (row) =>
          Array.isArray(row) &&
          row.length > 0 &&
          row.length <= 128 &&
          row.length === v[0].length &&
          row.every(finite),
      )
    )
      throw Error("Use 3–500 equal-sized numeric rows, up to 128 columns.");
    result.cluster = {
      feature_vectors: v,
      contamination: 0.1,
      random_state: 42,
    };
  }
  if (f !== undefined) {
    if (
      !f ||
      Array.isArray(f) ||
      typeof f !== "object" ||
      !Object.keys(f).length ||
      !Object.values(f).every(finite)
    )
      throw Error("features must contain named numeric values.");
    result.token = { features: f };
  }
  if (p !== undefined) {
    if (
      !Array.isArray(p) ||
      !p.length ||
      p.length > 20 ||
      !p.every((t) => typeof t === "string" && t.trim() && t.length <= 1024)
    )
      throw Error(
        "Use 1–20 sanitized text samples, up to 1024 characters each.",
      );
    result.payload = { payloads: p };
  }
  return result;
}

export function plan(minutes, samples, now = Date.now()) {
  const iso = (t) => new Date(t).toISOString();
  const start = now - minutes * 60000;
  const range = { start_time: iso(start), end_time: iso(now - 1) };
  return checks.map((check) => {
    const { id, optional } = check;
    let params = { ...range, page: 1, page_size: 500 };
    if (id === "trend")
      params = {
        baseline_start: iso(start - 86400000),
        baseline_end: iso(start - 1),
        target_start: range.start_time,
        target_end: range.end_time,
      };
    if (["bot", "advice"].includes(id)) params.max_records = 5000;
    if (["bola", "login", "risk", "rate"].includes(id))
      params = { minutes, end_time: iso(now) };
    return {
      ...check,
      phase: optional && !samples[id] ? "skipped" : "queued",
      options: optional ? { method: "POST", body: samples[id] } : { params },
    };
  });
}

function count(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw Error("schema");
  return n;
}
function list(x) {
  if (!Array.isArray(x) || x.some((item) => !item || typeof item !== "object"))
    throw Error("schema");
  return x;
}
export function summarize(id, d) {
  const reasons = [];
  let hits = 0,
    size,
    note = "",
    limited = false,
    uncertain = false;
  if (["bola", "login", "rate"].includes(id)) {
    size = count(d.analyzed_event_count);
    hits = list(d.evidences).length;
    uncertain = /insufficient/i.test(d.verdict);
    if (id === "bola" && count(d.missing_actor_count) > 0) {
      note = hits + " flagged · " + d.missing_actor_count + " missing identity";
      uncertain = true;
    }
  } else if (id === "risk") {
    size = count(d.total_events_analyzed);
    if (
      list(d.results).some(
        (r) => !["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(r.risk_level),
      )
    )
      throw Error("schema");
    hits = list(d.results).filter((r) =>
      ["MEDIUM", "HIGH", "CRITICAL"].includes(r.risk_level),
    ).length;
    note = "Elevated clients · " + hits;
  } else if (id === "bot" || id === "advice") {
    const b = id === "bot" ? d : d.detection;
    size = count(b.total_events_analyzed);
    limited = Boolean(b.limits?.truncated);
    if (id === "bot") {
      hits = count(b.summary.suspicious_automation_candidates);
      note = hits + " flagged for automation";
      if (b.summary.unknown_clients) note += " · " + count(b.summary.unknown_clients) + " unknown clients";
      if (b.summary.malformed_records_skipped) note += " · " + count(b.summary.malformed_records_skipped) + " invalid records";
      if (b.summary.unknown_clients) reasons.push("unknown_clients");
      if (b.summary.malformed_records_skipped) reasons.push("invalid_records");
      uncertain = Boolean(
        b.summary.unknown_clients || b.summary.malformed_records_skipped,
      );
    } else {
      const outcomes = list(d.mitigation.outcomes);
      const gaps = outcomes.filter(
        (o) => !["persisted", "idempotent_reuse"].includes(o.status),
      ).length;
      hits = outcomes.filter((o) =>
        ["monitor", "throttle", "block"].includes(o.decision?.decision),
      ).length;
      note = hits + " to review · " + gaps + " unresolved";
      if (outcomes.some((o) => o.status === "policy_unavailable"))
        note += " · Active policy unavailable. Check policy setup.";
      if (outcomes.some((o) => o.status === "policy_unavailable")) reasons.push("missing_policy");
      uncertain = gaps > 0 || (!outcomes.length && size > 0);
    }
  } else if (id === "trend") {
    const preds = list(d.predictions);
    if (preds.some((p) => typeof p.is_anomaly !== "boolean"))
      throw Error("schema");
    size = preds.length;
    hits = preds.filter((x) => x.is_anomaly === true).length;
    note = "Unusual intervals · " + hits + " vs prior 24h";
  } else if (id === "cluster") {
    hits = count(d.kmeans.anomaly_count);
    note = hits + " K-means outliers";
  } else if (id === "token") {
    if (typeof d.predicted_label !== "string" || !d.predicted_label.trim())
      throw Error("schema");
    hits = Number(d.predicted_label.toLowerCase() !== "normal");
    note = hits ? "Non-normal model label" : "Normal model label";
  } else if (id === "payload") {
    size = list(d.results).length;
    hits = d.results.filter((r) => r.label === "anomalous").length;
    uncertain = d.results.some(
      (r) => r.low_margin || !["benign", "anomalous"].includes(r.label),
    );
    note = "Anomalous samples · " + hits;
  } else throw Error("schema");
  if (
    ["login", "rate", "risk"].includes(id) &&
    size >= 500 &&
    !Number.isSafeInteger(d.window_count)
  )
    limited = true;
  if (size === 0 && !hits && !uncertain && !limited)
    return { phase: "empty", note: "No matching data", hits: 0 };
  const flags = [
    limited ? "Coverage limited" : "",
    uncertain ? "Evidence incomplete" : "",
  ].filter(Boolean);
  const phase = hits ? "review" : flags.length ? "limited" : "done";
  return {
    phase,
    hits,
    ...(reasons.length ? { reasons } : {}),
    limited: limited || uncertain,
    note: [note || hits + " flagged", ...flags].join(" · "),
  };
}

function reason(err, id) {
  if (err?.message === "schema") return "Unexpected data format";
  if (err?.timedOut) return "Timed out · check service load";
  switch (err?.status) {
    case 401:
      return "Sign in again";
    case 403:
      return "Analyst access required";
    case 404:
      return ["bola", "login", "risk", "rate"].includes(id)
        ? "Install the current backend window patch"
        : "Endpoint unavailable";
    case 422:
      return ["bola", "login", "risk", "rate"].includes(id)
        ? "Try a shorter window"
        : id === "trend"
          ? "Check baseline and target coverage"
          : "Check filters or sample format";
    case 429:
      return "Rate limited · wait before retrying";
    case 503:
      return "Service or model unavailable";
    default:
      return "Request failed · check backend status";
  }
}

export async function execute(jobs, request, signal, update) {
  const queue = jobs.filter((j) => j.phase === "queued");
  const results = {};
  let stop = false;
  async function worker() {
    while (queue.length && !signal.aborted && !stop) {
      const job = queue.shift();
      update(job.id, { phase: "running" });
      try {
        const data = await request(job.path, {
          ...job.options,
          signal,
          retry: false,
          timeoutMs: 45000,
        });
        if (signal.aborted) break;
        const summary = summarize(job.id, data);
        results[job.label] = data;
        update(job.id, summary);
      } catch (error) {
        if (signal.aborted) break;
        if (error?.status === 401 || error?.status === 429) stop = true;
        update(job.id, { phase: "failed", note: reason(error, job.id), reasons: [error?.status === 503 ? "service_unavailable" : "check_failed"] });
      }
    }
  }
  await Promise.all([worker(), worker()]);
  return results;
}
