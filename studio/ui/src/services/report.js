import { dailySummary, related } from "./insights.js";
import { health } from "./health.js";
import { checks } from "./review.js";

const number = (x) => (Number.isFinite(x) && x >= 0 ? x : null);
const choice = (x, values) => (values.includes(x) ? x : "Unknown");
const kinds = [
  "Policy mismatch",
  "Object access",
  "Access denials",
  "Request burst",
  "Server errors",
  "Slow responses",
];
const phases = [
  "queued",
  "running",
  "done",
  "review",
  "empty",
  "failed",
  "stopped",
  "skipped",
  "limited",
];
const labels = checks.map((x) => x.label);

// Keep explicit projections at the download boundary, even if the caller adds evidence.
export function report(data, review, offline = false) {
  const scan = data.current;
  return {
    formatVersion: 2,
    mode: choice(data.mode, [
      "PostgreSQL",
      "Simulation",
      "Capture",
      "FastAPI",
      "Local capture",
    ]),
    snapshotOffline: Boolean(offline),
    health: health(data).map(({ label, state }) => ({ label, state })),
    latestReview: review
      ? {
          end: number(review.end),
          minutes: number(review.minutes),
          simulation: Boolean(review.simulation),
          busy: Boolean(review.busy),
          finished: number(review.finished),
          total: number(review.total),
          review: number(review.review),
          gaps: number(review.gaps),
          checks: review.checks.map((x) => ({
            label: choice(x.label, labels),
            phase: choice(x.phase, phases),
            hits: number(x.hits),
            limited: Boolean(x.limited),
            reasons: ["unknown_clients","invalid_records","missing_policy","service_unavailable","check_failed"].filter(
              (code) => Array.isArray(x.reasons) && x.reasons.includes(code),
            ),
          })),
        }
      : null,
    generated: new Date().toISOString(),
    scan: number(scan?.end),
    sourceError: Boolean(data.problem),
    reliability: {
      recordedLosses: number(data.capture?.lost ?? data.lost),
      pendingAtSync: number(data.capture?.pending),
      interruptions: number(data.interruptions?.count),
      uncoveredSeconds: number(data.interruptions?.uncovered),
      emailUncertain: Boolean(data.delivery?.some((x) => x.state === "uncertain" && x.count)),
    },
    truncated: Boolean(scan?.truncated || data.total > 500),
    missingIdentities: number(scan?.missing),
    invalidRows: number(scan?.invalid),
    dailyUTC: dailySummary(data.daily),
    peakWindowMinutes: 15,
    relatedGroups: related(scan?.findings || []).length,
    policyDecisions: number(scan?.checked),
    access: Object.fromEntries(["direct","shared","admin","denied","unverified","missingIdentity"].map(
      (key) => [key, number(scan?.decisions?.[key])],
    )),
    history: data.history.map((x) => ({
      end: number(x.end),
      count: number(x.count),
      errors: number(x.errors),
      flags: number(x.flags),
    })),
    incidents: data.incidents.map((x) => ({
      id: typeof x.id === "string" && /^[0-9a-f]{12}$/.test(x.id) ? x.id : null,
      kind: choice(x.kind, kinds),
      state: choice(x.state, ["Open", "Acknowledged", "Resolved"]),
      level: choice(x.level, ["High", "Medium", "Low"]),
      value: number(x.value),
      unit: choice(x.unit, [
        "denied decisions with 2xx",
        "distinct objects",
        "denied requests",
        "requests in a minute",
        "5xx responses",
        "ms p95",
      ]),
      first: number(x.first),
      last: number(x.last),
    })),
  };
}
