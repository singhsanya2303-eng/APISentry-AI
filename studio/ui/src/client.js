import { checks } from "./services/review.js";
export const demo = Boolean(window.__PREVIEW__);
export const hosted = document.documentElement.dataset.hosted === "yes";
let key = "";
let generation = 0;
export const sessionVersion = () => generation;
if (!demo && !hosted) {
  key = location.hash.slice(1) || sessionStorage.getItem("studio") || "";
  if (key) sessionStorage.setItem("studio", key);
  history.replaceState(null, "", "/");
}
export function authorize(token) {
  generation++;
  key = token;
}
export async function call(path, options = {}) {
  const session = generation;
  const current = () => {
    if (generation !== session) throw new Error("Workspace changed.");
  };
  const r = await fetch(path, {
    cache: "no-store",
    ...options,
    redirect: "error",
    headers: { "X-Studio-Key": key, "Content-Type": "application/json" },
    signal: options.signal || AbortSignal.timeout(20000),
  });
  current();
  if (!r.ok) {
    const e = new Error(
      {
        401: "Access expired. Sign in again.",
        403: "Analyst access required.",
        404: "This operation is unavailable.",
        429: "Wait a few seconds before trying again.",
      }[r.status] || "Service unavailable. Check your connection.",
    );
    e.status = r.status;
    throw e;
  }
  const body = await r.json();
  current();
  return body;
}
export function reviewRequest(simulation) {
  const session = generation;
  return async (path, { params, body, signal }) => {
    if (session !== generation) throw new Error("Workspace changed.");
    const check = checks.find((item) => item.path === path);
    if (!check) throw new Error("Unknown operation");
    if (simulation) {
      await new Promise((resolve, reject) => {
        const t = setTimeout(resolve, 320);
        signal.addEventListener(
          "abort",
          () => {
            clearTimeout(t);
            reject(new Error("Stopped"));
          },
          { once: true },
        );
      });
      return {
        bola: {
          analyzed_event_count: 428,
          missing_actor_count: 7,
          evidences: [
            { normalized_endpoint: "/orders/{id}", distinct_object_count: 6 },
          ],
        },
        login: {
          analyzed_event_count: 365,
          evidences: [{ failed_attempt_count: 12 }],
        },
        rate: { analyzed_event_count: 428, evidences: [] },
        risk: {
          total_events_analyzed: 428,
          results: [{ risk_level: "HIGH", risk_score: 83 }],
        },
        bot: {
          total_events_analyzed: 428,
          summary: { suspicious_automation_candidates: 1 },
          results: [{ classification: "Suspicious automation" }],
        },
        trend: { predictions: [{ is_anomaly: true }, { is_anomaly: false }] },
        advice: {
          detection: { total_events_analyzed: 428 },
          mitigation: {
            outcomes: [
              { status: "persisted", decision: { decision: "monitor" } },
            ],
          },
        },
        cluster: { kmeans: { anomaly_count: 1 } },
        token: { predicted_label: "Normal" },
        payload: { results: [{ label: "benign" }] },
      }[check.id];
    }
    let input = body;
    if (!check.optional) {
      const end =
        Date.parse(params.end_time || params.target_end) +
        (params.minutes ? 0 : 1);
      const minutes =
        params.minutes ||
        Math.round(
          (end - Date.parse(params.start_time || params.target_start)) / 60000,
        );
      input = { minutes, end };
    }
    const timeout = AbortSignal.timeout(45000);
    try {
      return await call("/review/" + check.id, {
        method: "POST",
        body: JSON.stringify(input),
        signal: AbortSignal.any([timeout, signal]),
      });
    } catch (e) {
      if (timeout.aborted) throw { timedOut: true };
      throw e;
    }
  };
}
