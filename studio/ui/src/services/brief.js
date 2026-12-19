import {dailySummary} from "./insights.js";

// Fixed headings and numeric projections only. Do not interpolate routes or actor strings.
export function dailyCsv(days, simulation, offline) {
  const fields = ["day","scans","peak","peakErrors","peakChecked","routes","signals","high","partial"];
  const header = "source,snapshot,day_utc,scans,peak_requests,peak_5xx,peak_checked,routes,signals,high,partial_scans";
  const rows = dailySummary(days).map(row => [
    simulation ? "simulation" : "workspace", offline ? "offline" : "connected",
    ...fields.map(key => row[key] ?? ""),
  ].join(","));
  return [header,...rows,""].join("\r\n");
}

const explanations = new Map([
  ["Policy mismatch", ["A recorded denial coincided with a 2xx response.", "Confirm whether the response actually included protected content. Some apps return a 200 error envelope."]],
  ["Object access", ["An identified actor read at least three distinct objects on one route without recorded access decisions.", "Check ownership, sharing and approved exports before escalating. The request pattern alone cannot establish unauthorized access."]],
  ["Access denials", ["A client received at least eight 401 or 403 responses on this route.", "Check expired sessions and client retry loops before classifying the activity."]],
  ["Request burst", ["A client reached 120 requests in one minute on this route.", "Compare with its quota and scheduled imports."]],
  ["Server errors", ["At least five server errors accounted for 5% or more of route traffic.", "Compare with deployments and downstream service failures."]],
  ["Slow responses", ["At least 20 requests were seen and the 95th percentile reached one second.", "Compare latency with the route objective and check for scheduled work."]],
]);

export function explain(kind) {
  return explanations.get(kind) ?? ["The signal has no local explanation.", "Review the source and time window."];
}
