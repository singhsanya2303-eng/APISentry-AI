import { checks } from "./review.js";

const inputs = {
  cluster: "feature_vectors (3–500 equal-length numeric rows)",
  token: "features (named numeric values)",
  payload: "payloads (sample strings)",
};
const reasons = ["unknown_clients", "invalid_records", "missing_policy", "service_unavailable", "check_failed"];
const phases = ["done", "review", "limited", "empty", "failed", "stopped", "skipped", "queued", "running"];

export function guidance(row) {
  const check = checks.find((c) => c.label === row.label);
  if (!check) return "";
  if (row.phase === "skipped" && inputs[check.id])
    return "Add " + inputs[check.id] + " to optional samples and run again.";
  if (row.phase === "failed")
    return "Check service availability, access and input format. Run all checks again.";
  if (row.phase === "stopped") return "Start a new run to finish this check.";
  if (row.phase === "empty") return "Check the source or widen the time window and run again.";
  if (row.reasons?.includes("missing_policy")) return "Connect policy evidence and run again.";
  if (row.limited || row.phase === "limited") return "Check identity and input quality, then retry a smaller window.";
  return "";
}

// Explicit projection only. Notes and model responses may include user input.
export function exportChecks(rows) {
  return rows.map((r) => {
    const check = checks.find((c) => c.label === r.label);
    const item = {
      label: check?.label ?? "Unknown",
      phase: phases.includes(r.phase) ? r.phase : "Unknown",
      hits: Number.isSafeInteger(r.hits) && r.hits >= 0 ? r.hits : null,
      limited: Boolean(r.limited),
      reasons: reasons.filter((v) => Array.isArray(r.reasons) && r.reasons.includes(v)),
    };
    return { ...item, nextStep: guidance(item) };
  });
}

export function checkCoverage(rows) {
  const items = exportChecks(rows);
  const result = { total: checks.length, succeeded: 0, limited: 0, empty: 0, failed: 0,
    skipped: 0, stopped: 0, pending: 0, unknown: 0, missingInputs: [] };
  for (const check of checks) {
    const matching = items.filter((r) => r.label === check.label);
    if (matching.length !== 1) { result.unknown++; continue; }
    const r = matching[0];
    if (["done", "review"].includes(r.phase)) result[r.limited ? "limited" : "succeeded"]++;
    else if (["running", "queued"].includes(r.phase)) result.pending++;
    else if (r.phase === "Unknown") result.unknown++;
    else result[r.phase]++;
    if (r.phase === "skipped" && inputs[check.id]) result.missingInputs.push(inputs[check.id]);
  }
  return result;
}
