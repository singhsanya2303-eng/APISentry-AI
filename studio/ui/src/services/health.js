import { coverage } from "./window.js";
export function health(d, now = Date.now() / 1000, offline = false) {
  const {status} = coverage(d,offline,now);
  const s = d.current;
  const sim = d.mode === "Simulation";
  const checks = [];
  const add = (label, state, note) => checks.push({ label, state, note });
  if (d.capture) {
    const {state, pending, lost, latest} = d.capture;
    const help = {
      Missing: "Start the SDK app under the gateway account. Match the project name and send a test request.",
      Mismatch: "This spool belongs to another workspace. Configure a fresh SDK project.",
      Retrying: "Check local file access, database connectivity, traffic INSERT and sequence USAGE. Retry with Scan now.",
      Waiting: "Waiting for the first SDK sync.",
      Backlog: "Partial delivery. Keep monitoring while pending requests drain.",
    };
    const fresh = latest && now - latest < 900 && latest <= now + 60;
    add("SDK import", state === "Connected" && !fresh ? "No recent event" : state,
      (help[state] || (fresh ? "Recent SDK activity." : "Send a request and check the host clock.")) +
      (pending == null ? "" : " Pending at sync: " + pending + ". Recorded capture losses: " + lost + "."));
    if (s?.count) add("Policy evidence", s.checked === s.count ? "Present" : "Partial",
      (s.checked || 0) + " of " + s.count + " requests include an authenticated authorization decision. Use record_access after authorization.");
  }
  if (status === "Offline") add("Traffic", "Offline", "Reconnect to Studio. Earlier results may still be visible.");
  else if (status === "Simulation")
    add(
      "Traffic",
      "Demo",
      "Synthetic examples only. Create a separate PostgreSQL workspace for live traffic.",
    );
  else if (status === "Failed")
    add(
      "Traffic",
      "Failed",
      "Check database access and the traffic table. Earlier scans may still be visible.",
    );
  else if (status === "Waiting")
    add("Traffic", "Waiting", "Waiting for the first successful scan.");
  else if (status === "Stale")
    add("Traffic", "Stale", "Check server time and the monitoring process.");
  else if (status === "Empty")
    add(
      "Traffic",
      "Empty",
      "No usable traffic in 15 minutes. Check request logging and timestamps.",
    );
  else
    add("Traffic", "Current", s.count + " requests in the most recent scan.");
  if (d.interruptions?.count)
    add("Scan continuity", d.interruptions.uncovered ? "Partial" : "Delayed",
      d.interruptions.count + " breaks over two minutes in recent history. Longest " + d.interruptions.longest + "s. Outside scan windows: " + d.interruptions.uncovered + "s.");
  if (d.delivery?.some((x) => x.state === "uncertain" && x.count))
    add("Email delivery", "Uncertain", "Check the recipient inbox or SMTP log before resending. Confirmation was interrupted.");
  if (d.capture?.lost || d.lost)
    add("Capture history", "Loss recorded", (d.capture?.lost || d.lost) + " cumulative losses. Check disk access, backlog and request volume.");
  if (d.capture?.pending || d.capture?.state === "Retrying" || ["Offline","Stale","Failed"].includes(status))
    add("Coverage", "Partial", "Import or scan incomplete. Wait for recovery before trusting totals.");
  else if (s?.truncated || s?.invalid)
    add(
      "Coverage",
      "Partial",
      "Scan cap reached or invalid rows skipped. Check data quality before relying on totals.",
    );
  else if (s?.count)
    add(
      "Coverage",
      "Scanned",
      "No invalid rows or truncation reported in the latest scan.",
    );
  if (s?.missing)
    add(
      "Object identity",
      "Partial",
      s.missing +
        " object requests lack a stored actor. Verify identity logging.",
    );
  if (sim) add("Analysis", "Demo", "Review results are simulated.");
  else if (!d.models_enabled)
    add(
      "Analysis",
      "Off",
      "Local rules remain available. Use Manage-Workspace.cmd on the host to connect the analysis API.",
    );
  else {
    let recent = (d.models || []).filter(
      (x) => now - x.at < 1800 && x.at <= now + 60,
    );
    let failed = recent.some((x) => x.summary.startsWith("Unavailable"));
    add(
      "Analysis",
      failed ? "Failed" : recent.length ? "Recent jobs" : "Configured",
      failed
        ? "Check the API origin, permissions and model availability."
        : recent.length
          ? "Scheduled jobs reported results. Manual checks have separate coverage."
          : "Waiting for recent job results. Configuration alone does not confirm connectivity.",
    );
  }
  if (d.delivery?.some((x) => x.state === "failed" && x.count))
    add(
      "Alerts",
      "Failed",
      "Delivery failures recorded in the last seven days. Check the receiving service.",
    );
  return checks;
}
