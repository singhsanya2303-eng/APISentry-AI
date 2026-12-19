import {checkCoverage, exportChecks, guidance} from "../services/checkCoverage.js";
import { useEffect, useRef, useState } from "react";
import { ChevronDown, Download, Play, ScanLine, Square } from "lucide-react";

import { checks, execute, parseSamples, plan } from "../services/review.js";
import "./SecurityReview.css";

const names = {
  queued: "Queued",
  running: "Running",
  done: "Completed",
  review: "Review",
  empty: "No data",
  failed: "Failed",
  stopped: "Stopped",
  skipped: "No input",
  limited: "Limited",
};
const pending = (x) => ["queued", "running"].includes(x.phase);
const rank = [
  "review",
  "failed",
  "limited",
  "running",
  "queued",
  "stopped",
  "empty",
  "done",
  "skipped",
];
const clock = (ms) =>
  new Date(ms).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
const asRow = ({ id, label, hint, phase }) => ({ id, label, hint, phase });

function saveReport(run, rows) {
  const report = {
    start: new Date(run.end - run.minutes * 60000).toISOString(),
    end: new Date(run.end).toISOString(),
    mode: run.simulation
      ? "Synthetic demonstration data"
      : "Advisory. Findings can overlap. Missing results do not imply safety.",
    coverage: checkCoverage(rows),
    checks: exportChecks(rows),
  };
  if (window.studioSave) return window.studioSave(report);
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = "APISentry-review-" + run.end + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Evidence({ id, data }) {
  if (!data) return null;
  const entries =
    [
      data.evidences,
      data.results,
      data.mitigation?.outcomes,
      data.predictions,
    ].find(Array.isArray) || [];
  const metrics = [
    [
      "Events",
      data.analyzed_event_count ??
        data.total_events_analyzed ??
        data.detection?.total_events_analyzed,
    ],
    ["Missing identity", data.missing_actor_count],
    ["Target intervals", data.target_window_count],
    ["Outliers", data.kmeans?.anomaly_count],
    ["Model confidence", data.confidence],
  ].filter(([, v]) => Number.isFinite(v));
  const picks = entries.filter(
    (e) =>
      e &&
      (id !== "trend" || e.is_anomaly) &&
      (id !== "risk" || e.risk_level !== "LOW"),
  );
  return (
    <div className="sr-proof">
      {metrics.map(([k, v]) => (
        <span key={k}>
          {k} <b>{v}</b>
        </span>
      ))}
      {picks.slice(0, 5).map((e, i) => {
        const facts = [
          e.normalized_endpoint,
          e.analyzed_endpoint,
          e.risk_level,
          e.classification,
          e.label,
          e.status,
          e.decision?.decision,
          e.window_start,
          Number.isFinite(e.distinct_object_count) &&
            e.distinct_object_count + " objects",
          Number.isFinite(e.failed_attempt_count ?? e.failure_count) &&
            (e.failed_attempt_count ?? e.failure_count) + " failures",
          Number.isFinite(e.request_count) && e.request_count + " requests",
          Number.isFinite(e.risk_score) && "Score " + e.risk_score,
          Array.isArray(e.request_ids) &&
            e.request_ids.length + " linked requests",
        ]
          .filter((v) => typeof v === "string" && v.length)
          .map((x) => x.slice(0, 100));
        return facts.length ? <div key={i}>{facts.join(" · ")}</div> : null;
      })}
      {picks.length > 5 && <div>Showing the first five matching records.</div>}
    </div>
  );
}

export default function SecurityReview({
  online,
  onResults,
  onSummary,

  request,
  simulation = false,
  startButton,
}) {
  const [minutes, setMinutes] = useState(60);
  const [samples, setSamples] = useState("");
  const [error, setError] = useState("");
  const [rows, setRows] = useState([]);
  const [history, setHistory] = useState([]);
  const [run, setRun] = useState(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("all");
  const controller = useRef(null);
  const [evidence, setEvidence] = useState({});
  useEffect(
    () => () => {
      controller.current?.abort();
      controller.current = null;
    },
    [],
  );
  async function start(end) {
    if (controller.current || !online) return;
    let inputs;
    try {
      inputs = parseSamples(samples);
    } catch (e) {
      setError(e.message);
      return;
    }
    const jobs = plan(minutes, inputs, end);
    if (run) {
      const prior = {
        ...run,
        reviewed: count("review"),
        gaps,
        finished,
        total,
        rows,
      };
      setHistory((previous) => [prior, ...previous].slice(0, 5));
    }
    const current = new AbortController();
    controller.current = current;
    setEvidence({});
    setFilter("all");
    setError("");
    setBusy(true);
    setSamples("");
    setRun({ end, minutes, simulation });
    setRows(jobs.map(asRow));
    onResults({});
    try {
      const output = await execute(
        jobs,
        request,
        current.signal,
        (id, patch) => {
          if (controller.current === current)
            setRows((old) =>
              old.map((x) => (x.id === id ? { ...x, ...patch } : x)),
            );
        },
      );
      if (controller.current === current) {
        setEvidence(output);
        onResults(output);
      }
    } finally {
      if (controller.current === current) {
        setRows((old) =>
          old.map((x) => (pending(x) ? { ...x, phase: "stopped" } : x)),
        );
        controller.current = null;
        setBusy(false);
      }
    }
  }
  const count = (phase) => rows.filter((x) => x.phase === phase).length;
  const coverage = checkCoverage(rows);
  const total = rows.length - count("skipped");
  const finished = rows.filter(
    (x) => !pending(x) && !["stopped", "skipped"].includes(x.phase),
  ).length;
  const gaps = rows.filter(
    (x) =>
      ["stopped", "failed", "empty", "limited"].includes(x.phase) || x.limited,
  ).length;
  useEffect(() => {
    if (run && onSummary)
      onSummary({
        end: run.end,
        minutes: run.minutes,
        simulation: run.simulation,
        busy,
        finished,
        total,
        gaps,
        review: count("review"),
        checks: rows.map(({ label, phase, hits, limited, reasons }) => ({
          reasons,
          label,
          phase,
          hits,
          limited,
        })),
      });
  }, [rows, busy, run, onSummary]);
  const attention = (x) =>
    x.phase === "review" ||
    x.limited ||
    ["failed", "stopped", "empty"].includes(x.phase);
  const sorted = rows
    .filter((x) => filter === "all" || attention(x))
    .sort((a, b) => rank.indexOf(a.phase) - rank.indexOf(b.phase));
  return (
    <section className="sr" aria-label="Security review">
      <div className="sr-lead">
        <div className="sr-intro">
          <ScanLine size={26} />
          <div>
            <h2>Security review</h2>
            <p>
              {simulation
                ? "Try the review flow using simulated results. Inputs never leave this page."
                : "Run seven checks on stored traffic. Add samples for three more."}
            </p>
          </div>
        </div>
        <div className="sr-controls">
          <select
            aria-label="Review period"
            disabled={busy}
            value={minutes}
            onChange={(e) => setMinutes(Number(e.target.value))}
          >
            {[15, 60, 360, 1440].map((n, i) => (
              <option key={n} value={n}>
                {
                  ["Last 15 min", "Last hour", "Last 6 hours", "Last 24 hours"][
                    i
                  ]
                }
              </option>
            ))}
          </select>
          {busy ? (
            <button
              className="sr-go"
              onClick={() => controller.current?.abort()}
            >
              <Square size={14} />
              Stop
            </button>
          ) : (
            <button
              ref={startButton}
              className="sr-go"
              disabled={!online}
              onClick={() => start(Date.now())}
            >
              <Play size={15} fill="currentColor" />
              Run all checks
            </button>
          )}
        </div>
      </div>
      <div className="sr-config">
        <details>
          <summary>
            <ChevronDown size={15} />
            Optional samples {samples.trim() ? "· loaded" : ""}
          </summary>
          <p>
            Paste a JSON object with any of these keys. Only use sanitized data.
            Never paste credentials or raw tokens. Samples clear when the run
            starts.
          </p>
          <ul>
            <li>
              feature_vectors — at least three numeric rows for clustering
            </li>
            <li>features — numeric fields from the token model</li>
            <li>payloads — an array of text values for the HTTP classifier</li>
          </ul>
          <textarea
            aria-label="Optional JSON samples"
            disabled={busy}
            value={samples}
            maxLength={64000}
            spellCheck={false}
            onChange={(e) => {
              setSamples(e.target.value);
              setError("");
            }}
            placeholder='{"payloads":["sample search term"]}'
          />
        </details>
        <small>
          {simulation
            ? "Demonstration only · fixed samples, no API calls or policy changes."
            : "Advisory only · Mitigation records decisions in the audit log. No blocking."}
        </small>
      </div>
      {error && (
        <p role="alert" className="sr-error">
          {error}
        </p>
      )}
      {!online && (
        <p className="sr-error">Waiting for the backend readiness check.</p>
      )}
      {!run && (
        <div className="sr-ready">
          {checks.slice(0, 7).map((c) => (
            <span key={c.id}>{c.label}</span>
          ))}
        </div>
      )}
      {run && (
        <>
          <div className="sr-summary" role="status">
            <strong>
              {busy
                ? "Checking traffic"
                : count("stopped")
                  ? "Run interrupted"
                  : gaps
                    ? "Coverage incomplete"
                    : "Run finished"}
            </strong>
            <span>
              {finished}/{total} finished · {count("review")} to review · Gaps{" "}
              {gaps} · No input {count("skipped")}
            </span>
            {!busy && (
              <button onClick={() => saveReport(run, rows)}>
                <Download size={15} />
                Export summary
              </button>
            )}
          </div>
          {!busy && <div className="sr-coverage" role="status">
            <strong>{coverage.succeeded}/{coverage.total} checks returned full results</strong>
            <p>{coverage.limited} limited · {coverage.empty} empty · {coverage.failed} failed · {coverage.stopped} stopped · {coverage.skipped} skipped</p>
            {coverage.missingInputs.length > 0 && <p>Optional inputs missing — {coverage.missingInputs.join(", ")}. Add synthetic samples above and run again.</p>}
            {coverage.failed + coverage.stopped + coverage.limited + coverage.empty > 0 &&
              <p>Expand the affected checks for retry steps. A new run needs fresh optional samples.</p>}
          </div>}
          <progress value={finished} max={total} aria-label="Checks finished" />
          <div className="sr-meta">
            <small>
              {clock(run.end - run.minutes * 60000)} – {clock(run.end)} · local
              time
            </small>
            <button
              aria-pressed={filter === "attention"}
              onClick={() => setFilter(filter === "all" ? "attention" : "all")}
            >
              {filter === "all" ? "Show items to review" : "Show all checks"}
            </button>
          </div>
          {!sorted.length && <p>No items in this filter.</p>}
          {sorted.map((row) => (
            <details className="sr-item" key={row.id}>
              <summary>
                <ChevronDown size={16} />
                <b>{row.label}</b>
                <span>
                  {row.note ||
                    (row.phase === "skipped"
                      ? "Add optional samples to include this check"
                      : "")}
                </span>
                <em data-state={row.phase}>{names[row.phase]}</em>
              </summary>
              <div className="sr-detail">
                <p>{row.hint}</p>
                {guidance(row) && <p>{guidance(row)}</p>}
                <Evidence id={row.id} data={evidence[row.label]} />
              </div>
            </details>
          ))}
          {history.length > 0 && (
            <details className="sr-history">
              <summary>
                <ChevronDown size={15} />
                Previous runs in this session ({history.length})
              </summary>
              {history.map((old) => (
                <div key={old.end}>
                  <span>
                    {clock(old.end)} · {old.minutes} min
                  </span>
                  <small>
                    {old.finished}/{old.total} finished · {old.reviewed} to
                    review · Gaps {old.gaps}
                  </small>
                  <button onClick={() => saveReport(old, old.rows)}>
                    <Download size={14} />
                    Export previous
                  </button>
                </div>
              ))}
            </details>
          )}
          <p className="sr-foot">
            Signals may overlap. Window checks accept up to 5,000 rows. BOLA
            requires stored identities. Stopping cancels browser requests only.
          </p>
        </>
      )}
    </section>
  );
}
