import {dailyCsv, explain} from "./services/brief";
import {coverage} from "./services/window.js";
import {QuickStart,WindowStrip} from "./components/Guide";
import { related } from "./services/insights.js";
import { report as makeReport } from "./services/report.js";
import { health } from "./services/health.js";
import React, { useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  Radio,
  LayoutDashboard,
  Layers,
  ScanLine,
  Clock3,
  Settings2,
  ArrowUpRight,
  Download,
  RefreshCw,
  ChevronRight,
  TriangleAlert,
  Sun,
  Moon,
  Search,
  Bell,
  BellOff,
  LogOut,
  X,
  Activity,
  Timer,
  ShieldAlert,
  Printer,
} from "lucide-react";
import SecurityReview from "./components/SecurityReview";
import { hosted, demo, authorize, call, sessionVersion, reviewRequest } from "./client";
import "./styles.css";
const pages = [
  ["Overview", LayoutDashboard],
  ["Incidents", ShieldAlert],
  ["API routes", Layers],
  ["Security review", ScanLine],
  ["History", Clock3],
  ["Integrations", Settings2],
];
const num = (v) => (v == null ? "—" : Number(v).toLocaleString("en-IN"));
const clock = (t, full = false) =>
  t
    ? new Date(t * 1000).toLocaleString(
        [],
        full
          ? {
              day: "numeric",
              month: "short",
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            }
          : { hour: "2-digit", minute: "2-digit", second: "2-digit" },
      )
    : "—";
const stateColor = (s) =>
  s === "Resolved" ? "green" : s === "Acknowledged" ? "amber" : "blue";
function Badge({ children, color = "" }) {
  return <span className={"badge " + color}>{children}</span>;
}
function Brand() {
  return (
    <div className="brand">
      <span>
        <ShieldCheck size={24} strokeWidth={2.2} />
      </span>
      APISentry<sup>AI</sup>
    </div>
  );
}
function download(data, review, offline) {
  const report = makeReport(data, review, offline);
  if (window.studioSave) return window.studioSave(report);
  saveFile(JSON.stringify(report, null, 2), "application/json", ".json");
}
function saveFile(text, type, extension) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], {type}));
  a.download = "APISentry-" + Date.now() + extension;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}
function Chart({ scan }) {
  const [hover, setHover] = useState(null);
  if (!scan?.count)
    return <div className="empty">No traffic recorded in this window.</div>;
  const series = scan.series,
    max = Math.ceil(Math.max(1, ...series.map((v) => v[0])) / 4) * 4;
  const x = (i) => 48 + i * 43,
    y = (n) => 192 - (n / max) * 167;
  const points = series.map(([v], i) => [x(i), y(v)]);
  const path = points
    .map(([a, b], i) =>
      i
        ? "C" +
          (a - 22) +
          " " +
          points[i - 1][1] +
          " " +
          (a - 21) +
          " " +
          b +
          " " +
          a +
          " " +
          b
        : "M" + a + " " + b,
    )
    .join(" ");
  return (
    <>
      <svg
        viewBox="0 0 680 226"
        role="img"
        aria-label="Request volume and server errors per minute"
        className="graph"
        onMouseLeave={() => setHover(null)}
      >
        <defs>
          <linearGradient id="area" x2="0" y2="1">
            <stop stopColor="var(--accent)" stopOpacity=".32" />
            <stop offset="1" stopColor="var(--accent)" stopOpacity=".015" />
          </linearGradient>
        </defs>
        {[0, 1, 2, 3, 4].map((n) => (
          <g key={n}>
            <line
              x1="46"
              y1={y((max * n) / 4)}
              x2="658"
              y2={y((max * n) / 4)}
              stroke="var(--border)"
              strokeDasharray="3 5"
            />
            <text x="35" y={y((max * n) / 4) + 4} textAnchor="end">
              {num((max * n) / 4)}
            </text>
          </g>
        ))}
        <path d={path + " L650 192 L48 192 Z"} fill="url(#area)" />
        <path d={path} stroke="var(--accent)" fill="none" strokeWidth="3.3" />
        {series.map(([n, e], i) => (
          <g key={i}>
            {i % 3 === 0 && (
              <text x={x(i)} y="218" textAnchor="middle">
                {new Date((scan.end-(15-i)*60)*1000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",hour12:false})}
              </text>
            )}
            <rect
              x={x(i) - 5}
              y={y(e)}
              width="10"
              height={192 - y(e)}
              fill="var(--danger)"
              rx="2"
            />
            {i === 14 && (
              <circle cx={x(i)} cy={y(n)} r="5" fill="var(--accent)" />
            )}
            <rect
              x={x(i) - 20}
              y="5"
              width="42"
              height="192"
              fill="transparent"
              onMouseEnter={() => setHover(i)}
              onClick={() => setHover(i)}
            />
          </g>
        ))}
        {hover !== null && (
          <g pointerEvents="none">
            <line
              x1={x(hover)}
              y1="10"
              x2={x(hover)}
              y2="192"
              stroke="var(--accent)"
              strokeDasharray="4 3"
            />
            <circle
              cx={x(hover)}
              cy={y(series[hover][0])}
              r="5"
              fill="var(--accent)"
            />
            <g
              transform={
                "translate(" +
                Math.min(478, Math.max(42, x(hover) - 90)) +
                ",1)"
              }
            >
              <rect
                width="180"
                height="27"
                rx="7"
                fill="var(--surface-muted)"
                stroke="var(--border)"
              />
              <text x="90" y="18" textAnchor="middle">
                {series[hover][0]} requests · {series[hover][1]} errors
              </text>
            </g>
          </g>
        )}
      </svg>
    </>
  );
}
function Trend({points,color}){
  if (!points || points.length<2) return null;
  const high=Math.max(1,...points);
  const coords=points.map((v,i)=>[2+ i*88/(points.length-1),28-v*25/high]);
  return <svg className={"trend "+color} viewBox="0 0 94 32" aria-hidden="true">
    <path d={"M2 31 L"+coords.map(x=>x.join(" ")).join(" L")+" L90 31 Z"} fill="currentColor" opacity=".11"/>
    <polyline points={coords.map(x=>x.join(",")).join(" ")} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round"/>
  </svg>
}
function Overview({ d, go, inspect }) {
  const s = d.current;
  const cards = [
    ["Requests", num(s?.count), "15-minute scan", Activity, "green",s?.series?.map(x=>x[0])],
    [
      "Unresolved",
      num(d.unresolved),
      d.urgent + " high priority",
      ShieldAlert,
      "amber",
    ],
    [
      "Server errors",
      num(s?.errors),
      s?.count
        ? ((100 * s.errors) / s.count).toFixed(2) + "% of traffic"
        : "No traffic",
      TriangleAlert,
      "red",s?.series?.map(x=>x[1]),
    ],
    [
      "P95 latency",
      s?.p95 != null ? num(s.p95) + " ms" : "—",
      num(s?.routes.length) + " route groups",
      Timer,
      "blue",
    ],
  ];
  return (
    <>
      <div className="cards">
        {cards.map(([k, v, n, Icon, t,points]) => (
          <section className="tile" key={k}>
            <div className="line">
              <b>{k}</b>
              <span className={"glyph " + t}>
                <Icon size={17} />
              </span>
            </div>
            <strong>{v}</strong>
            <Trend points={points} color={t}/>
            <small>{n}</small>
          </section>
        ))}
      </div>
      <div className="pair">
        <section>
          <div className="line">
            <h2>Request activity</h2>
            <div className="legend">
              <i />
              Requests <i />
              5xx
            </div>
          </div>
          <Chart scan={s} />
        </section>
        <section>
          <div className="line">
            <h2>Top routes</h2>
            <button className="link" onClick={() => go(2)}>
              View all <ArrowUpRight size={15} />
            </button>
          </div>
          {s?.routes.slice(0, 5).map((r) => (
            <div className="bar" key={r.route}>
              <div className="line">
                <code title={r.route}>{r.route}</code>
                <b>{num(r.count)}</b>
              </div>
              <div>
                <span
                  style={{ width: (100 * r.count) / s.routes[0].count + "%" }}
                />
              </div>
            </div>
          ))}
          {!s?.count && (
            <p className="empty">Routes will appear when traffic arrives.</p>
          )}
        </section>
      </div>
      <section className="tablebox">
        <div className="line pad">
          <h2>Needs attention</h2>
          <button className="link" onClick={() => go(1)}>
            All incidents <ArrowUpRight size={15} />
          </button>
        </div>
        <Incidents
          items={d.incidents.filter((i) => i.state !== "Resolved").slice(0, 5)}
          inspect={inspect}
        />
      </section>
    </>
  );
}
function Table({ cols, rows }) {
  if (!rows.length)
    return (
      <p className="empty">
        No matching records. Check the current window and filters.
      </p>
    );
  return (
    <div className="wrap">
      <table>
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((v, j) => (
                <td data-column={cols[j]} key={j}>
                  {v}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
function Incidents({ items, inspect }) {
  return (
    <Table
      cols={["Priority", "Signal", "Endpoint", "Evidence", "State", "Details"]}
      rows={items.map((i) => [
        <Badge color={i.level === "High" ? "red" : "amber"}>{i.level}</Badge>,
        <b>{i.kind}</b>,
        <code>{i.route}</code>,
        num(i.value) + " " + i.unit,
        <Badge color={stateColor(i.state)}>{i.state}</Badge>,
        <button onClick={() => inspect(i.id)} className="link">
          Inspect <ChevronRight size={15} />
        </button>,
      ])}
    />
  );
}
function Browse({ d, inspect, routes }) {
  const [inventory, setInventory] = useState(false);
  const [q, Q] = useState(""),
    [state, S] = useState(""),
    [priority, P] = useState(""),
    [page, setPage] = useState(0);
  const items = (
    routes
      ? inventory
        ? d.inventory || []
        : d.current?.routes || []
      : d.incidents
  ).filter(
    (i) =>
      (i.route + " " + (i.kind || ""))
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (!state || i.state === state) &&
      (!priority || i.level === priority),
  );
  const limit = 20,
    index = Math.min(page, Math.max(0, Math.ceil(items.length / limit) - 1)),
    rows = items.slice(index * limit, (index + 1) * limit);
  return (
    <section className="tablebox">
      <div className="filters">
        {routes && (
          <button
            aria-pressed={inventory}
            onClick={() => {
              setInventory(!inventory);
              setPage(0);
            }}
          >
            {inventory ? "Current window" : "30-day inventory"}
          </button>
        )}
        <label>
          <Search size={15} />
          <input
            type="search"
            placeholder="Search routes or signals"
            aria-label="Search"
            value={q}
            onChange={(e) => {
              Q(e.target.value);
              setPage(0);
            }}
          />
        </label>
        {!routes && (
          <>
            <select
              aria-label="State"
              value={state}
              onChange={(e) => {
                S(e.target.value);
                setPage(0);
              }}
            >
              <option value="">All states</option>
              {["Open", "Acknowledged", "Resolved"].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
            <select
              aria-label="Severity"
              value={priority}
              onChange={(e) => {
                P(e.target.value);
                setPage(0);
              }}
            >
              <option value="">All priorities</option>
              <option>High</option>
              <option>Medium</option>
            </select>
          </>
        )}
        <small>{items.length} results</small>
      </div>
      {routes && inventory ? (
        <>
          <p className="pad">
            Up to 2,000 observed routes. First and last times refer to scans.
            Peak counts reflect one 15-minute window.
          </p>
          <Table
            cols={["Endpoint", "First seen", "Last seen", "Peak requests"]}
            rows={rows.map((r) => [
              <code>{r.route}</code>,
              clock(r.first, true),
              clock(r.last, true),
              num(r.peak),
            ])}
          />
        </>
      ) : routes ? (
        <Table
          cols={["Endpoint", "Requests", "5xx", "Error rate", "P95 latency"]}
          rows={rows.map((r) => [
            <code>{r.route}</code>,
            num(r.count),
            num(r.errors),
            ((100 * r.errors) / r.count).toFixed(2) + "%",
            num(r.p95) + " ms",
          ])}
        />
      ) : (
        <Incidents items={rows} inspect={inspect} />
      )}
      {items.length > limit && (
        <div className="line pad">
          <button disabled={!index} onClick={() => setPage(index - 1)}>
            Previous
          </button>
          <small>
            Page {index + 1} of {Math.ceil(items.length / limit)}
          </small>
          <button
            disabled={(index + 1) * limit >= items.length}
            onClick={() => setPage(index + 1)}
          >
            Next
          </button>
        </div>
      )}
    </section>
  );
}
function History({ d, offline }) {
  const [audit, set] = useState(false);
  return (
    <section className="tablebox">
      <div className="filters">
        <button aria-pressed={audit === false} onClick={() => set(false)}>
          Scan history
        </button>
        <button aria-pressed={audit === true} onClick={() => set(true)}>
          Activity log
        </button>
        <button aria-pressed={audit === "daily"} onClick={() => set("daily")}>
          Daily reports
        </button>
      </div>
      {audit === "daily" ? (
        <>
          <div className="dailyTools">
            <div><strong>Daily traffic summary</strong>
              <small>{d.mode === "Simulation" ? "Synthetic data" : "Workspace data"} · UTC · Up to 30 days</small>
            </div>
            <button disabled={!d.daily?.length} onClick={()=>{
              const csv = dailyCsv(d.daily,d.mode==="Simulation",offline);
              if (window.studioCsv) return window.studioCsv(csv);
              saveFile(csv,"text/csv;charset=utf-8",".csv");
            }}><Download size={16}/>Save CSV</button>
          </div>
          <p className="pad">
            UTC scan dates · Peaks are the highest counts in any 15-minute scan.
            Overlapping windows are never summed. Gaps between scans are
            unobserved. Export includes these daily summaries.
          </p>
          <Table
            cols={[
              "Day",
              "Scans",
              "Peak requests",
              "Peak 5xx",
              "Routes",
              "Signals",
              "High",
              "Partial scans",
            ]}
            rows={(d.daily || []).map((r) => [
              r.day,
              r.scans,
              num(r.peak),
              num(r.peakErrors),
              r.routes,
              r.signals,
              r.high,
              r.partial,
            ])}
          />
        </>
      ) : audit ? (
        <Table
          cols={["Changed", "Signal", "Reference", "State"]}
          rows={d.changes.map((i) => [
            clock(i.t, true),
            d.incidents.find((j) => j.id === i.id)?.kind || "Archived",
            <code>{i.id}</code>,
            <Badge color={stateColor(i.state)}>{i.state}</Badge>,
          ])}
        />
      ) : (
        <Table
          cols={["Window end", "Requests", "5xx", "Rule matches"]}
          rows={d.history.map((i) => [
            clock(i.end, true),
            num(i.count),
            num(i.errors),
            num(i.flags),
          ])}
        />
      )}
    </section>
  );
}
function Correlations({ d, inspect }) {
  const groups = related(d.current?.findings || []);
  if (!groups.length) return null;
  return (
    <section>
      <h2>Related signals · {groups.length}</h2>
      <p>
        Different signals for the same subject and route in this scan. Review
        together before drawing conclusions.
      </p>
      <Table
        cols={["Endpoint", "Signals", "Evidence"]}
        rows={groups.slice(0, 10).map((items) => [
          <code>{items[0].route}</code>,
          items.map((i) => i.kind).join(" + "),
          items
            .filter((i) => d.incidents.some((x) => x.id === i.id))
            .map((i) => (
              <button key={i.id} onClick={() => inspect(i.id)}>
                {i.kind}
              </button>
            )),
        ])}
      />
    </section>
  );
}
function Readiness({ d }) {
  const rows = health(d);
  return (
    <section>
      <h2>Workspace health</h2>
      {d.role!=="viewer" && <QuickStart d={d}/>}
      <p>
        Based on the latest snapshot. A successful scan only confirms access to
        the traffic source.
      </p>
      <Table
        cols={["Check", "Status", "Next step"]}
        rows={rows.map((x) => [x.label, x.state, x.note])}
      />
      {hosted && d.role === "analyst" && (
        <details>
          <summary>Set up live monitoring</summary>
          <ol>
            <li>
              Stop the local gateway. Run .venv\Scripts\python.exe configure.py
              to add a workspace. For SDK import choose a dedicated migrated
              database with traffic SELECT, INSERT and sequence USAGE. For existing logs choose read-only.
            </li>
            <li>
              For SDK import run the app under the same OS account. Call
              studio_capture.install(app, project="Orders") before startup.
              Enter the same project in setup. Send one request and check SDK import.
            </li>
            <li>
              Open Manage-Workspace.cmd to verify the source or connect the
              matching patched HTTPS API. Keep credentials on the host.
            </li>
            <li>
              Restart Start-Workspaces.cmd and sign in with the workspace
              analyst key. Check the latest scan and run the review.
            </li>
          </ol>
        </details>
      )}
    </section>
  );
}
function Connections({ d }) {
  return (
    <>
      <Readiness d={d} />
      <section>
        <h2>Object authorization</h2>
        <p>
          {num(d.current?.checked || 0)} application decisions in the last scan.
          A denial paired with a successful response is flagged for
          investigation. Access patterns alone cannot prove a permission
          violation.
        </p>
        {d.current?.decisions && (
          <p>
            Direct grants {num(d.current.decisions.direct)} · Shared {num(d.current.decisions.shared)} ·
            Admin {num(d.current.decisions.admin)} · Denied {num(d.current.decisions.denied)} ·
            Missing identity {num(d.current.decisions.missingIdentity)} · No decision {num(d.current.decisions.unverified)}
          </p>
        )}
        <details>
          <summary>Connect a FastAPI application</summary>
          <p>
            Install the included wheel in your application environment. Before
            startup call <code>studio_capture.install(app)</code>. Run
            Monitor-FastAPI.cmd on the same machine under the same user. See
            SDK.md for recording trusted decisions.
          </p>
        </details>
      </section>
      <div className="pair even">
        {[
          [
            "Traffic source",
            d.mode,
            d.problem || "Last scan · " + clock(d.current?.end, true),
          ],
          [
            "External alerts",
            d.channels?.join(" + ") || "Off",
            "Only new high-priority findings generate alerts. Browser alerts are separate.",
          ],
          [
            "Model service",
            d.models_enabled ? "Configured" : "Off",
            "Traffic trends and clustering run every 15 minutes when configured.",
          ],
          [
            "Workspace access",
            d.role || "Local operator",
            hosted
              ? "Access is scoped to this workspace."
              : "Local session. Keep the session link private.",
          ],
        ].map(([k, v, t]) => (
          <section key={k}>
            <small>{k}</small>
            <h2 className="spaced">{v}</h2>
            <p>{t}</p>
          </section>
        ))}
      </div>
      <section>
        <h2>Background jobs</h2>
        <Table
          cols={["Job", "Last result", "Updated"]}
          rows={[
            ...(d.models || []).map((i) => [
              i.name,
              i.summary,
              clock(i.at, true),
            ]),
            ...(d.delivery || []).map((i) => [
              i.channel,
              i.count + " " + i.state,
              "Last 7 days",
            ]),
          ]}
        />
      </section>
    </>
  );
}
function Drawer({ item, close, update, viewer, busy,linked, inspect }) {
  const ref = useRef();
  useEffect(() => {
    ref.current.showModal();
  }, []);
  return (
    <dialog ref={ref} onCancel={close} aria-label="Incident details">
      <div className="line">
        <Badge color={item.level === "High" ? "red" : "amber"}>
          {item.level}
        </Badge>
        <button aria-label="Close" onClick={close}>
          <X size={18} />
        </button>
      </div>
      <h2>{item.kind}</h2>
      <small>
        {item.id} · {item.state}
      </small>
      <h3>
        {item.value} {item.unit}
      </h3>
      <code>{item.route}</code>
      <section className="explain">
        <strong>Why this was flagged</strong><p>{explain(item.kind)[0]}</p>
        <strong>What to verify</strong><p>{explain(item.kind)[1]}</p>
      </section>
      <p>{item.advice}</p>
      {linked.length>0 && <div className="links"><small>Related in this scan</small>{linked.map(x=><button key={x.id} onClick={()=>inspect(x.id)}>{x.kind}<ChevronRight size={15}/></button>)}</div>}
      <p>
        First seen · {clock(item.first, true)}
        <br />
        Last seen · {clock(item.last, true)}
        {item.subject && (
          <>
            <br />
            Subject reference · {item.subject}
          </>
        )}
      </p>
      {!viewer && (
        <div className="buttons">
          {["Acknowledged", "Resolved", "Open"]
            .filter((a) => a !== item.state)
            .map((a) => (
              <button
                key={a}
                disabled={busy}
                className={a === "Resolved" ? "primary" : ""}
                onClick={() => update(a)}
              >
                {
                  {
                    Acknowledged: "Acknowledge",
                    Resolved: "Resolve",
                    Open: "Reopen",
                  }[a]
                }
              </button>
            ))}
        </div>
      )}
    </dialog>
  );
}
function App() {
  const [summary, setSummary] = useState(null);
  const [d, set] = useState(demo ? window.__PREVIEW__ : null),
    [page, go] = useState(0),
    [error, err] = useState(""),
    [busy, lock] = useState(false),
    [light, theme] = useState(false),
    [alerts, toggle] = useState(false),
    [selection, inspect] = useState(""),
    [notice, tell] = useState(""),
    [submitting, submit] = useState(false);
  const startReview = useRef(null),
    epoch = useRef(0),
    prev = useRef(null),
    requesting = useRef(false);
  const viewer = d?.role === "viewer",
    simulation = d?.mode === "Simulation";
  function accept(next) {
    const important = next.incidents
      .filter((i) => i.level === "High" && i.state === "Open")
      .map((i) => i.id + "-" + i.first);
    if (prev.current && alerts && important.some((i) => !prev.current.has(i))) {
      tell("New high priority incident. Review the incident list.");
      document.title = "New incident · APISentry";
      if (window.studioAlerts && next.mode !== "Simulation" && !next.problem && coverage(next).status === "Live") window.studioAlerts("incident");
    }
    prev.current = new Set(important);
    set(next);
    err("");
  }
  async function refresh(force = false) {
    if (demo || (!force && requesting.current)) return;
    const n = ++epoch.current;
    requesting.current = true;
    try {
      const next = await call("/snapshot");
      if (epoch.current === n) { accept(next); return next; }
    } catch (e) {
      if (epoch.current === n) {
        if (e.status === 401 && hosted) {
          authorize("");
          document.title = "APISentry";
          if (window.studioAlerts) window.studioAlerts("off");
          toggle(false);
          setSummary(null);
          set(null);
          prev.current = null;
          go(0);
          inspect("");
          tell("");
        }
        err(e.message);
      }
    } finally {
      if (n === epoch.current) requesting.current = false;
    }
  }
  useEffect(() => {
    if (!demo && !hosted) refresh();
  }, []);
  useEffect(() => {
    if (!d || demo) return;
    const poll = () => { if (!window.studioAlerts || !document.hidden) refresh(); };
    const id = setInterval(poll, 5000);
    window.addEventListener("studio-resume", poll);
    return () => {
      clearInterval(id);
      window.removeEventListener("studio-resume", poll);
    };
  }, [!!d, alerts]);
  useEffect(() => {
    if (!notice) return;
    const id = setTimeout(() => tell(""), 5000);
    return () => clearTimeout(id);
  }, [notice]);
  async function login(e) {
    e.preventDefault();
    submit(true);
    authorize(e.currentTarget.elements.credential.value.trim());
    e.currentTarget.reset();
    await refresh(true);
    submit(false);
  }
  if (!d)
    return (
      <div className="login">
        <section>
          <Brand />
          <h1>{hosted ? "Workspace sign in" : "Connecting to Studio"}</h1>
          <p>
            {hosted
              ? "Enter your private analyst or viewer key."
              : "Keep the monitoring process running."}
          </p>
          {hosted ? (
            <form onSubmit={login}>
              <input
                type="password"
                id="credential"
                aria-label="Workspace key"
                autoComplete="off"
                placeholder="Workspace key"
                required
                maxLength={160}
              />
              <button disabled={submitting} className="primary">
                Sign in
              </button>
            </form>
          ) : (
            <button onClick={() => refresh(true)}>Retry</button>
          )}
          {error && <p role="alert">{error}</p>}
          {hosted && <QuickStart/>}
        </section>
      </div>
    );
  const info=coverage(d,Boolean(error));
  const s = d.current,
    chosen = d.incidents.find((x) => x.id === selection);
  async function action(state) {
    if (busy || viewer) return;
    lock(true);
    try {
      if (demo) {
        const next = structuredClone(d),
          now = Math.floor(Date.now() / 1000);
        if (state) {
          next.incidents.find((i) => i.id === selection).state = state;
          next.changes.unshift({ id: selection, state, t: now });
          next.unresolved = next.incidents.filter(
            (i) => i.state !== "Resolved",
          ).length;
          next.urgent = next.incidents.filter(
            (i) => i.state !== "Resolved" && i.level === "High",
          ).length;
        } else {
          next.current.end = now;
          next.history.unshift({ ...next.history[0], end: now });
          next.history = next.history.slice(0, 120);
        }
        accept(next);
      } else {
        const result = await call(
          state ? "/incident/" + selection + "/" + state : "/scan",
          { method: "POST" },
        );
        await refresh(true);
        if (!result.ok)
          throw Error(
            state
              ? "Incident has already changed."
              : "Scan failed. Check the source.",
          );
      }
      tell(
        state
          ? "Incident updated · " + state
          : demo
            ? "Replayed fixed sample"
            : "Scan complete",
      );
    } catch (e) {
      tell(e.message);
    } finally {
      lock(false);
      inspect("");
    }
  }
  const warnings = [
    page === 0 &&
      d.review_enabled &&
      "Run all checks includes advisory mitigation and writes decision records. No policy is applied.",
    error && error + " Last values may be stale.",
    d.problem,
    demo
      ? (page===0 ? null : "Offline preview · synthetic data only. Changes reset on reload.")
      : simulation
        ? "Simulation · no live traffic or external notifications."
        : null,
    !demo &&
      s &&
      Date.now() / 1000 - s.end > 135 &&
      "Scan overdue. Verify the worker.",
    s?.truncated && "Only the latest 10,000 events were analyzed.",
    s?.invalid > 0 && s.invalid + " invalid events skipped.",
    (d.capture?.lost || d.lost) > 0 && (d.capture?.lost || d.lost) + " cumulative capture losses.",
    d.capture?.pending > 0 && d.capture.pending + " events pending at last sync.",
    d.interruptions?.uncovered > 0 && d.interruptions.uncovered + "s outside scan windows after downtime.",
    d.delivery?.some((x) => x.state === "uncertain" && x.count) && "Email receipt uncertain. Check workspace health.",
    d.total > 500 && "Showing the first 500 incidents.",
    page!==0 && s?.count === 0 && "Empty window. Verify instrumentation.",
  ].filter(Boolean);
  const nav = (i) => {
    go(i);
    tell("");
    document.title = "APISentry · " + pages[i][0];
    window.scrollTo(0, 0);
  };
  return (
    <div className={light ? "shell light" : "shell"}>
      <aside>
        <Brand />
        <div className="workspace">
          <span>{d.name.slice(0, 1).toUpperCase()}</span>
          <div>
            <b>{d.name}</b>
            <small>{d.role || "Local operator"}</small>
          </div>
        </div>
        <small className="caps">Workspace</small>
        <nav>
          {pages.map(([label, Icon], i) =>
            viewer && i === 3 ? null : (
              <button
                key={label}
                aria-current={page === i ? "page" : undefined}
                onClick={() => nav(i)}
              >
                <Icon size={17} />
                {label}
                {i === 1 && d.unresolved > 0 && <em>{d.unresolved}</em>}
              </button>
            ),
          )}
        </nav>
        <div className="sidefoot">
          <Radio size={18} />
          <b>{demo ? "Offline preview" : d.mode}</b>
          <small>{demo ? "Static sample" : "Monitoring every minute"}</small>
        </div>
      </aside>
      <main>
        <header className="line">
          <div className="buttons">
            <Badge
              color={
                ["Failed","Offline"].includes(info.status) ? "red" : info.status==="Live" && !info.partial ? "green" : "amber"
              }
            >
              <i className="dot"/> {info.status}{info.partial ? " · Partial" : ""}
            </Badge>
            <span className="contextName">{d.name}</span>
            <span className="updated">Last scan · {clock(s?.end)}</span>
          </div>
          <div className="buttons">
            <button
              title="Toggle theme"
              aria-label="Toggle theme"
              onClick={() => theme(!light)}
            >
              {light ? <Moon size={17} /> : <Sun size={17} />}
            </button>
            <button
              aria-pressed={alerts}
              aria-label="Tab alerts"
              title="New high-priority findings in this tab"
              onClick={() => {
                if (window.studioAlerts && !simulation) window.studioAlerts(alerts ? "off" : "on");
                toggle(!alerts);
                tell(
                  alerts
                    ? "Tab alerts paused"
                    : "High priority alerts enabled in this tab",
                );
              }}
            >
              {alerts ? <Bell size={17} /> : <BellOff size={17} />}
            </button>
            {hosted && (
              <button
                aria-label="Sign out"
                onClick={() => {
                  authorize("");
                  if (window.studioExit) window.studioExit();
                  else location.reload();
                }}
              >
                <LogOut size={17} />
              </button>
            )}
          </div>
        </header>
        <div className="canvas">
          <div className="line heading">
            <div>
              <h1>{page === 0 ? "Security overview" : pages[page][0]}</h1>
              <p>
                {
                  [
                    "Traffic, access decisions and service health",
                    "Investigate, acknowledge and resolve signals.",
                    "Requests grouped by method and normalized route.",
                    "Analyze traffic and review findings without leaving Studio.",
                    "Recent scans and incident state changes.",
                    "Source, access and automation status.",
                  ][page]
                }
              </p>
            </div>
            <div className="buttons actions">
              {page === 0 && !viewer && (simulation || d.review_enabled) && (
                <button
                  className="primary"
                  disabled={Boolean(error) || busy}
                  title="Includes advisory mitigation. Live reviews write audit records."
                  onClick={async () => {
                    if (d.capture && !summary?.busy) {
                      lock(true);
                      try {
                        const session = sessionVersion();
                        const wait = Math.max(0, (s?.end || 0) * 1000 + 5100 - Date.now());
                        if (wait) await new Promise(resolve => setTimeout(resolve, Math.min(wait, 5100)));
                        if (session !== sessionVersion()) return;
                        const result = await call("/scan", {method:"POST"});
                        const latest = await refresh(true);
                        if (!result.ok || latest?.capture?.state !== "Connected" || !latest.current?.count) {
                          tell("Review paused. Check SDK import and recent traffic in Integrations.");
                          return;
                        }
                      } catch (e) {
                        tell(e.message);
                        return;
                      } finally {
                        lock(false);
                      }
                    }
                    nav(3);
                    if (!summary?.busy) startReview.current?.click();
                  }}
                >
                  <ScanLine size={16} />
                  {summary?.busy ? "View progress" : "Run all checks"}
                </button>
              )}
              <button onClick={() => download(d, summary, Boolean(error))}>
                <Download size={16} />
                Export
              </button>
              <button aria-label="Print report" onClick={() => window.print()}>
                <Printer size={16} />
              </button>
              {!viewer && (
                <button disabled={busy} onClick={() => action(null)}>
                  <RefreshCw size={15} />
                  {busy ? "Working…" : demo ? "Replay sample" : "Scan now"}
                </button>
              )}
            </div>
          </div>
          <section className="paperContext">
            <strong>APISentry · {d.mode==="Simulation" ? "Synthetic data" : "Workspace report"}</strong>
            <div>{info.status} · {info.partial ? "Partial coverage" : "15-minute window"} · {info.endUTC || "No completed scan"}</div>
          </section>
          {warnings.length > 0 && (
            <div role="status" className="warning">
              <TriangleAlert size={16} />
              {warnings.join(" ")}
            </div>
          )}
          {page===0 && <WindowStrip d={d} info={info} go={nav} inspect={inspect} viewer={viewer}/>}
          {page === 0 && summary && !viewer && (
            <section className="line lastReview">
              <div>
                <small>
                  Latest security review · {summary.minutes} min ·{" "}
                  {clock(summary.end / 1000 - summary.minutes*60, true)} – {clock(summary.end/1000,true)}{" "}
                  {summary.simulation ? "· Demo" : ""}
                </small>
                <h2>
                  {summary.busy
                    ? "Running checks"
                    : summary.gaps
                      ? "Coverage incomplete"
                      : "Review finished"}
                </h2>
                <p>
                  {summary.finished}/{summary.total} finished · {summary.review}{" "}
                  to review · {summary.gaps} gaps
                </p>
              </div>
              <button onClick={() => nav(3)}>View results</button>
            </section>
          )}
          {page === 1 && <Correlations d={d} inspect={inspect} />}
          {page === 0 && <Overview d={d} go={nav} inspect={inspect} />}
          {(page === 1 || page === 2) && (
            <Browse key={page} d={d} inspect={inspect} routes={page === 2} />
          )}
          {!viewer && (
            <div hidden={page !== 3}>
              {simulation || d.review_enabled ? (
                <SecurityReview
                  key={d.name}
                  startButton={startReview}
                  online={!error}
                  simulation={simulation}
                  request={reviewRequest(simulation)}
                  onResults={() => {}}
                  onSummary={setSummary}
                />
              ) : (
                <section>
                  <h2>Connect your analysis API</h2>
                  <p>
                    Enable the trusted HTTPS API in the workspace setup wizard.
                    The local scanner still checks traffic patterns every
                    minute.
                  </p>
                  <button onClick={() => nav(5)}>Check integrations</button>
                </section>
              )}
            </div>
          )}
          {page === 4 && <History d={d} offline={Boolean(error) || Boolean(d.problem)} />}
          {page === 5 && <Connections d={d} />}
          <footer>
            {num(s?.missing)} object requests without stored identity · Findings
            are advisory · Times are local
          </footer>
        </div>
      </main>
      {chosen && (
        <Drawer
          item={chosen}
          inspect={inspect}
          linked={related(s?.findings || []).find(g=>g.some(x=>x.id===chosen.id))?.filter(x=>x.id!==chosen.id && d.incidents.some(i=>i.id===x.id)) || []}
          busy={busy}
          viewer={viewer}
          close={() => inspect("")}
          update={action}
        />
      )}
      {notice && (
        <div className="toast" role="status">
          {notice}
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")).render(<App />);
