import React from "react";
import {ArrowUpRight, CheckCircle2, Clock3, Activity, ShieldAlert, ChevronRight} from "lucide-react";
import { related } from "../services/insights";
import { health } from "../services/health";

export function QuickStart({d}) {
  const project = d?.mode==="Capture" && /^[A-Za-z0-9_-]{1,32}$/.test(d.name) ? d.name : "Personal";
  return <details className="setup">
    <summary>Connect your first app</summary>
    <ol>
      <li>Extract the release. Open <b>studio / Start-Here.cmd</b> on Windows or run <code>python start_here.py</code> from the studio folder.</li>
      <li>Select <b>1 · Local FastAPI</b> and install the wheel using the command shown in your app’s Python environment. Add this after creating your FastAPI app.
        <pre>{'import studio_capture\nstudio_capture.install(app,\n    project="'+project+'")'}</pre>
        Use the same project name in the launcher and the app.</li>
      <li>Restart your app under the same OS account, open a known read-only route and check the next scan. <b>Live</b> means the monitor found recent traffic.</li>
    </ol>
    <p>For hosted reviews, choose 2 in the launcher. Use a dedicated migrated database and the matching HTTPS analysis API. Sign in with the generated analyst key.</p>
  </details>;
}

export function WindowStrip({d, info, go, inspect, viewer}) {
  const groups=related(d.current?.findings || []);
  const focus=d.incidents.find(i=>i.state!=="Resolved");
  const state=info.status;
  const ok=["Simulation","Live"].includes(state);
  const title=info.partial && ok ? "Partial scan" : state==="Simulation" ? "Sample traffic" : state==="Live" ? "Monitoring active" : {
    Waiting:"Waiting for the first scan", Empty:"No requests in this window",
    Failed:"Scan failed", Offline:"Dashboard disconnected", Stale:"Last scan is out of date",
  }[state];
  const advice = d.capture && ["Missing","Mismatch","Retrying","Backlog"].includes(d.capture.state)
    ? health(d).find(x=>x.label==="SDK import")?.note
    : state==="Offline" ? "Reconnect to Studio. Earlier results are still visible." :
      state==="Empty" && d.mode==="Capture" ? "Send a request to your app. Check the project name and OS account if the next scan is still empty." :
      !ok ? health(d).find(x=>x.label==="Traffic")?.note :
      d.current?.truncated ? "Only the latest 10,000 events are included. Shorten the review interval." :
      info.partial ? "Some events were skipped or are pending. Check workspace health." :
      state==="Simulation" ? "Synthetic events. No live monitoring." :
      "Automatic scans every minute.";
  const fmt = (iso)=>new Date(iso).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false});
  const Tip = ok && !info.partial ? Activity : ShieldAlert;
  return <section className={"windowStrip "+(ok && !info.partial ? "healthy":"attention")} aria-label="Scan coverage">
    <div className="sourceLine"><Tip size={20}/><div><strong>{title}</strong><p>{advice}</p></div></div>
    <div className="windowTime" title={info.startUTC ? info.startUTC+" to "+info.endUTC : undefined}>
      <small><Clock3 size={13}/> Scan window · local time</small>
      <b>{info.endUTC ? fmt(info.startUTC)+" – "+fmt(info.endUTC) : "No successful scan"}</b>
    </div>
    {!ok || info.partial ? <button onClick={()=>go(5)}>Check connection <ArrowUpRight size={15}/></button> :
      groups.length ? <button onClick={()=>go(1)}>{groups.length} linked {groups.length===1?"group":"groups"} <ChevronRight size={15}/></button> :
      focus ? <button onClick={()=>inspect(focus.id)}>Inspect incident <ChevronRight size={15}/></button> :
      <span className="quiet"><CheckCircle2 size={16}/> No open incidents</span>}
    {!viewer && (state==="Empty" || state==="Waiting" || state==="Failed") && <QuickStart d={d}/>}
  </section>;
}
