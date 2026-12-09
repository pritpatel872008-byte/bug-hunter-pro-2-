"use client";

import { useState } from "react";
import {
  Activity, AlertTriangle, ArrowUpRight, Bell, ChevronDown, ChevronRight,
  CircleHelp, Clock3, Code2, Command, FileBarChart2, Globe2, LayoutDashboard,
  LockKeyhole, Menu, Monitor, MoreHorizontal, Network, Plus, Search, Settings,
  Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Users, X, Zap
} from "lucide-react";

const nav = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "Assets", icon: Monitor, expandable: true },
  { label: "Discovery", icon: Network },
  { label: "Scans", icon: Activity, expandable: true },
  { label: "Port Scanner", icon: Network },
  { label: "Vulnerabilities", icon: ShieldAlert },
  { label: "Reports", icon: FileBarChart2 },
  { label: "CVE Monitor", icon: AlertTriangle },
  { label: "Team", icon: Users },
];

export default function Home() {
  const [active, setActive] = useState("Overview");
  const [mobileNav, setMobileNav] = useState(false);
  const [query, setQuery] = useState("");
  const [showScan, setShowScan] = useState(false);
  const [target, setTarget] = useState("");
  const [scopeAccepted, setScopeAccepted] = useState(false);
  const [notice, setNotice] = useState("");
  const [portHost, setPortHost] = useState("");
  const [portAuthorized, setPortAuthorized] = useState(false);
  const [portBusy, setPortBusy] = useState(false);
  const [portError, setPortError] = useState("");
  const [portResult, setPortResult] = useState<{host:string;resolvedAddress:string;portsChecked:number;results:{port:number;service:string;state:string}[];note:string}|null>(null);
  async function runPortAssessment() {
    setPortError(""); setPortResult(null);
    if (!portHost.trim()) { setPortError("Enter a public hostname."); return; }
    if (!portAuthorized) { setPortError("Confirm that you have permission to assess this host."); return; }
    setPortBusy(true);
    try { const response = await fetch("/api/scan/ports", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({host:portHost,authorized:true})}); const data = await response.json(); if (!response.ok) throw new Error(data.error || "Port assessment failed."); setPortResult(data); }
    catch(error) { setPortError(error instanceof Error ? error.message : "Unable to run assessment."); }
    finally { setPortBusy(false); }
  }

  function startScan() {
    if (!target.trim()) { setNotice("Enter a domain you own or are authorized to assess."); return; }
    if (!scopeAccepted) { setNotice("Confirm that you have permission to test this asset."); return; }
    setNotice("Scan request UI is ready. The authorized scanning service will be connected in the next implementation phase.");
  }

  return (
    <main className="shell">
      {mobileNav && <button className="scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
      <aside className={`sidebar ${mobileNav ? "sidebar-open" : ""}`}>
        <div className="brand"><div className="brand-mark"><Shield size={19} strokeWidth={2.7}/></div><span>BUG HUNTER <b>PRO</b></span><button className="collapse"><ChevronRight size={15}/></button></div>
        <div className="workspace"><div className="workspace-avatar">BH</div><div><strong>Security Workspace</strong><small>Personal workspace</small></div><ChevronDown size={15}/></div>
        <div className="nav-label">WORKSPACE</div>
        <nav>{nav.map(item => { const Icon = item.icon; return <button key={item.label} className={`nav-item ${active === item.label ? "active" : ""}`} onClick={() => {setActive(item.label);setMobileNav(false);}}><Icon size={17}/><span>{item.label}</span>{item.expandable && <ChevronDown className="nav-chevron" size={14}/>}</button>; })}</nav>
        <div className="sidebar-bottom">
          <button className="nav-item" onClick={() => setActive("Settings")}><Settings size={17}/><span>Settings</span></button>
          <button className="nav-item" onClick={() => setActive("Help & Support")}><CircleHelp size={17}/><span>Help & Support</span></button>
          <div className="plan-card"><div className="plan-icon"><Zap size={15}/></div><strong>Security, in focus.</strong><p>Keep your authorized assets organized and monitored.</p><button onClick={() => setShowScan(true)}>Add an asset <ArrowUpRight size={13}/></button></div>
          <div className="profile"><div className="profile-avatar">PP</div><div><strong>Workspace Admin</strong><small>Administrator</small></div><MoreHorizontal size={17}/></div>
        </div>
      </aside>

      <section className="main-area">
        <header className="topbar">
          <div className="top-left"><button className="mobile-menu" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu/></button><div className="crumb">Workspace <ChevronRight size={13}/> <strong>{active}</strong></div></div>
          <div className="top-actions"><div className="global-search"><Search size={15}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search anything..."/><kbd>⌘ K</kbd></div><button className="icon-btn" aria-label="Notifications"><Bell size={17}/><i/></button><div className="top-avatar">PP</div><button className="account">Workspace Admin <ChevronDown size={14}/></button></div>
        </header>

        <div className="content">
          <div className="page-heading"><div><div className="eyebrow"><span className="live-dot"/> SECURITY OPERATIONS</div><h1>{active === "Overview" ? "Overview" : active}</h1><p>Monitor your assets and understand your security posture.</p></div><div className="heading-actions"><button className="secondary-btn" onClick={()=>setNotice("There are no scan results to refresh yet.")}><Clock3 size={15}/> Activity</button><button className="primary-btn" onClick={()=>setShowScan(true)}><Plus size={16}/> New scan</button></div></div>

          {active === "Port Scanner" && <section className="panel port-tool"><div className="panel-head"><div><h2>TCP port assessment</h2><p>Checks a fixed set of common TCP ports on a public hostname.</p></div><span className="status-tag">BOUNDED CHECK</span></div><div className="port-form"><label htmlFor="port-host">Target hostname</label><input id="port-host" className="modal-input" value={portHost} onChange={e=>setPortHost(e.target.value)} placeholder="example.com"/><label className="consent"><input type="checkbox" checked={portAuthorized} onChange={e=>setPortAuthorized(e.target.checked)}/><span>I have explicit permission to perform this assessment on this host.</span></label><button className="primary-btn" disabled={portBusy} onClick={runPortAssessment}>{portBusy ? "Checking ports..." : "Start TCP assessment"} <ArrowUpRight size={14}/></button>{portError && <div className="notice">{portError}</div>}</div>{portResult && <div className="port-results"><div className="port-summary"><div><small>HOST</small><strong>{portResult.host}</strong></div><div><small>RESOLVED IP</small><strong>{portResult.resolvedAddress}</strong></div><div><small>PORTS CHECKED</small><strong>{portResult.portsChecked}</strong></div><div><small>OPEN PORTS</small><strong>{portResult.results.length}</strong></div></div><div className="table-wrap"><table><thead><tr><th>PORT</th><th>SERVICE</th><th>STATE</th></tr></thead><tbody>{portResult.results.length ? portResult.results.map(row=><tr key={row.port}><td>{row.port}</td><td>{row.service}</td><td><span className="open-state">OPEN</span></td></tr>) : <tr><td colSpan={3}><div className="table-empty">No open ports detected in the checked set.</div></td></tr>}</tbody></table></div><p className="port-note">{portResult.note}</p></div>}</section>}
          <div className="status-strip"><div className="status-left"><span className="status-icon"><ShieldCheck size={17}/></span><div><strong>Workspace ready</strong><span>Add an authorized asset to begin your first assessment.</span></div></div><span className="status-tag">NO ACTIVE SCANS</span></div>

          <div className="section-head"><div><h2>Security summary</h2><p>Live metrics from your workspace</p></div><button className="filter-btn"><SlidersHorizontal size={14}/> Last 30 days <ChevronDown size={13}/></button></div>
          <div className="metrics">
            <Metric icon={<Globe2 size={17}/>} label="Assets monitored" value="0" note="No assets added" tone="neutral"/>
            <Metric icon={<ShieldAlert size={17}/>} label="Open vulnerabilities" value="0" note="Awaiting first scan" tone="red"/>
            <Metric icon={<AlertTriangle size={17}/>} label="Critical findings" value="0" note="No findings recorded" tone="orange"/>
            <Metric icon={<Activity size={17}/>} label="Scans completed" value="0" note="No scan history yet" tone="green"/>
          </div>

          <div className="two-col">
            <section className="panel assets-panel"><div className="panel-head"><div><h2>Recent assets</h2><p>Domains and repositories in your workspace</p></div><button className="text-btn" onClick={()=>setActive("Assets")}>View assets <ArrowUpRight size={14}/></button></div><div className="empty-state"><div className="empty-icon"><Globe2 size={23}/></div><strong>No assets added yet</strong><p>Add a domain or repository that you own or are authorized to assess.</p><button className="secondary-btn" onClick={()=>setShowScan(true)}><Plus size={14}/> Add your first asset</button></div></section>
            <section className="panel activity-panel"><div className="panel-head"><div><h2>Recent activity</h2><p>Latest workspace events</p></div><button className="more-btn" aria-label="More activity"><MoreHorizontal size={18}/></button></div><div className="activity-empty"><div className="activity-line"><span className="activity-node"><LockKeyhole size={14}/></span><div><strong>Workspace initialized</strong><p>Your security workspace is ready to configure.</p><small>Just now</small></div></div><div className="activity-line muted"><span className="activity-node"><Code2 size={14}/></span><div><strong>Waiting for your first scan</strong><p>Scan activity will appear here.</p><small>When available</small></div></div></div></section>
          </div>

          <section className="panel findings-panel"><div className="panel-head"><div><h2>Vulnerability findings</h2><p>Review, prioritize and track identified issues</p></div><button className="filter-btn"><Search size={14}/> Search findings</button></div><div className="table-wrap"><table><thead><tr><th>SEVERITY</th><th>FINDING</th><th>ASSET</th><th>STATUS</th><th>DISCOVERED</th><th></th></tr></thead><tbody><tr><td colSpan={6}><div className="table-empty"><ShieldCheck size={19}/><span>No findings to display</span><small>Results will appear here after a completed scan.</small></div></td></tr></tbody></table></div></section>
          <footer><span>BUG HUNTER PRO <b>•</b> SECURITY OPERATIONS</span><span>Built for clarity. Designed for security.</span></footer>
        </div>
      </section>

      {showScan && <div className="modal-backdrop" onClick={()=>setShowScan(false)}><div className="modal" onClick={e=>e.stopPropagation()}><div className="modal-head"><div><div className="modal-icon"><Shield size={18}/></div><h2>Add an authorized asset</h2><p>Start by registering a domain you own or have permission to assess.</p></div><button className="icon-btn" onClick={()=>setShowScan(false)} aria-label="Close"><X size={18}/></button></div><label htmlFor="target">Domain or asset URL</label><input id="target" className="modal-input" value={target} onChange={e=>{setTarget(e.target.value);setNotice("");}} placeholder="example.com"/><label className="consent"><input type="checkbox" checked={scopeAccepted} onChange={e=>setScopeAccepted(e.target.checked)}/><span>I confirm I own this asset or have explicit authorization to assess it.</span></label>{notice && <div className="notice">{notice}</div>}<div className="modal-actions"><button className="secondary-btn" onClick={()=>setShowScan(false)}>Cancel</button><button className="primary-btn" onClick={startScan}>Continue <ArrowUpRight size={14}/></button></div><p className="modal-footnote"><LockKeyhole size={12}/> Scans will be limited to the confirmed assessment scope.</p></div></div>}
    </main>
  );
}

function Metric({icon,label,value,note,tone}:{icon:React.ReactNode;label:string;value:string;note:string;tone:string}) {
  return <div className="metric-card"><div className="metric-top"><span className={`metric-icon ${tone}`}>{icon}</span><MoreHorizontal size={17} className="metric-more"/></div><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-note">{note}</div></div>;
}
