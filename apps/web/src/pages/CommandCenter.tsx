import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Activity, AlertOctagon, ArrowUpRight, Boxes, Bug, CircleCheck, Clock3, ShieldCheck } from "lucide-react";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../lib/api";
import { Badge, Card, EmptyState, LoadingPanel, PageHeader, StatTile } from "../components/ui";

type DashboardData = {
  posture: { score: number; formula: string };
  totals: { assets: number; vulnerabilities: number; critical: number; high: number; openIncidents: number; openFindings: number };
  remediationCompletionRate: number | null;
  riskDistribution: { critical: number; high: number; other: number };
  discoveryTrend: { date: string; count: number }[];
  remediationTrend: { date: string; count: number }[];
  assetExposure: { exposure: string; count: number }[];
  recentActivity: { id: string; actorLabel: string; action: string; resourceType: string; summary: string; occurredAt: string; source: string; environmentLabel: string }[];
  dataLabel: { source: string; environment: string };
  agentHealth: { worker: "ready" | "stopped" | "unknown"; source: string; heartbeatTtlMs: number };
};

const severityColors = ["#ef646a", "#f2b95d", "#4387f4"];
const exposureColor: Record<string, string> = { INTERNET: "#50b7cf", INTERNAL: "#5184ee", RESTRICTED: "#3fbd91", UNKNOWN: "#66707d" };
const dateLabel = (value: string) => new Intl.DateTimeFormat("en", { weekday: "short" }).format(new Date(`${value}T12:00:00`));

export function CommandCenter() {
  const dashboard = useQuery({ queryKey: ["dashboard"], queryFn: () => api<DashboardData>("/api/dashboard") });
  if (dashboard.isPending) return <LoadingPanel />;
  if (dashboard.isError) return <EmptyState title="Dashboard data is unavailable" description={dashboard.error.message} action={<button className="text-button" onClick={() => dashboard.refetch()}>Retry request</button>} />;
  const data = dashboard.data;
  const risk = [{ name: "Critical", value: data.riskDistribution.critical }, { name: "High", value: data.riskDistribution.high }, { name: "Other", value: data.riskDistribution.other }];
  const exposure = data.assetExposure;
  const hasRisk = risk.some((row) => row.value > 0);

  return <div className="page-stack">
    <PageHeader eyebrow="SECURITY OVERVIEW" title="Command Center" description="A live view of your workspace’s assets, risk, and remediation activity." action={<span className="live-indicator"><span className="status-dot" /> Data from this workspace</span>} />
    <div className="stats-grid">
      <StatTile label="Total assets" value={data.totals.assets.toLocaleString()} note="Across registered asset types" icon={<Boxes size={17} />} />
      <StatTile label="Total vulnerabilities" value={data.totals.vulnerabilities.toLocaleString()} note={`${data.totals.openFindings} open findings`} icon={<Bug size={17} />} />
      <StatTile label="Critical & high" value={(data.totals.critical + data.totals.high).toLocaleString()} note={`${data.totals.critical} critical · ${data.totals.high} high`} accent="risk" icon={<AlertOctagon size={17} />} />
      <StatTile label="Open incidents" value={data.totals.openIncidents.toLocaleString()} note="Investigations currently open" icon={<Activity size={17} />} />
    </div>

    <Card className="agent-health-card"><div className="section-heading"><div><span className="eyebrow">WORKER HEARTBEAT</span><h2>Agent execution health</h2></div><Activity size={17} /></div><div className="agent-health-row"><Badge value={data.agentHealth.worker} tone={data.agentHealth.worker === "ready" ? "success" : data.agentHealth.worker === "stopped" ? "critical" : "muted"} /><span>Redis heartbeat · {data.agentHealth.source} · expires after {Math.round(data.agentHealth.heartbeatTtlMs / 1000)} seconds</span></div></Card>

    <div className="overview-grid">
      <Card className="posture-card">
        <div className="section-heading"><div><span className="eyebrow">SECURITY POSTURE</span><h2>Workspace risk posture</h2></div><ShieldCheck size={18} /></div>
        <div className="posture-content"><div className="posture-score"><div className="score-ring" style={{ "--score": `${data.posture.score * 3.6}deg` } as React.CSSProperties}><div><strong>{data.posture.score}</strong><span>/ 100</span></div></div></div><div className="posture-copy"><Badge tone={data.posture.score >= 80 ? "success" : data.posture.score >= 50 ? "warning" : "critical"}>{data.posture.score >= 80 ? "Elevated" : data.posture.score >= 50 ? "Needs attention" : "High risk"}</Badge><p>Derived from open critical and high-risk findings.</p><small>{data.posture.formula}</small></div></div>
      </Card>
      <Card className="completion-card">
        <div className="section-heading"><div><span className="eyebrow">REMEDIATION</span><h2>Completion rate</h2></div><CircleCheck size={18} /></div>
        {data.remediationCompletionRate === null ? <div className="completion-empty"><div className="completion-icon"><Clock3 size={18} /></div><strong>No remediation tickets yet</strong><span>The completion rate appears when tickets are recorded.</span></div> : <div className="completion-content"><strong>{data.remediationCompletionRate}<span>%</span></strong><div className="progress-track"><span style={{ width: `${data.remediationCompletionRate}%` }} /></div><small>Completed remediation tickets in this workspace</small></div>}
      </Card>
    </div>

    <div className="chart-grid">
      <Card className="chart-card"><div className="section-heading"><div><span className="eyebrow">LAST 7 DAYS</span><h2>Discovery & remediation trend</h2></div><span className="chart-legend"><i className="legend-blue" /> Discovered <i className="legend-green" /> Remediated</span></div>
        <div className="chart-area">{data.discoveryTrend.every((point) => point.count === 0) && data.remediationTrend.every((point) => point.count === 0) ? <div className="chart-empty">No discovery or remediation events in this time range.</div> : <ResponsiveContainer width="100%" height="100%"><AreaChart data={data.discoveryTrend.map((point, index) => ({ date: point.date, discovered: point.count, remediated: data.remediationTrend[index]?.count ?? 0 }))} margin={{ top: 12, right: 8, left: -18, bottom: 0 }}><defs><linearGradient id="discoveryFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#4c8dff" stopOpacity={0.22} /><stop offset="90%" stopColor="#4c8dff" stopOpacity={0} /></linearGradient><linearGradient id="remediationFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#41c697" stopOpacity={0.16} /><stop offset="90%" stopColor="#41c697" stopOpacity={0} /></linearGradient></defs><CartesianGrid stroke="#252b33" vertical={false} /><XAxis dataKey="date" tickFormatter={dateLabel} stroke="#68717d" tickLine={false} axisLine={false} fontSize={11} /><YAxis allowDecimals={false} stroke="#68717d" tickLine={false} axisLine={false} fontSize={11} /><Tooltip contentStyle={{ background: "#14171c", border: "1px solid #303741", borderRadius: 8, color: "#f2f4f7" }} labelFormatter={(value) => new Date(`${value}T12:00:00`).toLocaleDateString()} /><Area type="monotone" dataKey="discovered" name="Discovered" stroke="#4c8dff" strokeWidth={2} fill="url(#discoveryFill)" /><Area type="monotone" dataKey="remediated" name="Remediated" stroke="#41c697" strokeWidth={2} fill="url(#remediationFill)" /></AreaChart></ResponsiveContainer>}</div>
      </Card>
      <Card className="risk-card"><div className="section-heading"><div><span className="eyebrow">OPEN FINDINGS</span><h2>Risk distribution</h2></div><ArrowUpRight size={17} /></div>
        {hasRisk ? <div className="risk-chart"><ResponsiveContainer width="54%" height="100%"><PieChart><Pie data={risk} dataKey="value" innerRadius={49} outerRadius={67} paddingAngle={4} stroke="none">{risk.map((_, index) => <Cell key={index} fill={severityColors[index]} />)}</Pie><Tooltip contentStyle={{ background: "#14171c", border: "1px solid #303741", borderRadius: 8 }} /></PieChart></ResponsiveContainer><div className="risk-legend">{risk.map((item, index) => <div key={item.name}><span><i style={{ background: severityColors[index] }} />{item.name}</span><strong>{item.value}</strong></div>)}</div></div> : <div className="chart-empty">No open findings are recorded.</div>}
      </Card>
    </div>

    <div className="bottom-grid">
      <Card className="exposure-card"><div className="section-heading"><div><span className="eyebrow">ASSET INVENTORY</span><h2>Asset exposure</h2></div><Boxes size={17} /></div>
        {exposure.length ? <div className="exposure-list">{exposure.map((item) => <div className="exposure-row" key={item.exposure}><span className="exposure-name"><i style={{ background: exposureColor[item.exposure] }} />{item.exposure.toLowerCase().replaceAll("_", " ")}</span><div className="exposure-bar"><span style={{ width: `${data.totals.assets ? (item.count / data.totals.assets) * 100 : 0}%`, background: exposureColor[item.exposure] }} /></div><strong>{item.count}</strong></div>)}</div> : <div className="compact-empty">No assets registered.</div>}
      </Card>
      <Card className="activity-card"><div className="section-heading"><div><span className="eyebrow">AUDIT TRAIL</span><h2>Recent activity</h2></div><Link to="/audit" className="text-link">View all <ArrowUpRight size={13} /></Link></div>
        {data.recentActivity.length ? <div className="activity-list">{data.recentActivity.slice(0, 5).map((event) => <div key={event.id} className="activity-row"><span className={`activity-icon ${event.source === "synthetic-demo" ? "activity-demo" : ""}`}>{event.source === "synthetic-demo" ? <ShieldCheck size={14} /> : <Activity size={14} />}</span><span className="activity-copy"><strong>{event.summary}</strong><small>{event.actorLabel} · {event.resourceType}</small></span><time>{new Intl.DateTimeFormat("en", { month: "short", day: "numeric" }).format(new Date(event.occurredAt))}</time></div>)}</div> : <EmptyState title="No recent activity" description="Workspace events will appear here as actions are recorded." />}
      </Card>
    </div>
  </div>;
}
