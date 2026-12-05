import { useDeferredValue, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink, Filter, Search, ShieldAlert } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { api, queryString, type PageResult } from "../lib/api";
import { Badge, Button, Card, DataTable, EmptyState, LoadingPanel, PageHeader, type TableColumn } from "../components/ui";

type Vulnerability = {
  id: string; cveId: string; title: string; description: string; severity: string; cvssScore: number | null; epssScore: number | null; epssScoreRaw: string | null; epssPercentileRaw: string | null; epssAsOf: string | null; epssHistory: { date: string | null; epss: string; percentile: string }[] | null; kev: boolean | null; ecosystem: string; packageName: string; affectedVersions: string; fixedVersion: string | null; affectedAssets: number; firstDiscoveredAt: string; lastUpdatedAt: string; status: string; source: string; environmentLabel: string;
};
const fmt = (value: string | null) => value ? new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value)) : "—";

export function Vulnerabilities() {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [risk, setRisk] = useState("");
  const [kev, setKev] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const [sortBy, setSortBy] = useState("lastUpdatedAt");
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("desc");
  const deferredSearch = useDeferredValue(search);
  const result = useQuery({ queryKey: ["vulnerabilities", deferredSearch, severity, risk, kev, status, page, sortBy, sortOrder], queryFn: () => api<PageResult<Vulnerability>>(`/api/vulnerabilities${queryString({ search: deferredSearch, severity, risk, kev, status, page, pageSize: 12, sortBy, sortOrder })}`), placeholderData: (previous) => previous });
  const rows = result.data?.items ?? [];
  const pagination = result.data?.pagination;
  const sort = (key: string) => { setSortOrder(sortBy === key && sortOrder === "desc" ? "asc" : "desc"); setSortBy(key); setPage(1); };
  const columns: TableColumn<Vulnerability>[] = [
    { key: "cveId", header: "Vulnerability", sortable: true, render: (v) => <Link to={`/vulnerabilities/${v.id}`} className="vuln-name-cell vuln-link"><strong>{v.cveId}</strong><small>{v.title}</small></Link> },
    { key: "severity", header: "Severity", sortable: true, render: (v) => <div className="severity-cell"><Badge value={v.severity} />{v.cvssScore != null && <span className="cvss-score">{v.cvssScore.toFixed(1)}</span>}</div> },
    { key: "epssScore", header: "EPSS probability", sortable: true, render: (v) => v.epssScoreRaw == null ? <span className="muted-value">Not yet ingested</span> : <span className="muted-value">{v.epssScoreRaw}<small>Percentile {v.epssPercentileRaw ?? "not yet ingested"}</small></span> },
    { key: "kev", header: "CISA KEV", render: (v) => v.kev == null ? <span className="muted-value">Not yet ingested</span> : <Badge value={v.kev ? "Known exploited" : "Not listed"} tone={v.kev ? "critical" : "muted"} /> },
    { key: "packageName", header: "Package", render: (v) => <span className="package-cell"><strong>{v.packageName}</strong><small>{v.ecosystem}</small></span> },
    { key: "affectedVersions", header: "Affected / fixed", render: (v) => <span className="version-cell"><code>{v.affectedVersions}</code><small>{v.fixedVersion ? `Fixed in ${v.fixedVersion}` : "No fix recorded"}</small></span> },
    { key: "affectedAssets", header: "Assets", render: (v) => <span className="table-number">{v.affectedAssets}</span> },
    { key: "firstDiscoveredAt", header: "First discovered", sortable: true, render: (v) => <span className="muted-value">{fmt(v.firstDiscoveredAt)}</span> },
    { key: "status", header: "Status", render: (v) => <Badge value={v.status} /> },
    { key: "lastUpdatedAt", header: "Updated", sortable: true, render: (v) => <span className="muted-value">{fmt(v.lastUpdatedAt)}</span> },
  ];

  return <div className="page-stack">
    <PageHeader eyebrow="RISK REGISTER" title="Vulnerability Intelligence" description="Search workspace vulnerability records, affected packages, and remediation status." action={<div className="record-count"><ShieldAlert size={15} />{pagination?.total ?? 0} records</div>} />
    <Card className="filters-card">
      <div className="filter-search"><Search size={16} /><input type="search" aria-label="Search vulnerabilities" placeholder="Search CVE, package, or title" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} /></div>
      <div className="filter-selects"><label><span>Severity</span><select aria-label="Filter by severity" value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(1); }}><option value="">All severities</option>{["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
      <label><span>Risk</span><select aria-label="Filter by risk" value={risk} onChange={(event) => { setRisk(event.target.value); setPage(1); }}><option value="">All risk scores</option>{["critical", "high", "medium", "low"].map((item) => <option key={item} value={item}>{item[0]!.toUpperCase() + item.slice(1)}</option>)}</select></label>
      <label><span>KEV</span><select aria-label="Filter by KEV" value={kev} onChange={(event) => { setKev(event.target.value); setPage(1); }}><option value="">All KEV states</option><option value="true">Known exploited</option><option value="false">Not listed</option></select></label>
      <label><span>Status</span><select aria-label="Filter by status" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}><option value="">All statuses</option>{["OPEN", "IN_PROGRESS", "RESOLVED", "ACCEPTED"].map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}</select></label>
      <span className="filter-icon"><Filter size={15} /> Filters</span></div>
    </Card>
    <Card className="table-card">
      {result.isError ? <EmptyState title="Vulnerability records are unavailable" description={result.error.message} action={<Button onClick={() => result.refetch()}>Retry</Button>} /> : <DataTable label="Vulnerability inventory" columns={columns} rows={rows} loading={result.isPending} page={pagination?.page ?? page} totalPages={pagination?.totalPages ?? 1} total={pagination?.total ?? 0} onPageChange={setPage} sortKey={sortBy} sortOrder={sortOrder} onSort={sort} emptyTitle="No vulnerabilities match" emptyDescription="Adjust the filters or search text. EPSS and KEV are empty until a source is configured and ingested." />}
    </Card>
    {rows.some((item) => item.source === "synthetic-demo") && <p className="table-note"><span className="synthetic-dot" /> Synthetic demonstration records are labeled and are not real CVEs or advisories.</p>}
  </div>;
}

export function VulnerabilityDetail() {
  const { id = "" } = useParams();
  const result = useQuery({ queryKey: ["vulnerability", id], queryFn: () => api<Vulnerability & { findings: { id: string; riskScore: number; status: string; asset: { id: string; name: string; kind: string; criticality: string; environmentLabel: string } }[] }>(`/api/vulnerabilities/${encodeURIComponent(id)}`) });
  if (result.isPending) return <LoadingPanel />;
  if (result.isError) return <EmptyState title="Vulnerability not found" description={result.error.message} action={<Link className="text-link" to="/vulnerabilities"><ArrowLeft size={14} /> Back to vulnerabilities</Link>} />;
  const v = result.data;
  return <div className="page-stack">
    <Link className="back-link" to="/vulnerabilities"><ArrowLeft size={15} /> Vulnerability Intelligence</Link>
    <PageHeader eyebrow="VULNERABILITY RECORD" title={v.cveId} description={v.title} action={<Badge value={v.status} />} />
    <Card className="detail-summary"><div className="detail-summary-left"><Badge value={v.severity} /><strong>{v.cvssScore?.toFixed(1) ?? "—"}<small>CVSS</small></strong><span className="detail-divider" /><span className="detail-title">{v.description}</span></div><div className="source-stamp"><span>Source</span><strong>{v.source}</strong><small>{v.environmentLabel} environment</small></div></Card>
    <div className="detail-grid">
      <Card><div className="section-heading"><div><span className="eyebrow">SCORING & PRIORITIZATION</span><h2>Threat context</h2></div></div><dl className="detail-list"><div><dt>EPSS probability</dt><dd>{v.epssScoreRaw ?? <span className="muted-value">Not yet ingested</span>}</dd></div><div><dt>EPSS percentile</dt><dd>{v.epssPercentileRaw ?? <span className="muted-value">Not yet ingested</span>}</dd></div>{v.epssAsOf && <div><dt>EPSS as of</dt><dd>{fmt(v.epssAsOf)}</dd></div>}<div><dt>CISA KEV</dt><dd>{v.kev == null ? <span className="muted-value">Not yet ingested</span> : <Badge value={v.kev ? "Known exploited" : "Not listed"} tone={v.kev ? "critical" : "muted"} />}</dd></div><div><dt>First discovered</dt><dd>{fmt(v.firstDiscoveredAt)}</dd></div><div><dt>Last updated</dt><dd>{fmt(v.lastUpdatedAt)}</dd></div></dl>{v.epssHistory?.length ? <details className="epss-history"><summary>EPSS history ({v.epssHistory.length} records)</summary><ul>{[...v.epssHistory].sort((a, b) => (a.date ?? "").localeCompare(b.date ?? "")).slice(-10).map((item, index) => <li key={`${item.date ?? "latest"}-${index}`}><time>{fmt(item.date)}</time><span>Probability {item.epss}</span><span>Percentile {item.percentile}</span></li>)}</ul></details> : null}</Card>
      <Card><div className="section-heading"><div><span className="eyebrow">PACKAGE DETAILS</span><h2>Affected component</h2></div></div><dl className="detail-list"><div><dt>Package</dt><dd>{v.packageName}</dd></div><div><dt>Ecosystem</dt><dd>{v.ecosystem}</dd></div><div><dt>Affected versions</dt><dd><code>{v.affectedVersions}</code></dd></div><div><dt>Fixed version</dt><dd>{v.fixedVersion ? <code>{v.fixedVersion}</code> : <span className="muted-value">No fixed version recorded</span>}</dd></div></dl></Card>
    </div>
    <Card className="table-card"><div className="section-heading"><div><span className="eyebrow">AFFECTED ASSETS</span><h2>{v.findings.length} linked finding{v.findings.length === 1 ? "" : "s"}</h2></div></div>
      {v.findings.length ? <div className="affected-assets">{v.findings.map((finding) => <Link key={finding.id} to={`/assets/${finding.asset.id}`} className="affected-asset-row"><span className="asset-type-icon"><ShieldAlert size={16} /></span><span><strong>{finding.asset.name}</strong><small>{finding.asset.kind.replaceAll("_", " ")} · {finding.asset.environmentLabel}</small></span><Badge value={finding.asset.criticality} /><span className="risk-score">Risk {finding.riskScore}</span><ExternalLink size={14} /></Link>)}</div> : <EmptyState title="No affected assets linked" description="Findings will appear here when a workspace source records affected assets." />}
    </Card>
  </div>;
}
