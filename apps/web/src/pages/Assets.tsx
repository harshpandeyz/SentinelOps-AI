import { useDeferredValue, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Boxes, CirclePlus, ExternalLink, Search, ShieldCheck, ShieldOff } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { api, queryString, type PageResult } from "../lib/api";
import { ActionMenu, Badge, Button, Card, DataTable, EmptyState, LoadingPanel, Modal, PageHeader, useToast, type TableColumn } from "../components/ui";

type Asset = { id: string; name: string; kind: string; owner: string; criticality: string; environmentLabel: string; exposure: string; authorized: boolean; authorizedAt: string | null; targetPath: string | null; targetUrl: string | null; labApproved: boolean; lastScanAt: string | null; riskScore: number; vulnerabilityCount: number; source: string; createdAt: string; updatedAt: string };
type AssetDraft = Pick<Asset, "name" | "kind" | "owner" | "criticality" | "environmentLabel" | "exposure" | "targetPath" | "targetUrl">;
const kinds = ["REPOSITORY", "CONTAINER", "APPLICATION", "CLOUD_RESOURCE"];
const criticalities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const exposures = ["INTERNET", "INTERNAL", "RESTRICTED", "UNKNOWN"];
const date = (value: string | null) => value ? new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value)) : "Never";

function AssetEditor({ asset, onClose, onSave, isPending, error }: { asset?: Asset; onClose: () => void; onSave: (draft: AssetDraft) => void; isPending: boolean; error?: string }) {
  const [draft, setDraft] = useState<AssetDraft>({ name: asset?.name ?? "", kind: asset?.kind ?? "REPOSITORY", owner: asset?.owner ?? "", criticality: asset?.criticality ?? "MEDIUM", environmentLabel: asset?.environmentLabel ?? "production", exposure: asset?.exposure ?? "UNKNOWN", targetPath: asset?.targetPath ?? "", targetUrl: asset?.targetUrl ?? "" });
  const submit = (event: FormEvent) => { event.preventDefault(); onSave(draft); };
  return <Modal title={asset ? "Edit asset" : "Add asset"} onClose={onClose}>
    <form className="form-stack modal-form" onSubmit={submit}>
      <label>Asset name<input autoFocus required maxLength={160} value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="e.g. payments-api" /></label>
      <div className="form-row"><label>Asset type<select value={draft.kind} onChange={(event) => setDraft({ ...draft, kind: event.target.value })}>{kinds.map((kind) => <option key={kind} value={kind}>{kind.replaceAll("_", " ").toLowerCase()}</option>)}</select></label><label>Criticality<select value={draft.criticality} onChange={(event) => setDraft({ ...draft, criticality: event.target.value })}>{criticalities.map((item) => <option key={item} value={item}>{item}</option>)}</select></label></div>
      <div className="form-row"><label>Owner<input maxLength={160} value={draft.owner} onChange={(event) => setDraft({ ...draft, owner: event.target.value })} placeholder="Team or person" /></label><label>Environment<input required maxLength={80} value={draft.environmentLabel} onChange={(event) => setDraft({ ...draft, environmentLabel: event.target.value })} placeholder="production" /></label></div>
      <label>Exposure<select value={draft.exposure} onChange={(event) => setDraft({ ...draft, exposure: event.target.value })}>{exposures.map((item) => <option key={item} value={item}>{item.toLowerCase()}</option>)}</select></label>
      <label>Registered local scan path<input maxLength={1024} value={draft.targetPath ?? ""} onChange={(event) => setDraft({ ...draft, targetPath: event.target.value || null })} placeholder="security-lab/fixtures/vulnerable-project" /><small>Must resolve under SCAN_ALLOWED_ROOTS. Symlink and traversal checks run before each scan.</small></label>
      <label>Registered application URL<input type="url" maxLength={2048} value={draft.targetUrl ?? ""} onChange={(event) => setDraft({ ...draft, targetUrl: event.target.value || null })} placeholder="http://host.docker.internal:3000" /><small>OWASP ZAP accepts only the exact configured local Juice Shop or DVWA lab URL.</small></label>
      <p className="form-hint"><ShieldCheck size={14} /> New assets require explicit authorization before any future scan.</p>
      {error && <div className="form-error" role="alert">{error}</div>}
      <div className="modal-actions"><Button type="button" onClick={onClose}>Cancel</Button><Button type="submit" variant="primary" disabled={isPending}>{isPending ? "Saving…" : asset ? "Save changes" : "Add asset"}</Button></div>
    </form>
  </Modal>;
}

export function Assets({ role }: { role: string }) {
  const [editor, setEditor] = useState<Asset | null | undefined>(undefined);
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState("");
  const [criticality, setCriticality] = useState("");
  const [page, setPage] = useState(1);
  const deferredSearch = useDeferredValue(search);
  const canEdit = role === "admin" || role === "analyst";
  const queryClient = useQueryClient();
  const toast = useToast();
  const assets = useQuery({ queryKey: ["assets", deferredSearch, kind, criticality, page], queryFn: () => api<PageResult<Asset>>(`/api/assets${queryString({ search: deferredSearch, kind, criticality, page, pageSize: 12 })}`), placeholderData: (previous) => previous });
  const save = useMutation({
    mutationFn: (draft: AssetDraft) => editor ? api<Asset>(`/api/assets/${editor.id}`, { method: "PATCH", body: JSON.stringify(draft) }) : api<Asset>("/api/assets", { method: "POST", body: JSON.stringify(draft) }),
    onSuccess: async (result) => { await Promise.all([queryClient.invalidateQueries({ queryKey: ["assets"] }), queryClient.invalidateQueries({ queryKey: ["dashboard"] })]); setEditor(undefined); toast(editor ? "Asset updated" : `Asset ${result.name} added`); },
    onError: (error) => toast(error.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (asset: Asset) => api<void>(`/api/assets/${asset.id}`, { method: "DELETE" }),
    onSuccess: async () => { await Promise.all([queryClient.invalidateQueries({ queryKey: ["assets"] }), queryClient.invalidateQueries({ queryKey: ["dashboard"] })]); toast("Asset deleted"); },
    onError: (error) => toast(error.message, "error"),
  });
  const authorize = useMutation({
    mutationFn: ({ asset, labApproved = false }: { asset: Asset; labApproved?: boolean }) => api<Asset>(`/api/assets/${asset.id}/authorization`, { method: "PATCH", body: JSON.stringify({ authorized: !asset.authorized, targetPath: asset.targetPath, targetUrl: asset.targetUrl, labApproved }) }),
    onSuccess: async (asset) => { await queryClient.invalidateQueries({ queryKey: ["assets"] }); toast(asset.authorized ? "Asset authorized for future scans" : "Asset authorization removed"); },
    onError: (error) => toast(error.message, "error"),
  });
  const columns: TableColumn<Asset>[] = [
    { key: "name", header: "Asset", render: (asset) => <Link className="asset-name-link" to={`/assets/${asset.id}`}><span className="asset-type-icon"><Boxes size={15} /></span><span><strong>{asset.name}</strong><small>{asset.kind.replaceAll("_", " ").toLowerCase()}</small></span></Link> },
    { key: "owner", header: "Owner", render: (asset) => <span>{asset.owner || <span className="muted-value">Unassigned</span>}</span> },
    { key: "criticality", header: "Criticality", render: (asset) => <Badge value={asset.criticality} /> },
    { key: "environmentLabel", header: "Environment", render: (asset) => <span className="environment-text">{asset.environmentLabel}</span> },
    { key: "exposure", header: "Exposure", render: (asset) => <span className="exposure-label">{asset.exposure.toLowerCase()}</span> },
    { key: "vulnerabilityCount", header: "Findings", render: (asset) => <span className="table-number">{asset.vulnerabilityCount}</span> },
    { key: "riskScore", header: "Risk score", render: (asset) => <span className="table-number">{asset.riskScore}</span> },
    { key: "lastScanAt", header: "Last scan", render: (asset) => <span className="muted-value">{date(asset.lastScanAt)}</span> },
    { key: "authorized", header: "Scan authorization", render: (asset) => <span><Badge value={asset.authorized ? "Authorized" : "Not authorized"} tone={asset.authorized ? "success" : "muted"} /><small className="ops-subline">{asset.labApproved ? "Local DAST lab approved" : asset.targetPath ? "Path registered" : "Target not registered"}</small></span> },
    { key: "actions", header: "", render: (asset) => canEdit ? <ActionMenu label={`Actions for ${asset.name}`}><button onClick={() => setEditor(asset)}>Edit details</button><button onClick={() => authorize.mutate({ asset })}>{asset.authorized ? <><ShieldOff size={14} /> Remove authorization</> : <><ShieldCheck size={14} /> Authorize for scans</>}</button>{asset.targetUrl && <button onClick={() => { if (window.confirm(`Authorize ${asset.targetUrl} as the explicitly approved local DAST lab target? The scanner will still enforce the configured host and port.`)) authorize.mutate({ asset: { ...asset, authorized: false }, labApproved: true }); }}>Approve local DAST lab target</button>}<button className="menu-danger" onClick={() => { if (window.confirm(`Delete ${asset.name}? This also removes its linked findings and scan history.`)) remove.mutate(asset); }}>Delete asset</button></ActionMenu> : <span className="muted-value">—</span> },
  ];
  const pageData = assets.data?.pagination;

  return <div className="page-stack">
    <PageHeader eyebrow="INVENTORY" title="Asset Inventory" description="Register repositories, containers, applications, and cloud resources." action={canEdit && <Button variant="primary" onClick={() => setEditor(null)}><CirclePlus size={16} /> Add asset</Button>} />
    <Card className="filters-card asset-filters"><div className="filter-search"><Search size={16} /><input type="search" aria-label="Search assets" placeholder="Search name or owner" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} /></div><div className="filter-selects"><label><span>Type</span><select aria-label="Filter assets by type" value={kind} onChange={(event) => { setKind(event.target.value); setPage(1); }}><option value="">All types</option>{kinds.map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}</select></label><label><span>Criticality</span><select aria-label="Filter assets by criticality" value={criticality} onChange={(event) => { setCriticality(event.target.value); setPage(1); }}><option value="">All levels</option>{criticalities.map((item) => <option key={item} value={item}>{item}</option>)}</select></label></div></Card>
    <Card className="table-card">{assets.isError ? <EmptyState title="Assets are unavailable" description={assets.error.message} action={<Button onClick={() => assets.refetch()}>Retry</Button>} /> : <DataTable label="Asset inventory" columns={columns} rows={assets.data?.items ?? []} loading={assets.isPending} page={pageData?.page ?? page} totalPages={pageData?.totalPages ?? 1} total={pageData?.total ?? 0} onPageChange={setPage} emptyTitle="No assets registered" emptyDescription="Add an asset to establish ownership and authorization before future scans." />}</Card>
    <div className="asset-footer-note"><ShieldCheck size={14} /> Register a local path under an allowed scan root before authorizing repository scans. DAST authorization is restricted to the explicitly approved local security lab.</div>
    {editor !== undefined && <AssetEditor key={editor?.id ?? "new"} asset={editor ?? undefined} onClose={() => setEditor(undefined)} onSave={(draft) => save.mutate(draft)} isPending={save.isPending} error={save.error?.message} />}
  </div>;
}

export function AssetDetail() {
  const { id = "" } = useParams();
  const result = useQuery({ queryKey: ["asset", id], queryFn: () => api<Asset & { findings: { id: string; status: string; riskScore: number; lastSeenAt: string; vulnerability: { id: string; cveId: string; title: string; severity: string } | null }[]; scans: { id: string; scanner: string; status: string; createdAt: string; completedAt: string | null; errorMessage: string | null }[] }>(`/api/assets/${encodeURIComponent(id)}`) });
  if (result.isPending) return <LoadingPanel />;
  if (result.isError) return <EmptyState title="Asset not found" description={result.error.message} action={<Link to="/assets" className="text-link"><ArrowLeft size={14} /> Back to inventory</Link>} />;
  const asset = result.data;
  return <div className="page-stack">
    <Link to="/assets" className="back-link"><ArrowLeft size={15} /> Asset Inventory</Link>
    <PageHeader eyebrow={`${asset.kind.replaceAll("_", " ")} · ${asset.environmentLabel}`} title={asset.name} description={asset.owner ? `Owned by ${asset.owner}` : "Owner not assigned"} action={<Badge value={asset.criticality} />} />
    <div className="detail-grid asset-detail-grid"><Card><div className="section-heading"><div><span className="eyebrow">ASSET PROFILE</span><h2>Exposure & authorization</h2></div><Boxes size={17} /></div><dl className="detail-list"><div><dt>Exposure</dt><dd>{asset.exposure.toLowerCase()}</dd></div><div><dt>Scan authorization</dt><dd><Badge value={asset.authorized ? "Authorized" : "Not authorized"} tone={asset.authorized ? "success" : "muted"} /></dd></div><div><dt>Registered path</dt><dd>{asset.targetPath || "Not set"}</dd></div><div><dt>Registered URL</dt><dd>{asset.targetUrl || "Not set"}</dd></div><div><dt>Local lab approval</dt><dd>{asset.labApproved ? "Approved" : "Not approved"}</dd></div><div><dt>Authorized at</dt><dd>{date(asset.authorizedAt)}</dd></div><div><dt>Last scan</dt><dd>{date(asset.lastScanAt)}</dd></div><div><dt>Recorded source</dt><dd>{asset.source}</dd></div><div><dt>Risk score</dt><dd>{asset.riskScore}</dd></div></dl></Card><Card><div className="section-heading"><div><span className="eyebrow">FINDINGS</span><h2>{asset.findings.length} linked finding{asset.findings.length === 1 ? "" : "s"}</h2></div><ShieldCheck size={17} /></div>{asset.findings.length ? <div className="affected-assets">{asset.findings.map((finding) => finding.vulnerability ? <Link className="affected-asset-row" key={finding.id} to={`/vulnerabilities/${finding.vulnerability.id}`}><span className="asset-type-icon"><ShieldCheck size={15} /></span><span><strong>{finding.vulnerability.cveId}</strong><small>{finding.vulnerability.title}</small></span><Badge value={finding.vulnerability.severity} /><span className="risk-score">Risk {finding.riskScore}</span><ExternalLink size={14} /></Link> : <div className="affected-asset-row" key={finding.id}><span className="asset-type-icon"><ShieldCheck size={15} /></span><span><strong>Scanner finding</strong><small>Risk {finding.riskScore} · {finding.status}</small></span></div>)}</div> : <EmptyState title="No findings recorded" description="Findings appear after a source or scan records them." />}</Card></div>
    <Card className="table-card"><div className="section-heading"><div><span className="eyebrow">SCAN HISTORY</span><h2>Recent scans</h2></div></div>{asset.scans.length ? <div className="scan-list">{asset.scans.map((scan) => <div className="scan-row" key={scan.id}><span><strong>{scan.scanner}</strong><small>{date(scan.createdAt)}</small></span><Badge value={scan.status} /><span>{scan.completedAt ? date(scan.completedAt) : "—"}</span>{scan.errorMessage && <span className="form-error">{scan.errorMessage}</span>}</div>)}</div> : <EmptyState title="No scan history" description="Scan history appears after an installed scanner runs against this explicitly authorized asset." />}</Card>
  </div>;
}
