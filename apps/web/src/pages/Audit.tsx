import { useDeferredValue, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Fingerprint, Search } from "lucide-react";
import { api, queryString, type PageResult } from "../lib/api";
import { Badge, Button, Card, DataTable, EmptyState, LoadingPanel, PageHeader, type TableColumn } from "../components/ui";

type AuditEvent = { id: string; actorLabel: string; actorRole: string; action: string; resourceType: string; resourceId: string | null; summary: string; source: string; environmentLabel: string; requestId: string | null; occurredAt: string };
const when = (value: string) => new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));

export function Audit() {
  const [search, setSearch] = useState("");
  const [action, setAction] = useState("");
  const [page, setPage] = useState(1);
  const deferredSearch = useDeferredValue(search);
  const result = useQuery({ queryKey: ["audit", deferredSearch, action, page], queryFn: () => api<PageResult<AuditEvent>>(`/api/audit-events${queryString({ search: deferredSearch, action, page, pageSize: 15 })}`), placeholderData: (previous) => previous });
  const columns: TableColumn<AuditEvent>[] = [
    { key: "occurredAt", header: "Timestamp", render: (event) => <time className="audit-time">{when(event.occurredAt)}</time> },
    { key: "actorLabel", header: "Actor", render: (event) => <span className="actor-cell"><strong>{event.actorLabel}</strong><small>{event.actorRole}</small></span> },
    { key: "action", header: "Action", render: (event) => <code className="action-code">{event.action}</code> },
    { key: "resourceType", header: "Resource", render: (event) => <span className="resource-cell"><strong>{event.resourceType}</strong><small>{event.resourceId ?? "—"}</small></span> },
    { key: "summary", header: "Activity", render: (event) => <span className="audit-summary">{event.summary}</span> },
    { key: "source", header: "Environment", render: (event) => <span className="source-cell"><Badge value={event.source === "synthetic-demo" ? "synthetic" : event.source} tone={event.source === "synthetic-demo" ? "info" : "muted"} /><small>{event.environmentLabel}</small></span> },
    { key: "requestId", header: "Request ID", render: (event) => event.requestId ? <code className="request-id">{event.requestId.slice(0, 12)}</code> : <span className="muted-value">—</span> },
  ];
  if (result.isPending) return <div className="page-stack"><PageHeader eyebrow="GOVERNANCE" title="Audit Center" description="A timestamped record of actions and configuration changes in this workspace." /><LoadingPanel /></div>;
  return <div className="page-stack">
    <PageHeader eyebrow="GOVERNANCE" title="Audit Center" description="A timestamped record of actions and configuration changes in this workspace." action={<span className="record-count"><Fingerprint size={15} />{result.data?.pagination.total ?? 0} events</span>} />
    <Card className="filters-card audit-filters"><div className="filter-search"><Search size={16} /><input type="search" aria-label="Search audit events" placeholder="Search actor, action, or activity" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} /></div><label><span>Action contains</span><input aria-label="Filter by action" type="search" placeholder="e.g. asset.update" value={action} onChange={(event) => { setAction(event.target.value); setPage(1); }} /></label></Card>
    <Card className="table-card">{result.isError ? <EmptyState title="Audit history is unavailable" description={result.error.message} action={<Button onClick={() => result.refetch()}>Retry</Button>} /> : <DataTable label="Workspace audit history" columns={columns} rows={result.data?.items ?? []} loading={result.isFetching} page={result.data?.pagination.page ?? page} totalPages={result.data?.pagination.totalPages ?? 1} total={result.data?.pagination.total ?? 0} onPageChange={setPage} emptyTitle="No matching audit events" emptyDescription="Actions and configuration changes will appear here." />}</Card>
  </div>;
}
