import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FlaskConical, Play, RefreshCw } from "lucide-react";
import { api, type PageResult } from "../lib/api";
import { Badge, Button, Card, DataTable, EmptyState, LoadingPanel, PageHeader, StatTile, type TableColumn, useToast } from "../components/ui";

type Result = { id: string; metric: string; value: number | null; details: Record<string, unknown> | null; createdAt: string };
type Run = { id: string; name: string; status: string; startedAt: string | null; completedAt: string | null; createdAt: string; source: string; environmentLabel: string; results: Result[] };
type MetricResponse = { runId: string | null; completedAt: string | null; metrics: Result[] };
const scenarioRows = (run: Run) => run.results.filter((result) => result.metric.startsWith("scenario:")).map((result) => ({ ...result, id: result.id, outcome: String(result.details?.outcome ?? "UNKNOWN") }));
const text = (value: unknown) => typeof value === "string" ? value : value === null || value === undefined ? "No data" : JSON.stringify(value);
const fmtMetric = (metric: Result | undefined) => {
  if (!metric || metric.value === null) return "No data";
  if (["precision", "recall", "false_positive_rate", "agent_completion_rate", "tool_success_rate", "tool_failure_rate", "remediation_verification_success_rate", "human_approval_frequency"].includes(metric.metric)) return `${(metric.value * 100).toFixed(1)}%`;
  if (["mttd_ms", "mttr_ms"].includes(metric.metric)) return `${(metric.value / 1000).toFixed(2)} s`;
  return String(metric.value);
};

export function EvaluationCenter() {
  const [selectedId, setSelectedId] = useState("");
  const queryClient = useQueryClient();
  const toast = useToast();
  const runs = useQuery({ queryKey: ["evaluations"], queryFn: () => api<PageResult<Run>>("/api/evaluations?page=1&pageSize=30"), refetchInterval: 2500 });
  const metrics = useQuery({ queryKey: ["evaluation-metrics"], queryFn: () => api<MetricResponse>("/api/evaluations/metrics") });
  const runMutation = useMutation({ mutationFn: () => api<Run>("/api/evaluations", { method: "POST", body: "{}" }), onSuccess: async (run) => { setSelectedId(run.id); await Promise.all([queryClient.invalidateQueries({ queryKey: ["evaluations"] }), queryClient.invalidateQueries({ queryKey: ["evaluation-metrics"] })]); toast("15-scenario evaluation queued"); }, onError: (error) => toast(error.message, "error") });
  const selected = runs.data?.items.find((run) => run.id === selectedId) ?? runs.data?.items[0];
  const metricMap = useMemo(() => new Map((metrics.data?.metrics ?? []).map((metric) => [metric.metric, metric])), [metrics.data]);
  const runColumns: TableColumn<Run>[] = [
    { key: "run", header: "Evaluation run", render: (run) => <button className="ops-inline-button" onClick={() => setSelectedId(run.id)}><strong>{run.name}</strong><small>{run.id.slice(0, 12)}</small></button> },
    { key: "status", header: "Status", render: (run) => <Badge value={run.status} /> },
    { key: "outcomes", header: "Passed / failed / skipped", render: (run) => { const rows = scenarioRows(run); return <span>{rows.filter((row) => row.outcome === "PASSED").length} / {rows.filter((row) => row.outcome === "FAILED").length} / {rows.filter((row) => row.outcome === "SKIPPED").length}</span>; } },
    { key: "date", header: "Completed", render: (run) => <time className="muted-value">{run.completedAt ? new Date(run.completedAt).toLocaleString() : "Running"}</time> },
    { key: "source", header: "Data", render: (run) => <span>{run.source}<small className="ops-subline">{run.environmentLabel}</small></span> },
  ];
  const resultColumns: TableColumn<ReturnType<typeof scenarioRows>[number]>[] = [
    { key: "scenario", header: "Scenario", render: (result) => <div className="ops-record-title"><strong>{String(result.details?.title ?? result.metric.slice(9))}</strong><small>{result.metric}</small></div> },
    { key: "outcome", header: "Result", render: (result) => <Badge value={result.outcome} tone={result.outcome === "PASSED" ? "success" : result.outcome === "FAILED" ? "critical" : "warning"} /> },
    { key: "expected", header: "Expected", render: (result) => <span className="eval-value">{text(result.details?.expected)}</span> },
    { key: "actual", header: "Actual", render: (result) => <span className="eval-value">{text(result.details?.actual)}{result.details?.reason ? <small className="ops-subline">{String(result.details.reason)}</small> : null}</span> },
    { key: "duration", header: "Duration", render: (result) => <span>{typeof result.details?.durationMs === "number" ? `${result.details.durationMs} ms` : "—"}</span> },
  ];

  async function downloadReport() {
    if (!selected) return;
    try {
      const report = await api<Run>(`/api/evaluations/${selected.id}/report`);
      const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
      const anchor = document.createElement("a"); anchor.href = url; anchor.download = `sentinelops-evaluation-${selected.id}.json`; anchor.click(); URL.revokeObjectURL(url);
    } catch (error) { toast(error instanceof Error ? error.message : "Evaluation report could not be downloaded", "error"); }
  }

  if (runs.isPending || metrics.isPending) return <LoadingPanel label="Loading stored evaluation records" />;
  if (runs.isError || metrics.isError) return <EmptyState title="Evaluation data is unavailable" description={(runs.error ?? metrics.error)?.message ?? "API request failed"} action={<Button onClick={() => { void runs.refetch(); void metrics.refetch(); }}><RefreshCw size={14} />Retry</Button>} />;
  const metricTile = (key: string, label: string, note: string) => <StatTile label={label} value={fmtMetric(metricMap.get(key))} note={note} icon={<FlaskConical size={16} />} />;
  return <div className="page-stack">
    <PageHeader eyebrow="MEASURED FROM STORED RUNS" title="Evaluation Center" description="Scenario outcomes, tool traces, and metrics computed only from persisted evaluation records." action={<Button variant="primary" disabled={runMutation.isPending} onClick={() => runMutation.mutate()}><Play size={14} />{runMutation.isPending ? "Queueing…" : "Run evaluation"}</Button>} />
    <div className="ops-note"><FlaskConical size={16} /><span>Scenarios that need unavailable tools, credentials, or a human checkpoint are recorded as skipped with a reason. Missing metric samples show “No data.”</span></div>
    {runMutation.isError && <p className="ops-error-text" role="alert">{runMutation.error.message}</p>}
    <div className="stats-grid evaluation-metrics">
      {metricTile("precision", "Precision", "TP / (TP + FP)")}{metricTile("false_positive_rate", "False-positive rate", "FP / (FP + TN)")}{metricTile("mttd_ms", "Detection latency", "Mean persisted scan duration")}{metricTile("mttr_ms", "MTTR", "Detection to completed remediation")}{metricTile("remediation_verification_success_rate", "Remediation success", "Verified / evaluated remediations")}{metricTile("agent_completion_rate", "Agent reliability", "Resolved / evaluated workflows")}{metricTile("tool_failure_rate", "Tool failure rate", "Failed / attempted persisted tools")}{metricTile("human_approval_frequency", "Human intervention", "Approvals / evaluated remediation attempts")}
    </div>
    <Card className="evaluation-runs-card"><div className="section-heading"><div><span className="eyebrow">RUN HISTORY</span><h2>Benchmark comparison across runs</h2></div>{selected && <Button onClick={() => void downloadReport()}><Download size={14} />Download report</Button>}</div>{runs.data.items.length ? <DataTable label="Evaluation benchmark runs" columns={runColumns} rows={runs.data.items} emptyTitle="No evaluation runs" emptyDescription="Queue the suite to start." /> : <EmptyState title="No evaluation records yet" description="Run evaluation to execute available scenarios and store skipped reasons for unavailable prerequisites." />}</Card>
    {selected && <Card className="evaluation-results-card"><div className="section-heading"><div><span className="eyebrow">EXPECTED VS ACTUAL</span><h2>{selected.name}</h2></div><Badge value={selected.status} /></div><DataTable label="Evaluation scenario results" columns={resultColumns} rows={scenarioRows(selected)} loading={selected.status === "RUNNING" || selected.status === "QUEUED"} emptyTitle="No scenario results yet" emptyDescription="Results are stored after the worker runs each scenario." /></Card>}
  </div>;
}
