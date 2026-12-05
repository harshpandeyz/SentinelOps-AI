import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, CircleHelp, KeyRound, Settings2, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { Badge, Button, Card, EmptyState, LoadingPanel, Modal, PageHeader, useToast } from "../components/ui";

type Integration = { provider: string; enabled: boolean; connectionStatus: string; config: Record<string, unknown>; hasSecret: boolean; lastCheckedAt: string | null; updatedAt: string | null };
type IntegrationDraft = { enabled: boolean; secret: string };
const providers = [
  ["GITHUB", "GitHub", "Repository and source-control context", "github"],
  ["NVD", "NVD", "National Vulnerability Database records", "database"],
  ["CISA_KEV", "CISA KEV", "Known Exploited Vulnerabilities catalog", "catalog"],
  ["EPSS", "EPSS", "Exploit prediction probability data", "signal"],
  ["OSV", "OSV", "Open Source Vulnerabilities advisories", "advisory"],
  ["SEMGREP", "Semgrep", "Static application security testing", "scanner"],
  ["TRIVY", "Trivy", "Container and dependency scanning", "scanner"],
  ["OWASP_ZAP", "OWASP ZAP", "Dynamic web application scanning", "scanner"],
  ["GITLEAKS", "Gitleaks", "Secret detection in source repositories", "scanner"],
  ["LLM", "LLM provider", "Provider settings for optional natural-language analysis", "provider"],
  ["NOTIFICATIONS", "Notifications", "Outbound notification delivery settings", "delivery"],
] as const;

function IntegrationEditor({ integration, onClose, onSave, pending, error }: { integration: Integration; onClose: () => void; onSave: (draft: IntegrationDraft) => void; pending: boolean; error?: string }) {
  const [draft, setDraft] = useState<IntegrationDraft>({ enabled: integration.enabled, secret: "" });
  const submit = (event: FormEvent) => { event.preventDefault(); onSave(draft); };
  return <Modal title={`Configure ${providers.find(([key]) => key === integration.provider)?.[1] ?? integration.provider}`} onClose={onClose}>
    <form className="form-stack modal-form" onSubmit={submit}>
      <p className="form-intro">Credentials are encrypted when saved. The secret value is never returned by the API.</p>
      <label className="toggle-field"><span><strong>Enable integration</strong><small>Enabling records the setup state. Connector health is not tested in this stage.</small></span><input type="checkbox" checked={draft.enabled} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /></label>
      <label>Secret credential<input type="password" autoComplete="new-password" maxLength={4096} value={draft.secret} onChange={(event) => setDraft({ ...draft, secret: event.target.value })} placeholder={integration.hasSecret ? "Saved securely · leave blank to keep" : "Enter secret (optional)"} /></label>
      {integration.hasSecret && <p className="secret-present"><KeyRound size={14} /> A secret is stored; its value cannot be viewed.</p>}
      {error && <div role="alert" className="form-error">{error}</div>}
      <div className="modal-actions"><Button type="button" onClick={onClose}>Cancel</Button><Button type="submit" variant="primary" disabled={pending}>{pending ? "Saving…" : "Save configuration"}</Button></div>
    </form>
  </Modal>;
}

export function Integrations({ role }: { role: string }) {
  const canManage = role === "admin";
  const [editing, setEditing] = useState<Integration | null>(null);
  const queryClient = useQueryClient();
  const toast = useToast();
  const integrations = useQuery({ queryKey: ["integrations"], queryFn: () => api<{ items: Integration[] }>("/api/integrations") });
  const save = useMutation({
    mutationFn: ({ provider, draft }: { provider: string; draft: IntegrationDraft }) => api<Integration>(`/api/integrations/${provider}`, { method: "PUT", body: JSON.stringify({ enabled: draft.enabled, config: {}, ...(draft.secret ? { secret: draft.secret } : {}) }) }),
    onSuccess: async (integration) => { await queryClient.invalidateQueries({ queryKey: ["integrations"] }); setEditing(null); toast(`${integration.provider.replaceAll("_", " ")} configuration saved`); },
    onError: (error) => toast(error.message, "error"),
  });
  useEffect(() => { if (integrations.isError) toast(integrations.error.message, "error"); }, [integrations.isError, integrations.error, toast]);
  if (integrations.isPending) return <div className="page-stack"><PageHeader eyebrow="CONNECTIONS" title="Integrations & Settings" description="Configure source credentials and workspace connections." /><LoadingPanel /></div>;
  if (integrations.isError) return <EmptyState title="Integration settings are unavailable" description={integrations.error.message} action={<Button onClick={() => integrations.refetch()}>Retry</Button>} />;
  const byKey = new Map(integrations.data.items.map((item) => [item.provider, item]));

  return <div className="page-stack">
    <PageHeader eyebrow="CONNECTIONS" title="Integrations & Settings" description="Configure supported credentials and inspect real connector status." action={<span className="record-count"><ShieldCheck size={15} />Secrets write-only</span>} />
    <div className="integration-note"><CircleHelp size={16} /><span><strong>Connection status follows real connector runs.</strong> GitHub and optional NVD credentials are encrypted and write-only. Public threat sources run from Threat Intelligence; scanner availability is checked on Security Scanning. The LLM adapter reads its provider settings from environment variables.</span></div>
    <div className="integration-grid">{providers.map(([key, name, description, category]) => {
      const integration = byKey.get(key) ?? { provider: key, enabled: false, connectionStatus: "NOT_CONFIGURED", config: {}, hasSecret: false, lastCheckedAt: null, updatedAt: null };
      const canConfigureProvider = canManage && (key === "GITHUB" || key === "NVD");
      const setup = key === "LLM" ? "Set LLM_PROVIDER, LLM_BASE_URL, LLM_API_KEY, and LLM_MODEL in the local environment." : ["CISA_KEV", "EPSS", "OSV"].includes(key) ? "Sync state appears in Threat Intelligence." : ["SEMGREP", "TRIVY", "OWASP_ZAP", "GITLEAKS"].includes(key) ? "Availability and install guidance appear on Security Scanning." : key === "NOTIFICATIONS" ? "Outbound notification delivery is not implemented in this stage." : "";
      return <Card className="integration-card" key={key}>
        <div className="integration-card-top"><span className={`integration-logo logo-${category}`}>{key === "GITHUB" ? "GH" : key === "NVD" ? "NVD" : key === "CISA_KEV" ? "KEV" : key === "OWASP_ZAP" ? "ZAP" : name.slice(0, 2).toUpperCase()}</span><Badge value={integration.connectionStatus} /><span className="integration-menu" aria-label={integration.enabled ? "Integration enabled" : "Integration disabled"} title={integration.enabled ? "Enabled" : "Disabled"}>{integration.enabled ? <Activity size={15} /> : <CircleHelp size={15} />}</span></div>
        <div className="integration-card-title"><h2>{name}</h2><p>{description}</p></div>
        <div className="integration-meta"><span><span className={`integration-state-dot ${integration.connectionStatus === "CONNECTED" ? "state-good" : integration.connectionStatus === "ERROR" ? "state-error" : ""}`} />{integration.connectionStatus === "NOT_CONFIGURED" ? "Not configured" : integration.connectionStatus === "PENDING_CREDENTIALS" ? "Pending credentials" : integration.connectionStatus === "PENDING_VERIFICATION" ? "Pending verification" : integration.connectionStatus.toLowerCase()}</span>{integration.hasSecret && <span className="secret-chip"><KeyRound size={12} /> Secret stored</span>}</div>
        {setup && <div className="integration-endpoint">{setup}</div>}
        <div className="integration-card-bottom"><span>{integration.updatedAt ? `Updated ${new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(integration.updatedAt))}` : "No configuration saved"}</span>{canConfigureProvider ? <Button className="configure-button" onClick={() => setEditing(integration)}><Settings2 size={14} /> Configure</Button> : <span className="muted-value">{setup ? "Status only" : "Read only"}</span>}</div>
      </Card>;
    })}</div>
    {!canManage && <p className="asset-footer-note">Only workspace administrators can change integration settings.</p>}
    {editing && <IntegrationEditor integration={editing} onClose={() => setEditing(null)} onSave={(draft) => save.mutate({ provider: editing.provider, draft })} pending={save.isPending} error={save.error?.message} />}
  </div>;
}
