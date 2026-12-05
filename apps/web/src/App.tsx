import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { ApiError, api } from "./lib/api";
import { AppShell, type UserIdentity, type WorkspaceIdentity } from "./components/shell";
import { ErrorBoundary } from "./components/error-boundary";
import { ToastProvider, LoadingPanel, EmptyState, Button } from "./components/ui";
import { Login } from "./pages/Login";
import { CommandCenter } from "./pages/CommandCenter";
import { Vulnerabilities, VulnerabilityDetail } from "./pages/Vulnerabilities";
import { AssetDetail, Assets } from "./pages/Assets";
import { Audit } from "./pages/Audit";
import { Integrations } from "./pages/Integrations";
import { EvaluationCenter } from "./pages/Evaluation";
import { InvestigationCenter, RemediationCenter, SecurityScanning, ThreatIntelligence } from "./pages/SecurityOps";

type IdentityResponse = { user: UserIdentity; workspace: WorkspaceIdentity };

function AuthenticatedApp() {
  const identity = useQuery({ queryKey: ["identity"], queryFn: () => api<IdentityResponse>("/api/auth/me"), retry: (count, error) => !(error instanceof ApiError && error.status === 401) && count < 1 });
  if (identity.isPending) return <LoadingPanel label="Connecting to SentinelOps" />;
  if (identity.isError && identity.error instanceof ApiError && identity.error.status === 401) return <Routes><Route path="/login" element={<Login />} /><Route path="*" element={<Navigate to="/login" replace />} /></Routes>;
  if (identity.isError) return <div className="connection-error"><EmptyState title="SentinelOps API is unavailable" description={`${identity.error.message}. Start the API and database with the local development instructions.`} action={<Button onClick={() => identity.refetch()}>Retry connection</Button>} /></div>;
  const { user, workspace } = identity.data;
  return <Routes>
    <Route path="/login" element={<Navigate to="/" replace />} />
    <Route path="*" element={<AppShell user={user} workspace={workspace}>
      <Routes>
        <Route path="/" element={<CommandCenter />} />
        <Route path="/vulnerabilities" element={<Vulnerabilities />} />
        <Route path="/vulnerabilities/:id" element={<VulnerabilityDetail />} />
        <Route path="/threat-intelligence" element={<ThreatIntelligence />} />
        <Route path="/assets" element={<Assets role={user.role} />} />
        <Route path="/assets/:id" element={<AssetDetail />} />
        <Route path="/scanning" element={<SecurityScanning />} />
        <Route path="/investigations" element={<InvestigationCenter />} />
        <Route path="/evaluation" element={<EvaluationCenter />} />
        <Route path="/remediation" element={<RemediationCenter canApprove={user.canApprove} />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="/integrations" element={<Integrations role={user.role} />} />
        <Route path="*" element={<div className="page-stack"><EmptyState title="Page not found" description="This workspace page does not exist." action={<Link className="text-link" to="/">Go to Command Center</Link>} /></div>} />
      </Routes>
    </AppShell>} />
  </Routes>;
}

const client = new QueryClient({ defaultOptions: { queries: { staleTime: 20_000, refetchOnWindowFocus: false } } });

export function App() {
  return <QueryClientProvider client={client}><ToastProvider><BrowserRouter><ErrorBoundary><AuthenticatedApp /></ErrorBoundary></BrowserRouter></ToastProvider></QueryClientProvider>;
}
