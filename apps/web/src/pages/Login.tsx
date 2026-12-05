import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { ArrowRight, ShieldCheck } from "lucide-react";
import { api, refreshCsrf } from "../lib/api";
import { Button, useToast } from "../components/ui";

export function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [csrfReady, setCsrfReady] = useState(false);
  const toast = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  useEffect(() => { refreshCsrf().then(() => setCsrfReady(true)).catch((error: Error) => toast(error.message, "error")); }, [toast]);
  const login = useMutation({
    mutationFn: () => api<{ user: { id: string }; workspace: { id: string } }>("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
    onSuccess: async () => { await queryClient.invalidateQueries({ queryKey: ["identity"] }); navigate("/"); },
  });
  function submit(event: FormEvent) { event.preventDefault(); login.mutate(); }

  return <div className="login-layout">
    <div className="login-art"><div className="login-brand"><span className="brand-mark"><ShieldCheck size={20} /></span><span><strong>Sentinel<span>Ops</span></strong><small>SECURITY OPERATIONS</small></span></div><div className="login-art-content"><span className="eyebrow">SECURITY OPERATIONS, CONNECTED</span><h1>From threat intelligence<br />to verified remediation.</h1><p>A shared workspace for your assets, vulnerabilities, and security activity.</p><div className="login-grid"><span /><span /><span /><span /><span /><span /><span /><span /><span /></div></div><div className="login-art-footer"><span><span className="status-dot" /> Workspace services</span><span>SentinelOps AI · Foundation</span></div></div>
    <div className="login-form-side"><div className="mobile-login-brand"><span className="brand-mark"><ShieldCheck size={20} /></span><strong>SentinelOps</strong></div><div className="login-card"><span className="eyebrow">WELCOME BACK</span><h2>Sign in to your workspace</h2><p>Use your workspace account to continue.</p>
      <form onSubmit={submit} className="form-stack">
        <label>Email address<input type="email" autoComplete="username" required maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@company.com" /></label>
        <label>Password<input type="password" autoComplete="current-password" required maxLength={256} value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Enter your password" /></label>
        {login.isError && <div className="form-error" role="alert">{login.error.message}</div>}
        <Button variant="primary" className="login-submit" type="submit" disabled={!csrfReady || login.isPending}>{login.isPending ? "Signing in…" : "Sign in"}<ArrowRight size={16} /></Button>
      </form><div className="login-footnote"><ShieldCheck size={14} /> Secure, workspace-scoped session</div>
    </div><div className="login-copyright">SentinelOps AI · Local development</div></div>
  </div>;
}
