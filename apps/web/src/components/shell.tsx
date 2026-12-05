import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { Activity, ArrowRight, Bot, Command, Fingerprint, FolderKanban, Gauge, LogOut, Menu, Radar, Search, ShieldAlert, ShieldCheck, Wrench, X } from "lucide-react";
import { api } from "../lib/api";
import { useToast } from "./ui";

const navigation = [
  { to: "/", label: "Command Center", icon: Gauge },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
  { to: "/threat-intelligence", label: "Threat Intelligence", icon: Radar },
  { to: "/assets", label: "Asset Inventory", icon: FolderKanban },
  { to: "/scanning", label: "Security Scanning", icon: Activity },
  { to: "/investigations", label: "Investigation Center", icon: Bot },
  { to: "/evaluation", label: "Evaluation Center", icon: Activity },
  { to: "/remediation", label: "Remediation Center", icon: Wrench },
  { to: "/audit", label: "Audit Center", icon: Fingerprint },
  { to: "/integrations", label: "Integrations", icon: Activity },
];

export type WorkspaceIdentity = { id: string; name: string; slug: string; source: string; environmentLabel: string };
export type UserIdentity = { id: string; email: string; fullName: string; role: string; roleName: string; canApprove: boolean };

export function AppShell({ user, workspace, children }: { user: UserIdentity; workspace: WorkspaceIdentity; children: React.ReactNode }) {
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const paletteRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const toast = useToast();
  const logout = useMutation({
    mutationFn: () => api<{ ok: boolean }>("/api/auth/logout", { method: "POST", body: "{}" }),
    onSuccess: () => { queryClient.clear(); navigate("/login"); },
    onError: (error) => toast(error.message, "error"),
  });

  useEffect(() => {
    const handle = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setPaletteOpen((open) => !open); }
      if (!event.metaKey && !event.ctrlKey && !event.altKey && event.key === "Escape") { setPaletteOpen(false); setMobileNavOpen(false); }
    };
    window.addEventListener("keydown", handle);
    return () => window.removeEventListener("keydown", handle);
  }, []);

  useEffect(() => { setMobileNavOpen(false); }, [location.pathname]);
  useEffect(() => {
    if (!paletteOpen) return;
    const previousFocus = document.activeElement as HTMLElement | null;
    paletteRef.current?.querySelector<HTMLInputElement>("input")?.focus();
    return () => previousFocus?.focus?.();
  }, [paletteOpen]);

  const filtered = useMemo(() => navigation.filter((item) => item.label.toLowerCase().includes(paletteQuery.toLowerCase())), [paletteQuery]);
  const current = navigation.find((item) => item.to === location.pathname);

  return <div className="app-shell">
    <aside className="sidebar">
      <NavLink to="/" className="brand-lockup"><span className="brand-mark"><ShieldCheck size={19} /></span><span><strong>Sentinel<span>Ops</span></strong><small>SECURITY OPERATIONS</small></span></NavLink>
      <div className="workspace-switcher"><span className="workspace-avatar">{workspace.name.slice(0, 1)}</span><span className="workspace-label"><strong>{workspace.name}</strong><small>{workspace.environmentLabel} workspace</small></span></div>
      <div className="nav-section-label">WORKSPACE</div>
      <nav className="primary-nav" aria-label="Primary navigation">
        {navigation.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}><Icon size={17} strokeWidth={1.8} /><span>{label}</span>{label === "Vulnerabilities" && <span className="nav-count" aria-label="Vulnerability inventory">›</span>}</NavLink>)}
      </nav>
      <div className="sidebar-bottom">
        <div className="sidebar-status"><span className="status-dot" /><span>API connected</span><small>local</small></div>
        <div className="user-card"><span className="user-avatar">{user.fullName.split(" ").map((word) => word[0]).join("").slice(0, 2)}</span><span className="user-meta"><strong>{user.fullName}</strong><small>{user.roleName}</small></span><button aria-label="Sign out" className="icon-button logout-button" disabled={logout.isPending} onClick={() => logout.mutate()}><LogOut size={16} /></button></div>
      </div>
    </aside>
    <div className="main-column">
      <header className="topbar">
        <div className="mobile-head-left"><button className="mobile-nav-toggle" aria-label="Open workspace navigation" aria-expanded={mobileNavOpen} onClick={() => setMobileNavOpen((open) => !open)}><Menu size={17} /></button><NavLink to="/" className="mobile-brand"><span className="brand-mark"><ShieldCheck size={17} /></span><strong>SentinelOps</strong></NavLink></div>
        <div className="breadcrumbs"><span>Workspace</span><span className="crumb-separator">/</span><strong>{current?.label ?? "Details"}</strong></div>
        <div className="topbar-actions"><span className={`environment-pill ${workspace.environmentLabel === "demo" ? "demo-pill" : ""}`}><span className="status-dot" />{workspace.environmentLabel}{workspace.source === "synthetic-demo" && <span className="synthetic-marker">synthetic</span>}</span><button className="global-search" onClick={() => { setPaletteQuery(""); setActiveIndex(0); setPaletteOpen(true); }}><Search size={15} /><span>Search pages</span><kbd>⌘ / Ctrl K</kbd></button></div>
      </header>
      {mobileNavOpen && <nav className="mobile-nav-panel" aria-label="Mobile workspace navigation">{navigation.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}><Icon size={17} /><span>{label}</span></NavLink>)}<button className="mobile-logout" onClick={() => logout.mutate()}><LogOut size={16} /> Sign out</button></nav>}
      {workspace.source === "synthetic-demo" && <div className="demo-banner"><span className="demo-banner-dot" /><span><strong>Synthetic demonstration workspace</strong><span>Seeded demonstration rows are synthetic; live source and scanner records carry their own provenance labels.</span></span></div>}
      <main className="main-content">{children}</main>
    </div>
    <AnimatePresence>
      {paletteOpen && <div className="palette-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setPaletteOpen(false); }}>
        <motion.div ref={paletteRef} initial={{ opacity: 0, y: -10, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.12 }} role="dialog" aria-modal="true" aria-label="Command palette" className="command-palette" onKeyDown={(event) => { if (event.key !== "Tab" || !paletteRef.current) return; const focusable = [...paletteRef.current.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])')]; const first = focusable[0]; const last = focusable[focusable.length - 1]; if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); } else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); } }}>
          <div className="palette-input-wrap"><Search size={17} /><input autoFocus aria-label="Search destinations" aria-activedescendant={filtered[activeIndex] ? `palette-${filtered[activeIndex]!.to.replaceAll("/", "root")}` : undefined} placeholder="Jump to a destination…" value={paletteQuery} onChange={(event) => { setPaletteQuery(event.target.value); setActiveIndex(0); }} onKeyDown={(event) => { if (event.key === "Escape") setPaletteOpen(false); if (event.key === "ArrowDown") { event.preventDefault(); setActiveIndex((index) => Math.min(index + 1, filtered.length - 1)); } if (event.key === "ArrowUp") { event.preventDefault(); setActiveIndex((index) => Math.max(index - 1, 0)); } if (event.key === "Enter" && filtered[activeIndex]) { navigate(filtered[activeIndex]!.to); setPaletteOpen(false); setPaletteQuery(""); } }} /><kbd>ESC</kbd><button className="icon-button" aria-label="Close command palette" onClick={() => setPaletteOpen(false)}><X size={16} /></button></div>
          <div className="palette-section-label">PAGES</div>
          <div className="palette-results">{filtered.map(({ to, label, icon: Icon }, index) => <button id={`palette-${to.replaceAll("/", "root")}`} key={to} className={`palette-result ${index === activeIndex ? "active" : ""}`} onMouseEnter={() => setActiveIndex(index)} onClick={() => { navigate(to); setPaletteOpen(false); setPaletteQuery(""); }}><Icon size={16} /><span>{label}</span><ArrowRight size={13} className="palette-arrow" /></button>)}{filtered.length === 0 && <div className="palette-empty">No matching pages</div>}</div>
          <div className="palette-footer"><span><Command size={13} /> Navigate</span><span><kbd>↑</kbd><kbd>↓</kbd> to select</span><span><kbd>↵</kbd> to open</span></div>
        </motion.div>
      </div>}
    </AnimatePresence>
  </div>;
}
