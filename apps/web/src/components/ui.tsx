import { createContext, useContext, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, MoreHorizontal, X } from "lucide-react";

export function Button({ children, variant = "secondary", className = "", ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "danger" | "ghost" }) {
  return <button className={`button button-${variant} ${className}`} {...props}>{children}</button>;
}

export function Card({ children, className = "", ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <section className={`card ${className}`} {...props}>{children}</section>;
}

const severityTone: Record<string, string> = { CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low", INFO: "info" };
const statusTone: Record<string, string> = { OPEN: "critical", IN_PROGRESS: "warning", ACKNOWLEDGED: "warning", RESOLVED: "success", COMPLETED: "success", CONNECTED: "success", NOT_CONFIGURED: "muted", PENDING_CREDENTIALS: "warning", PENDING_VERIFICATION: "warning", FAILED: "critical", ERROR: "critical", ACCEPTED: "muted" };

export function Badge({ value, tone, children }: { value?: string; tone?: string; children?: ReactNode }) {
  const normalized = value ?? "";
  const color = tone ?? severityTone[normalized] ?? statusTone[normalized] ?? "muted";
  return <span className={`badge badge-${color}`}>{children ?? normalized.replaceAll("_", " ").toLowerCase()}</span>;
}

export function StatTile({ label, value, note, icon, accent }: { label: string; value: string | number; note?: string; icon?: ReactNode; accent?: string }) {
  return <Card className={`stat-tile ${accent ? `stat-${accent}` : ""}`}>
    <div className="stat-top"><span>{label}</span>{icon && <span className="stat-icon">{icon}</span>}</div>
    <strong>{value}</strong>
    {note && <small>{note}</small>}
  </Card>;
}

export function Skeleton({ lines = 3 }: { lines?: number }) {
  return <div className="skeleton-stack" aria-label="Loading" role="status">{Array.from({ length: lines }, (_, i) => <span key={i} className="skeleton-line" />)}<span className="sr-only">Loading content</span></div>;
}

export function EmptyState({ title, description, action }: { title: string; description: string; action?: ReactNode }) {
  return <div className="empty-state"><div className="empty-mark">SO</div><h3>{title}</h3><p>{description}</p>{action}</div>;
}

export type TableColumn<T> = { key: string; header: string; sortable?: boolean; render: (row: T) => ReactNode };
export function DataTable<T extends { id: string }>({
  label, columns, rows, loading, page = 1, totalPages = 1, total = rows.length, onPageChange, sortKey, sortOrder = "desc", onSort, emptyTitle = "No records found", emptyDescription = "Try changing the filters or search terms.",
}: {
  label: string; columns: TableColumn<T>[]; rows: T[]; loading?: boolean; page?: number; totalPages?: number; total?: number; onPageChange?: (page: number) => void; sortKey?: string; sortOrder?: "asc" | "desc"; onSort?: (key: string) => void; emptyTitle?: string; emptyDescription?: string;
}) {
  return <div className="table-wrap" role="region" aria-label={`${label} table`} tabIndex={0}>
    <table aria-label={label}>
      <thead><tr>{columns.map((column) => <th key={column.key} scope="col" aria-sort={sortKey === column.key ? (sortOrder === "asc" ? "ascending" : "descending") : "none"}>
        {column.sortable && onSort ? <button className="sort-button" onClick={() => onSort(column.key)}>{column.header}{sortKey === column.key ? sortOrder === "asc" ? <ArrowUp size={13} /> : <ArrowDown size={13} /> : <ArrowUpDown size={13} />}</button> : column.header}
      </th>)}</tr></thead>
      <tbody>
        {loading ? <tr><td colSpan={columns.length}><Skeleton lines={4} /></td></tr> : rows.length ? rows.map((row) => <tr key={row.id}>
          {columns.map((column) => <td key={column.key}>{column.render(row)}</td>)}
        </tr>) : <tr><td colSpan={columns.length}><EmptyState title={emptyTitle} description={emptyDescription} /></td></tr>}
      </tbody>
    </table>
    <div className="table-footer"><span>{total ? `${total.toLocaleString()} record${total === 1 ? "" : "s"}` : "No records"}</span><div className="pagination"><button aria-label="Previous page" disabled={!onPageChange || page <= 1} onClick={() => onPageChange?.(page - 1)}><ChevronLeft size={16} /></button><span>Page {page} of {Math.max(1, totalPages)}</span><button aria-label="Next page" disabled={!onPageChange || page >= totalPages} onClick={() => onPageChange?.(page + 1)}><ChevronRight size={16} /></button></div></div>
  </div>;
}

export function Modal({ title, children, onClose, size = "medium" }: { title: string; children: ReactNode; onClose: () => void; size?: "medium" | "wide" }) {
  const dialogRef = useRef<HTMLDivElement>(null);
  useEffect(() => { dialogRef.current?.focus(); const previous = document.activeElement as HTMLElement | null; return () => previous?.focus?.(); }, []);
  function handleKeys(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") onClose();
    if (event.key === "Tab" && dialogRef.current) {
      const focusable = [...dialogRef.current.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])')];
      if (!focusable.length) return;
      const first = focusable[0]!;
      const last = focusable[focusable.length - 1]!;
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
  }
  return <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
    <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="modal-title" tabIndex={-1} onKeyDown={handleKeys} className={`modal modal-${size}`}>
      <div className="modal-header"><h2 id="modal-title">{title}</h2><button className="icon-button" aria-label="Close dialog" onClick={onClose}><X size={18} /></button></div>{children}
    </div>
  </div>;
}

export function Drawer({ title, children, onClose }: { title: string; children: ReactNode; onClose: () => void }) {
  return <Modal title={title} onClose={onClose} size="wide"><div className="drawer-content">{children}</div></Modal>;
}

export function ActionMenu({ label = "Actions", children }: { label?: string; children: ReactNode }) {
  const ref = useRef<HTMLDetailsElement>(null);
  const closeOnEscape = (event: KeyboardEvent<HTMLDetailsElement>) => { if (event.key === "Escape") { ref.current?.removeAttribute("open"); ref.current?.querySelector("summary")?.focus(); } };
  return <details className="action-menu" ref={ref} onKeyDown={closeOnEscape}><summary aria-label={label}><MoreHorizontal size={17} /></summary><div className="action-menu-popover" onClick={(event) => { if ((event.target as HTMLElement).closest("button")) ref.current?.removeAttribute("open"); }}>{children}</div></details>;
}

type Toast = { id: number; message: string; tone: "success" | "error" };
const ToastContext = createContext<(message: string, tone?: Toast["tone"]) => void>(() => undefined);
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const addToast = useMemo(() => (message: string, tone: Toast["tone"] = "success") => {
    const id = Date.now() + Math.random();
    setToasts((current) => [...current, { id, message, tone }]);
    window.setTimeout(() => setToasts((current) => current.filter((toast) => toast.id !== id)), 4000);
  }, []);
  return <ToastContext.Provider value={addToast}>{children}<div className="toast-stack" aria-live="polite" aria-atomic="false">{toasts.map((toast) => <div role="status" key={toast.id} className={`toast toast-${toast.tone}`}>{toast.message}</div>)}</div></ToastContext.Provider>;
}
export const useToast = () => useContext(ToastContext);

export function PageHeader({ eyebrow, title, description, action }: { eyebrow?: string; title: string; description?: string; action?: ReactNode }) {
  return <div className="page-header"><div>{eyebrow && <span className="eyebrow">{eyebrow}</span>}<h1>{title}</h1>{description && <p>{description}</p>}</div>{action && <div className="page-header-action">{action}</div>}</div>;
}

export function LoadingPanel({ label = "Loading workspace" }: { label?: string }) { return <div className="loading-panel"><span className="spinner" />{label}</div>; }
