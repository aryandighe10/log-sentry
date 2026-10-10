import type { ReactNode } from "react";
import type { AlertStatus, Level, Severity } from "../types";
import { cap } from "../format";

const SEV: Record<Severity, string> = {
  critical: "bg-crit/15 text-red-300 border-crit/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-warn/15 text-amber-300 border-warn/40",
  low: "bg-ok/15 text-green-300 border-ok/40",
};
const STATUS: Record<AlertStatus, string> = {
  open: "bg-crit/10 text-red-300 border-crit/30",
  investigating: "bg-accent/10 text-sky-300 border-accent/30",
  resolved: "bg-ok/10 text-green-300 border-ok/30",
};
const LEVEL: Record<Level, string> = {
  DEBUG: "text-slate-500",
  INFO: "text-green-400",
  WARN: "text-amber-400",
  ERROR: "text-red-400",
  CRITICAL: "text-red-300 font-bold",
};
export const LEVEL_COLORS: Record<Level, string> = {
  DEBUG: "#64748b", INFO: "#22c55e", WARN: "#f59e0b", ERROR: "#ef4444", CRITICAL: "#fca5a5",
};

const pill = "inline-block rounded border px-1.5 py-0.5 text-xs font-medium";

export const SeverityBadge = ({ severity }: { severity: Severity }) => (
  <span className={`${pill} ${SEV[severity]}`}>{cap(severity)}</span>
);
export const StatusBadge = ({ status }: { status: AlertStatus }) => (
  <span className={`${pill} ${STATUS[status]}`}>{cap(status)}</span>
);
export const LevelText = ({ level }: { level: Level }) => (
  <span className={`font-mono text-xs ${LEVEL[level]}`}>{level}</span>
);

export const SimulatedTag = ({ className = "" }: { className?: string }) => (
  <span className={`rounded border border-accent/40 bg-accent/10 px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-accent ${className}`}>
    Simulated data
  </span>
);

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div>
        <div className="flex items-center gap-2">
          <h1 className="text-xl font-semibold text-slate-100">{title}</h1>
          <SimulatedTag />
        </div>
        {subtitle && <p className="mt-0.5 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export const Loading = ({ label = "Loading…" }: { label?: string }) => (
  <div role="status" className="flex items-center justify-center gap-2 p-8 text-sm text-slate-400">
    <span className="h-4 w-4 animate-spin rounded-full border-2 border-ink-600 border-t-accent" />
    {label}
  </div>
);

export const Empty = ({ title, hint }: { title: string; hint?: string }) => (
  <div className="p-8 text-center">
    <p className="text-sm font-medium text-slate-300">{title}</p>
    {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
  </div>
);

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-center justify-between gap-3 rounded-md border border-crit/40 bg-crit/10 px-3 py-2 text-sm text-red-200">
      <span>{message}</span>
      {onRetry && <button className="btn" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function Pagination({ page, pages, total, pageSize, onPage }: {
  page: number; pages: number; total: number; pageSize: number; onPage: (p: number) => void;
}) {
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  return (
    <div className="flex items-center justify-between gap-2 border-t border-ink-700 px-3 py-2 text-xs text-slate-400">
      <span>{from}–{to} of {total.toLocaleString()}</span>
      <div className="flex items-center gap-1">
        <button className="btn !px-2 !py-1" disabled={page <= 1} onClick={() => onPage(1)} aria-label="First page">«</button>
        <button className="btn !px-2 !py-1" disabled={page <= 1} onClick={() => onPage(page - 1)}>Prev</button>
        <span className="px-2">Page {page} / {pages}</span>
        <button className="btn !px-2 !py-1" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
        <button className="btn !px-2 !py-1" disabled={page >= pages} onClick={() => onPage(pages)} aria-label="Last page">»</button>
      </div>
    </div>
  );
}

export function SortHeader({ label, field, sortBy, sortDir, onSort }: {
  label: string; field: string; sortBy: string; sortDir: "asc" | "desc"; onSort: (f: string) => void;
}) {
  const active = sortBy === field;
  return (
    <th className="th" aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}>
      <button className="inline-flex items-center gap-1 uppercase hover:text-slate-200" onClick={() => onSort(field)}>
        {label}
        <span className={active ? "text-accent" : "text-ink-600"}>{active ? (sortDir === "asc" ? "▲" : "▼") : "↕"}</span>
      </button>
    </th>
  );
}

export function Toast({ message, kind = "info", onClose }: { message: string; kind?: "info" | "error"; onClose: () => void }) {
  return (
    <div role="status" className={`fixed bottom-4 right-4 z-50 flex max-w-md items-start gap-3 rounded-md border px-3 py-2 text-sm shadow-lg ${
      kind === "error" ? "border-crit/50 bg-ink-900 text-red-200" : "border-accent/50 bg-ink-900 text-slate-200"}`}>
      <span>{message}</span>
      <button className="text-slate-400 hover:text-slate-100" onClick={onClose} aria-label="Dismiss">✕</button>
    </div>
  );
}
