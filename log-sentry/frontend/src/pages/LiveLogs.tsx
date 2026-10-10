import { Fragment, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAsync, useDebounced } from "../hooks";
import { fmtTime } from "../format";
import type { TimeRange, UploadResult } from "../types";
import {
  Empty, ErrorBox, LevelText, Loading, PageHeader, Pagination, SortHeader, Toast,
} from "../components/ui";

const SCENARIOS = [
  { v: "auto", label: "Auto (rotating scenario)" },
  { v: "normal", label: "Normal activity only" },
  { v: "brute_force", label: "Brute-force login pattern" },
  { v: "http_auth_errors", label: "HTTP 401/403 burst" },
  { v: "privilege_escalation", label: "Privilege escalation" },
  { v: "error_spike", label: "Error spike" },
];
const RANGES: { v: TimeRange; label: string }[] = [
  { v: "all", label: "All data" }, { v: "1h", label: "Last 1 hour" }, { v: "6h", label: "Last 6 hours" },
  { v: "24h", label: "Last 24 hours" }, { v: "7d", label: "Last 7 days" },
];

export default function LiveLogs() {
  const [search, setSearch] = useState("");
  const q = useDebounced(search);
  const [level, setLevel] = useState("");
  const [service, setService] = useState("");
  const [range, setRange] = useState<TimeRange>("all");
  const [onlySuspicious, setOnlySuspicious] = useState(false);
  const [sortBy, setSortBy] = useState("timestamp");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [scenario, setScenario] = useState("auto");
  const [count, setCount] = useState(30);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ msg: string; kind: "info" | "error" } | null>(null);

  const fileRef = useRef<HTMLInputElement>(null);
  const [uploadHost, setUploadHost] = useState("uploaded-host");
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState<UploadResult | null>(null);

  const facets = useAsync(() => api.facets(), []);
  const logs = useAsync(
    () => api.logs({ q, level, service, time_range: range, suspicious: onlySuspicious ? true : undefined,
      sort_by: sortBy, sort_dir: sortDir, page, page_size: pageSize }),
    [q, level, service, range, onlySuspicious, sortBy, sortDir, page, pageSize],
  );

  const resetPage = <T,>(set: (v: T) => void) => (v: T) => { set(v); setPage(1); };
  const onSort = (f: string) => {
    if (f === sortBy) setSortDir(sortDir === "asc" ? "desc" : "asc");
    else { setSortBy(f); setSortDir(f === "timestamp" ? "desc" : "asc"); }
    setPage(1);
  };

  async function simulate() {
    setBusy(true);
    try {
      const r = await api.simulate(scenario, count);
      setToast({ msg: r.note, kind: "info" });
      setSortBy("timestamp"); setSortDir("desc"); setPage(1);
      logs.reload(); facets.reload();
    } catch (e) {
      setToast({ msg: (e as Error).message, kind: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function upload(file: File | undefined) {
    if (!file) return;
    setUploading(true);
    setUploadResult(null);
    try {
      const r = await api.upload(await file.text(), file.name, uploadHost.trim() || "uploaded-host");
      setUploadResult(r);
      setToast({ msg: `Parsed ${r.parsed} lines from ${r.filename}; ${r.new_alerts} new alert(s).`, kind: "info" });
      setSortBy("timestamp"); setSortDir("desc"); setPage(1);
      logs.reload(); facets.reload();
    } catch (e) {
      setToast({ msg: (e as Error).message, kind: "error" });
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  }

  const filtersActive = !!(q || level || service || range !== "all" || onlySuspicious);
  const d = logs.data;

  return (
    <>
      <PageHeader
        title="Live Logs"
        subtitle="Browse and search the simulated log stream. Highlighted rows are cited as evidence by a detection rule."
      />

      <div className="card mb-3 flex flex-wrap items-end gap-2 p-3">
        <label className="flex min-w-[200px] flex-1 flex-col gap-1 text-xs text-slate-400">Search
          <input className="input" placeholder="Message, host or IP…" value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }} />
        </label>
        <label className="flex flex-col gap-1 text-xs text-slate-400">Level
          <select className="input" value={level} onChange={(e) => resetPage(setLevel)(e.target.value)}>
            <option value="">All levels</option>
            {["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"].map((l) => <option key={l}>{l}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-slate-400">Service
          <select className="input" value={service} onChange={(e) => resetPage(setService)(e.target.value)}>
            <option value="">All services</option>
            {facets.data?.services.map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-slate-400">Time range
          <select className="input" value={range} onChange={(e) => resetPage(setRange)(e.target.value as TimeRange)}>
            {RANGES.map((r) => <option key={r.v} value={r.v}>{r.label}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-2 pb-2 text-sm text-slate-300">
          <input type="checkbox" checked={onlySuspicious} onChange={(e) => resetPage(setOnlySuspicious)(e.target.checked)} />
          Suspicious only
        </label>
        {filtersActive && (
          <button className="btn mb-0.5" onClick={() => { setSearch(""); setLevel(""); setService(""); setRange("all"); setOnlySuspicious(false); setPage(1); }}>
            Clear filters
          </button>
        )}
      </div>

      <div className="card mb-3 flex flex-wrap items-end gap-2 p-3">
        <label className="flex flex-col gap-1 text-xs text-slate-400">Simulated batch scenario
          <select className="input" value={scenario} onChange={(e) => setScenario(e.target.value)}>
            {SCENARIOS.map((s) => <option key={s.v} value={s.v}>{s.label}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-slate-400">Background events
          <input type="number" min={0} max={200} className="input w-24" value={count}
            onChange={(e) => setCount(Math.max(0, Math.min(200, Number(e.target.value) || 0)))} />
        </label>
        <button className="btn btn-primary" onClick={simulate} disabled={busy}>
          {busy ? "Generating…" : "Generate simulated logs"}
        </button>
        <p className="text-xs text-slate-500">Adds synthetic events after the latest log and re-runs all detection rules.</p>
      </div>

      <div className="card mb-3 p-3">
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-xs text-slate-400">Upload a log file
            <input ref={fileRef} type="file" accept=".log,.txt,.json,.jsonl" disabled={uploading}
              className="input file:mr-3 file:rounded file:border-0 file:bg-ink-700 file:px-2 file:py-1 file:text-slate-200"
              onChange={(e) => upload(e.target.files?.[0])} />
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-400">Host name for access-log lines
            <input className="input w-44" value={uploadHost} maxLength={100} onChange={(e) => setUploadHost(e.target.value)} />
          </label>
          {uploading && <span className="pb-2 text-sm text-slate-400">Parsing�</span>}
          <p className="text-xs text-slate-500">Apache/Nginx access logs, sshd syslog or JSON Lines; max 5 MB. Uploaded lines run through the same detection rules.</p>
        </div>
        {uploadResult && (
          <div className="mt-3 rounded-md border border-ink-700 bg-ink-850 p-3 text-sm">
            <p className="text-slate-200">
              <strong>{uploadResult.filename}</strong>: {uploadResult.parsed.toLocaleString()} lines parsed
              ({Object.entries(uploadResult.formats).map(([k, v]) => `${k} ${v}`).join(", ")}),{" "}
              <span className={uploadResult.rejected ? "text-amber-300" : ""}>{uploadResult.rejected.toLocaleString()} rejected</span>,{" "}
              {uploadResult.new_alerts} new alert(s).
            </p>
            {uploadResult.truncated && <p className="mt-1 text-xs text-amber-300">Only the first 50,000 lines were processed.</p>}
            {uploadResult.rejected_samples.length > 0 && (
              <details className="mt-2 text-xs text-slate-400">
                <summary className="cursor-pointer">Rejected line samples</summary>
                <ul className="mt-1 space-y-0.5 font-mono">
                  {uploadResult.rejected_samples.map((r) => <li key={r.line}>line {r.line}: {r.text}</li>)}
                </ul>
              </details>
            )}
          </div>
        )}
      </div>

      {logs.error && <ErrorBox message={logs.error} onRetry={logs.reload} />}

      <div className="card overflow-hidden">
        {!d && logs.loading && <Loading label="Loading logs…" />}
        {d && (
          <div className={logs.loading ? "opacity-70" : ""}>
            {d.items.length === 0 ? (
              <Empty title="No logs match these filters" hint="Try clearing the filters or widening the time range." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px]">
                  <thead className="border-b border-ink-700 bg-ink-850">
                    <tr>
                      <th className="w-6" />
                      <SortHeader label="Timestamp" field="timestamp" sortBy={sortBy} sortDir={sortDir} onSort={onSort} />
                      <SortHeader label="Host" field="host" sortBy={sortBy} sortDir={sortDir} onSort={onSort} />
                      <SortHeader label="Service" field="service" sortBy={sortBy} sortDir={sortDir} onSort={onSort} />
                      <SortHeader label="Level" field="level" sortBy={sortBy} sortDir={sortDir} onSort={onSort} />
                      <SortHeader label="Source IP" field="source_ip" sortBy={sortBy} sortDir={sortDir} onSort={onSort} />
                      <SortHeader label="Event message" field="message" sortBy={sortBy} sortDir={sortDir} onSort={onSort} />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ink-700">
                    {d.items.map((l) => {
                      const open = expanded === l.id;
                      return (
                        <Fragment key={l.id}>
                          <tr onClick={() => setExpanded(open ? null : l.id)}
                            className={`cursor-pointer hover:bg-ink-850 ${l.suspicious ? "bg-crit/5 shadow-[inset_3px_0_0_#ef4444]" : ""}`}>
                            <td className="td pr-0 text-slate-500">
                              <button aria-expanded={open} aria-label={open ? "Collapse row" : "Expand row"} className="focus:outline-none focus-visible:text-accent">
                                {open ? "▾" : "▸"}
                              </button>
                            </td>
                            <td className="td whitespace-nowrap font-mono text-xs text-slate-400">{fmtTime(l.timestamp)}</td>
                            <td className="td whitespace-nowrap">{l.host}</td>
                            <td className="td whitespace-nowrap text-slate-300">{l.service}</td>
                            <td className="td"><LevelText level={l.level} /></td>
                            <td className="td whitespace-nowrap font-mono text-xs">{l.source_ip ?? "—"}</td>
                            <td className="td text-slate-200">
                              {l.message}
                              {l.suspicious && <span className="ml-2 rounded border border-crit/40 bg-crit/10 px-1 py-0.5 text-[10px] font-semibold uppercase text-red-300">flagged</span>}
                            </td>
                          </tr>
                          {open && (
                            <tr className="bg-ink-850">
                              <td />
                              <td colSpan={6} className="px-3 py-3">
                                <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-2 lg:grid-cols-3">
                                  <Item k="Log ID" v={l.id} mono />
                                  <Item k="Timestamp" v={fmtTime(l.timestamp)} />
                                  <Item k="Event type" v={l.event_type} />
                                  <Item k="User" v={l.user ?? "—"} />
                                  <Item k="HTTP status" v={l.status_code?.toString() ?? "—"} />
                                  <Item k="Origin" v={l.origin === "seed" ? "Seed dataset (synthetic)" : l.origin === "uploaded" ? `Uploaded file (batch #${l.batch})` : `Simulated batch #${l.batch}`} />
                                </dl>
                                <p className="mt-2 text-sm text-slate-200">{l.message}</p>
                                {Object.keys(l.details).length > 0 && (
                                  <pre className="mt-2 overflow-x-auto rounded border border-ink-700 bg-ink-950 p-2 font-mono text-xs text-slate-300">{JSON.stringify(l.details, null, 2)}</pre>
                                )}
                                {l.alert_ids.length > 0 && (
                                  <p className="mt-2 text-xs text-slate-400">Cited as evidence by:{" "}
                                    {l.alert_ids.map((id) => <Link key={id} to={`/investigation/${id}`} className="mr-2 font-mono text-accent hover:underline">{id}</Link>)}
                                  </p>
                                )}
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <div className="flex items-center justify-end gap-2 border-t border-ink-700 px-3 py-1.5 text-xs text-slate-400">
              Rows per page
              <select className="input !py-0.5" value={pageSize} onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}>
                {[10, 25, 50, 100].map((n) => <option key={n}>{n}</option>)}
              </select>
            </div>
            <Pagination page={d.page} pages={d.pages} total={d.total} pageSize={d.page_size} onPage={setPage} />
          </div>
        )}
      </div>
      {toast && <Toast message={toast.msg} kind={toast.kind} onClose={() => setToast(null)} />}
    </>
  );
}

function Item({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return (
    <div className="flex gap-2"><dt className="w-24 shrink-0 text-slate-500">{k}</dt><dd className={mono ? "font-mono text-xs" : ""}>{v}</dd></div>
  );
}
