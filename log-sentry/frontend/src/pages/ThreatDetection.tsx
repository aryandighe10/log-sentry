import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAsync, useDebounced } from "../hooks";
import { fmtTime } from "../format";
import type { AlertStatus, Severity } from "../types";
import AlertActions from "../components/AlertActions";
import { Empty, ErrorBox, Loading, PageHeader, Pagination, SeverityBadge, StatusBadge, Toast } from "../components/ui";

export default function ThreatDetection() {
  const [severity, setSeverity] = useState<Severity | "">("");
  const [status, setStatus] = useState<AlertStatus | "">("");
  const [search, setSearch] = useState("");
  const q = useDebounced(search);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);

  const alerts = useAsync(() => api.alerts({ severity, status, q, page, page_size: 15 }), [severity, status, q, page]);
  const d = alerts.data;

  return (
    <>
      <PageHeader
        title="Threat Detection"
        subtitle="Alerts raised by the deterministic rule engine. An alert means a rule's threshold was met, not that an attack is confirmed."
      />
      <div className="card mb-3 flex flex-wrap items-end gap-2 p-3">
        <label className="flex flex-col gap-1 text-xs text-slate-400">Severity
          <select className="input" value={severity} onChange={(e) => { setSeverity(e.target.value as Severity | ""); setPage(1); }}>
            <option value="">All severities</option>
            {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-slate-400">Status
          <select className="input" value={status} onChange={(e) => { setStatus(e.target.value as AlertStatus | ""); setPage(1); }}>
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select>
        </label>
        <label className="flex min-w-[200px] flex-1 flex-col gap-1 text-xs text-slate-400">Search
          <input className="input" placeholder="Alert ID, IP, category or evidence…" value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }} />
        </label>
        {(severity || status || search) && (
          <button className="btn mb-0.5" onClick={() => { setSeverity(""); setStatus(""); setSearch(""); setPage(1); }}>Clear filters</button>
        )}
      </div>

      {alerts.error && <ErrorBox message={alerts.error} onRetry={alerts.reload} />}
      <div className="card overflow-hidden">
        {!d && alerts.loading && <Loading label="Loading alerts…" />}
        {d && (
          <div className={alerts.loading ? "opacity-70" : ""}>
            {d.items.length === 0 ? (
              <Empty title="No alerts match these filters" hint="Clear the filters, or generate simulated logs to trigger detection rules." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[1000px]">
                  <thead className="border-b border-ink-700 bg-ink-850">
                    <tr>
                      <th className="th">Alert ID</th><th className="th">Detected</th><th className="th">Category</th>
                      <th className="th">Source IP</th><th className="th">Severity</th><th className="th">Status</th>
                      <th className="th">Evidence summary</th><th className="th">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ink-700">
                    {d.items.map((a) => (
                      <tr key={a.id} className="hover:bg-ink-850">
                        <td className="td whitespace-nowrap font-mono text-xs">{a.id}</td>
                        <td className="td whitespace-nowrap font-mono text-xs text-slate-400">{fmtTime(a.detected_at)}</td>
                        <td className="td whitespace-nowrap">{a.category}</td>
                        <td className="td whitespace-nowrap font-mono text-xs">{a.source_ip ?? "—"}</td>
                        <td className="td"><SeverityBadge severity={a.severity} /></td>
                        <td className="td"><StatusBadge status={a.status} /></td>
                        <td className="td max-w-md text-slate-300">{a.evidence_summary}</td>
                        <td className="td">
                          <div className="flex flex-wrap gap-1.5">
                            <Link to={`/investigation/${a.id}`} className="btn !px-2 !py-1 text-xs">View details</Link>
                            <AlertActions compact alert={a} onChanged={() => alerts.reload()} onError={setError} />
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <Pagination page={d.page} pages={d.pages} total={d.total} pageSize={d.page_size} onPage={setPage} />
          </div>
        )}
      </div>
      {error && <Toast kind="error" message={error} onClose={() => setError(null)} />}
    </>
  );
}
