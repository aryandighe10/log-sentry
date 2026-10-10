import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { useAsync } from "../hooks";
import { fmtTime } from "../format";
import type { AlertDetail } from "../types";
import AlertActions from "../components/AlertActions";
import {
  Empty, ErrorBox, LevelText, Loading, PageHeader, SeverityBadge, StatusBadge, Toast,
} from "../components/ui";

/** /investigation: pick an alert. /investigation/:id: full investigation view. */
export default function Investigation() {
  const { alertId } = useParams();
  return alertId ? <Detail id={alertId} /> : <Picker />;
}

function Picker() {
  const { data, error, loading, reload } = useAsync(() => api.alerts({ page_size: 100 }), []);
  return (
    <>
      <PageHeader title="Incident Investigation" subtitle="Select an alert to review its evidence, timeline and suggested next steps." />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {!data && loading && <Loading />}
      {data && (
        <div className="card divide-y divide-ink-700">
          {data.items.length === 0 && <Empty title="No alerts to investigate" hint="Generate simulated logs from Live Logs to trigger detection rules." />}
          {data.items.map((a) => (
            <Link key={a.id} to={`/investigation/${a.id}`} className="flex flex-wrap items-center gap-3 px-4 py-3 hover:bg-ink-850">
              <SeverityBadge severity={a.severity} />
              <StatusBadge status={a.status} />
              <span className="font-medium text-slate-100">{a.category}</span>
              <span className="min-w-0 flex-1 truncate text-sm text-slate-400">{a.evidence_summary}</span>
              <span className="font-mono text-xs text-slate-500">{a.id}</span>
            </Link>
          ))}
        </div>
      )}
    </>
  );
}

const DOT = { log: "bg-slate-500", detection: "bg-accent", status: "bg-ok" } as const;

function Detail({ id }: { id: string }) {
  const navigate = useNavigate();
  const { data, error, loading, reload } = useAsync<AlertDetail>(() => api.alert(id), [id]);
  const [toast, setToast] = useState<string | null>(null);

  if (!data) {
    return (
      <>
        <BackLink />
        {error ? <ErrorBox message={error} onRetry={reload} /> : loading && <Loading />}
        {error && <button className="btn mt-3" onClick={() => navigate("/investigation")}>Choose another alert</button>}
      </>
    );
  }
  const a = data.alert;
  return (
    <div className={loading ? "opacity-70" : ""}>
      <BackLink />
      <PageHeader
        title={`${a.category} · ${a.id}`}
        subtitle={a.rule_name}
        actions={<AlertActions alert={a} onChanged={() => reload()} onError={setToast} />}
      />
      {error && <ErrorBox message={error} onRetry={reload} />}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <section className="card p-4">
            <h2 className="mb-2 text-sm font-semibold text-slate-200">Alert summary</h2>
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <SeverityBadge severity={a.severity} /><StatusBadge status={a.status} />
            </div>
            <p className="text-sm text-slate-200">{a.evidence_summary}</p>
            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
              <Row k="Source IP" v={a.source_ip ?? "n/a (service-level alert)"} mono />
              <Row k="Affected service" v={a.service ?? "—"} />
              <Row k="Host(s)" v={a.host ?? "—"} />
              <Row k="Detected" v={fmtTime(a.detected_at)} />
              <Row k="First / last event" v={`${fmtTime(a.first_seen)} → ${fmtTime(a.last_seen)}`} />
              <Row k="Triggering event" v={a.triggering_event} />
            </dl>
          </section>

          <section className="card p-4">
            <h2 className="text-sm font-semibold text-slate-200">Why this rule triggered</h2>
            <p className="mt-1 text-xs text-slate-500">Rule: {a.rule_name}. {a.description}</p>
            <p className="mt-2 text-sm text-slate-200">{a.why_triggered}</p>
          </section>

          <section className="card overflow-hidden">
            <h2 className="px-4 pt-4 text-sm font-semibold text-slate-200">Related log entries ({a.log_ids.length})</h2>
            {data.related_logs_truncated && <p className="px-4 text-xs text-amber-300">Showing the first {data.related_logs.length} entries.</p>}
            <div className="mt-2 overflow-x-auto">
              <table className="w-full min-w-[720px]">
                <thead className="border-y border-ink-700 bg-ink-850">
                  <tr><th className="th">Timestamp</th><th className="th">Host</th><th className="th">Level</th><th className="th">IP</th><th className="th">Message</th></tr>
                </thead>
                <tbody className="divide-y divide-ink-700">
                  {data.related_logs.map((l) => (
                    <tr key={l.id}>
                      <td className="td whitespace-nowrap font-mono text-xs text-slate-400">{fmtTime(l.timestamp)}</td>
                      <td className="td whitespace-nowrap">{l.host}</td>
                      <td className="td"><LevelText level={l.level} /></td>
                      <td className="td whitespace-nowrap font-mono text-xs">{l.source_ip ?? "—"}</td>
                      <td className="td">{l.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <div className="space-y-4">
          <section className="card p-4">
            <h2 className="text-sm font-semibold text-slate-200">Observed evidence</h2>
            <p className="mb-2 text-xs text-slate-500">Facts taken directly from the log data.</p>
            <dl className="space-y-1.5 text-sm">
              {a.evidence.map((e) => (
                <div key={e.label}><dt className="text-xs text-slate-500">{e.label}</dt><dd className="break-words text-slate-200">{e.value}</dd></div>
              ))}
            </dl>
          </section>

          <section className="card border-accent/30 p-4">
            <h2 className="text-sm font-semibold text-slate-200">Suggested next steps</h2>
            <p className="mb-2 text-xs text-slate-500">General guidance, not findings. This alert does not establish that the source is malicious.</p>
            <ol className="list-decimal space-y-1.5 pl-5 text-sm text-slate-300">
              {a.suggested_steps.map((s) => <li key={s}>{s}</li>)}
            </ol>
          </section>

          <section className="card p-4">
            <h2 className="mb-3 text-sm font-semibold text-slate-200">Event timeline</h2>
            <ol className="relative max-h-[28rem] space-y-3 overflow-y-auto border-l border-ink-600 pl-4">
              {data.timeline.map((t, i) => (
                <li key={i} className="relative">
                  <span className={`absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full ring-2 ring-ink-900 ${DOT[t.kind]}`} />
                  <div className="font-mono text-[11px] text-slate-500">{fmtTime(t.timestamp)}</div>
                  <div className={`text-sm ${t.kind === "detection" ? "font-medium text-accent" : "text-slate-200"}`}>{t.title}</div>
                  {t.detail && <div className="text-xs text-slate-500">{t.detail}</div>}
                </li>
              ))}
            </ol>
          </section>
        </div>
      </div>
      {toast && <Toast kind="error" message={toast} onClose={() => setToast(null)} />}
    </div>
  );
}

const BackLink = () => (
  <Link to="/threats" className="mb-3 inline-block text-xs text-accent hover:underline">← Back to Threat Detection</Link>
);

function Row({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return (
    <div className="flex gap-2"><dt className="w-32 shrink-0 text-slate-500">{k}</dt><dd className={`min-w-0 break-words ${mono ? "font-mono text-xs" : ""}`}>{v}</dd></div>
  );
}
