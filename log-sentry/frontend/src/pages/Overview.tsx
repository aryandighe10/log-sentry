import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api } from "../api";
import { useAsync } from "../hooks";
import { fmtHour, fmtNum, fmtShort, fmtTime } from "../format";
import type { Metrics, TimeRange } from "../types";
import { Empty, ErrorBox, LEVEL_COLORS, Loading, PageHeader, SeverityBadge, StatusBadge } from "../components/ui";

const RANGES: { v: TimeRange; label: string }[] = [
  { v: "1h", label: "1h" }, { v: "6h", label: "6h" }, { v: "24h", label: "24h" }, { v: "7d", label: "7d" }, { v: "all", label: "All" },
];
const GRID = "#243250";
const AXIS = { fontSize: 11, fill: "#94a3b8" };
const TIP = { contentStyle: { background: "#0f1626", border: "1px solid #33446a", borderRadius: 6, fontSize: 12 }, labelStyle: { color: "#e2e8f0" } };

function Stat({ label, value, tone, hint }: { label: string; value: number; tone: "neutral" | "crit" | "warn"; hint: string }) {
  const color = tone === "crit" ? "text-red-400" : tone === "warn" ? "text-amber-400" : "text-slate-100";
  return (
    <div className="card p-4">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-400">{label}</div>
      <div className={`mt-1 text-3xl font-semibold tabular-nums ${color}`}>{fmtNum(value)}</div>
      <div className="mt-1 text-xs text-slate-500">{hint}</div>
    </div>
  );
}

const STATUS_STYLE = {
  normal: { dot: "bg-ok", text: "text-green-300", label: "Normal", note: "No unresolved high or critical alerts." },
  elevated: { dot: "bg-warn", text: "text-amber-300", label: "Elevated", note: "Unresolved high-severity alerts need review." },
  critical: { dot: "bg-crit", text: "text-red-300", label: "Critical", note: "Unresolved critical alerts need review." },
} as const;
const SVC_DOT = { healthy: "bg-ok", warning: "bg-warn", degraded: "bg-crit" } as const;

function SystemStatus({ m }: { m: Metrics }) {
  const s = STATUS_STYLE[m.system_status.overall];
  return (
    <div className="card p-4">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-200">System status</h2>
        <span className={`flex items-center gap-2 text-sm font-medium ${s.text}`}>
          <span className={`h-2.5 w-2.5 rounded-full ${s.dot}`} />{s.label}
        </span>
      </div>
      <p className="mt-1 text-xs text-slate-500">{s.note} Derived from simulated alerts.</p>
      <ul className="mt-3 space-y-1.5">
        {m.system_status.services.map((sv) => (
          <li key={sv.service} className="flex items-center justify-between text-sm">
            <span className="flex items-center gap-2 text-slate-300">
              <span className={`h-2 w-2 rounded-full ${SVC_DOT[sv.status]}`} />{sv.service}
            </span>
            <span className="text-xs text-slate-500">{sv.recent_errors} errors / last 30m</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function Overview() {
  const [range, setRange] = useState<TimeRange>("24h");
  const { data: m, error, loading, reload } = useAsync(() => api.metrics(range), [range]);

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle={m ? <>Data as of {fmtTime(m.reference_time)} (end of the simulated dataset)</> : "Security activity summary"}
        actions={
          <div className="inline-flex overflow-hidden rounded-md border border-ink-600" role="group" aria-label="Time range">
            {RANGES.map((r) => (
              <button key={r.v} onClick={() => setRange(r.v)} aria-pressed={range === r.v}
                className={`px-3 py-1.5 text-sm ${range === r.v ? "bg-accent/20 text-accent" : "bg-ink-850 text-slate-400 hover:text-slate-100"}`}>
                {r.label}
              </button>
            ))}
          </div>
        }
      />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {!m && loading && <Loading />}
      {m && (
        <div className={`space-y-4 ${loading ? "opacity-70" : ""}`}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Stat label="Total logs analyzed" value={m.cards.total_logs} tone="neutral" hint={range === "all" ? "all data" : `last ${range}`} />
            <Stat label="Critical alerts" value={m.cards.critical_alerts} tone="crit" hint="critical severity, not yet resolved" />
            <Stat label="Suspicious events" value={m.cards.suspicious_events} tone="warn" hint="log entries cited as alert evidence" />
            <Stat label="Failed login attempts" value={m.cards.failed_logins} tone="warn" hint={`${fmtNum(m.login_summary.successful)} successful in range`} />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <div className="card p-4 xl:col-span-2">
              <h2 className="mb-2 text-sm font-semibold text-slate-200">Log volume over time</h2>
              {m.cards.total_logs === 0 ? <Empty title="No logs in this range" /> : (
                <ResponsiveContainer width="100%" height={240}>
                  <AreaChart data={m.timeline} margin={{ left: -10, right: 8, top: 4 }}>
                    <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="bucket" tickFormatter={range === "7d" || range === "all" ? fmtShort : fmtHour} tick={AXIS} minTickGap={24} />
                    <YAxis tick={AXIS} allowDecimals={false} />
                    <Tooltip {...TIP} labelFormatter={(v) => fmtTime(String(v))} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Area isAnimationActive={false} type="monotone" dataKey="total" name="All logs" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.15} />
                    <Area isAnimationActive={false} type="monotone" dataKey="errors" name="Errors" stroke="#ef4444" fill="#ef4444" fillOpacity={0.25} />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
            <div className="card p-4">
              <h2 className="mb-2 text-sm font-semibold text-slate-200">Severity distribution</h2>
              {m.cards.total_logs === 0 ? <Empty title="No logs in this range" /> : (
                <ResponsiveContainer width="100%" height={240}>
                  <PieChart>
                    <Pie isAnimationActive={false} data={m.severity_distribution.filter((d) => d.count > 0)} dataKey="count" nameKey="level"
                      innerRadius={52} outerRadius={84} paddingAngle={2} stroke="#0f1626">
                      {m.severity_distribution.filter((d) => d.count > 0).map((d) => <Cell key={d.level} fill={LEVEL_COLORS[d.level]} />)}
                    </Pie>
                    <Tooltip {...TIP} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <div className="card p-4 xl:col-span-2">
              <h2 className="mb-2 text-sm font-semibold text-slate-200">Failed vs. successful logins</h2>
              {m.login_summary.failed + m.login_summary.successful === 0 ? <Empty title="No login events in this range" /> : (
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={m.timeline} margin={{ left: -10, right: 8, top: 4 }}>
                    <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="bucket" tickFormatter={range === "7d" || range === "all" ? fmtShort : fmtHour} tick={AXIS} minTickGap={24} />
                    <YAxis tick={AXIS} allowDecimals={false} />
                    <Tooltip {...TIP} labelFormatter={(v) => fmtTime(String(v))} cursor={{ fill: "#18233a" }} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar isAnimationActive={false} dataKey="successful_logins" name="Successful" fill="#22c55e" stackId="a" />
                    <Bar isAnimationActive={false} dataKey="failed_logins" name="Failed" fill="#ef4444" stackId="a" />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
            <SystemStatus m={m} />
          </div>

          <div className="card overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3">
              <h2 className="text-sm font-semibold text-slate-200">Recent security events</h2>
              <Link to="/threats" className="text-xs text-accent hover:underline">View all alerts →</Link>
            </div>
            {m.recent_events.length === 0 ? <Empty title="No alerts have been raised" hint="Generate simulated logs from Live Logs to exercise the rules." /> : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[720px]">
                  <thead className="border-y border-ink-700 bg-ink-850">
                    <tr><th className="th">Detected</th><th className="th">Category</th><th className="th">Source IP</th>
                      <th className="th">Severity</th><th className="th">Status</th><th className="th">Evidence</th></tr>
                  </thead>
                  <tbody className="divide-y divide-ink-700">
                    {m.recent_events.map((a) => (
                      <tr key={a.id} className="hover:bg-ink-850">
                        <td className="td whitespace-nowrap font-mono text-xs text-slate-400">{fmtTime(a.detected_at)}</td>
                        <td className="td"><Link className="text-accent hover:underline" to={`/investigation/${a.id}`}>{a.category}</Link></td>
                        <td className="td font-mono text-xs">{a.source_ip ?? "—"}</td>
                        <td className="td"><SeverityBadge severity={a.severity} /></td>
                        <td className="td"><StatusBadge status={a.status} /></td>
                        <td className="td text-slate-300">{a.evidence_summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}
