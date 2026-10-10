import { useState } from "react";
import { api } from "../api";
import { useAsync } from "../hooks";
import type { Rule } from "../types";
import { ErrorBox, Loading, PageHeader, SeverityBadge, Toast } from "../components/ui";

function RuleCard({ rule, onSaved, onMessage }: { rule: Rule; onSaved: () => void; onMessage: (m: string, kind: "info" | "error") => void }) {
  const [draft, setDraft] = useState<Record<string, string>>(
    Object.fromEntries(Object.entries(rule.params).map(([k, v]) => [k, String(v)])),
  );
  const [busy, setBusy] = useState(false);
  const keys = Object.keys(rule.params);
  const dirty = keys.some((k) => draft[k] !== String(rule.params[k]));
  const invalid = keys.some((k) => !/^[1-9]\d{0,5}$/.test(draft[k]));

  async function save(body: { enabled?: boolean; params?: Record<string, number> }, okMsg: string) {
    setBusy(true);
    try {
      await api.updateRule(rule.id, body);
      onMessage(okMsg, "info");
      onSaved();
    } catch (e) {
      onMessage((e as Error).message, "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="font-medium text-slate-100">{rule.name}</h3>
            <SeverityBadge severity={rule.severity} />
          </div>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{rule.description}</p>
        </div>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={rule.enabled} disabled={busy}
            onChange={(e) => save({ enabled: e.target.checked }, `${rule.name} ${e.target.checked ? "enabled" : "disabled"}`)} />
          Enabled
        </label>
      </div>
      {keys.length > 0 && (
        <div className="mt-3 flex flex-wrap items-end gap-3">
          {keys.map((k) => (
            <label key={k} className="flex flex-col gap-1 text-xs text-slate-400">
              {rule.param_labels[k] ?? k} <span className="text-slate-600">(default {rule.default_params[k]})</span>
              <input className="input w-28" inputMode="numeric" value={draft[k]}
                onChange={(e) => setDraft({ ...draft, [k]: e.target.value })} aria-invalid={!/^[1-9]\d{0,5}$/.test(draft[k])} />
            </label>
          ))}
          <button className="btn btn-primary" disabled={!dirty || invalid || busy}
            onClick={() => save({ params: Object.fromEntries(keys.map((k) => [k, Number(draft[k])])) }, `Thresholds saved for ${rule.name}; detection re-run`)}>
            Save thresholds
          </button>
          <button className="btn" disabled={busy || !keys.some((k) => rule.params[k] !== rule.default_params[k])}
            onClick={() => save({ params: rule.default_params }, `Defaults restored for ${rule.name}`)}>
            Restore defaults
          </button>
          {invalid && <span className="text-xs text-red-300">Enter whole numbers of 1 or more.</span>}
        </div>
      )}
      {keys.length === 0 && <p className="mt-3 text-xs text-slate-500">This rule has no numeric thresholds.</p>}
    </div>
  );
}

export default function Settings() {
  const { data, error, loading, reload } = useAsync(() => api.rules(), []);
  const [toast, setToast] = useState<{ msg: string; kind: "info" | "error" } | null>(null);
  const [resetting, setResetting] = useState(false);

  async function reset() {
    if (!window.confirm("Discard simulated logs, alert status changes and rule edits, and restore the seed dataset?")) return;
    setResetting(true);
    try {
      await api.reset();
      setToast({ msg: "Demo data reset to the seed dataset", kind: "info" });
      reload();
    } catch (e) {
      setToast({ msg: (e as Error).message, kind: "error" });
    } finally {
      setResetting(false);
    }
  }

  return (
    <>
      <PageHeader title="Settings" subtitle="Tune detection thresholds and manage the demo dataset. Changes apply to this session and re-run detection immediately." />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {!data && loading && <Loading />}
      {data && (
        <div className="space-y-6">
          <section>
            <h2 className="mb-2 text-sm font-semibold uppercase tracking-wide text-slate-400">Detection rules</h2>
            <div className="space-y-3">
              {data.map((r) => (
                <RuleCard key={`${r.id}-${JSON.stringify(r.params)}`} rule={r} onSaved={reload} onMessage={(msg, kind) => setToast({ msg, kind })} />
              ))}
            </div>
          </section>
          <section className="card flex flex-wrap items-center justify-between gap-3 p-4">
            <div>
              <h2 className="font-medium text-slate-100">Demo data</h2>
              <p className="text-sm text-slate-400">Return to the original seeded dataset. Simulated batches, alert statuses and rule edits are discarded.</p>
            </div>
            <button className="btn" onClick={reset} disabled={resetting}>{resetting ? "Resetting…" : "Reset demo data"}</button>
          </section>
        </div>
      )}
      {toast && <Toast message={toast.msg} kind={toast.kind} onClose={() => setToast(null)} />}
    </>
  );
}
