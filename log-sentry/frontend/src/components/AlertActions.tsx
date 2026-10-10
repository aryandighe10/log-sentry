import { useState } from "react";
import { api } from "../api";
import type { Alert, AlertStatus } from "../types";

/** Status-transition buttons valid for the alert's current status. */
export default function AlertActions({ alert, onChanged, onError, compact }: {
  alert: Alert;
  onChanged: (a: Alert) => void;
  onError: (msg: string) => void;
  compact?: boolean;
}) {
  const [busy, setBusy] = useState(false);

  async function set(status: AlertStatus) {
    setBusy(true);
    try {
      onChanged(await api.setStatus(alert.id, status));
    } catch (e) {
      onError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const cls = compact ? "btn !px-2 !py-1 text-xs" : "btn";
  return (
    <>
      {alert.status === "open" && (
        <button className={cls} disabled={busy} onClick={() => set("investigating")}>Mark investigating</button>
      )}
      {alert.status !== "resolved" && (
        <button className={`${cls} btn-primary`} disabled={busy} onClick={() => set("resolved")}>Resolve</button>
      )}
      {alert.status === "resolved" && (
        <button className={cls} disabled={busy} onClick={() => set("open")}>Reopen</button>
      )}
    </>
  );
}
