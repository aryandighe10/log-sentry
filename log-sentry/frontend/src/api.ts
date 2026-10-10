import type {
  Alert, AlertDetail, AlertStatus, Facets, LogPage, Metrics, Paged, Rule, Severity, SimulateResult, TimeRange, UploadResult,
} from "./types";

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

export class ApiError extends Error {}

type Query = Record<string, string | number | boolean | undefined | null>;

async function request<T>(path: string, init?: RequestInit, query?: Query): Promise<T> {
  const qs = new URLSearchParams();
  Object.entries(query ?? {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  });
  const qstr = qs.toString();
  const url = `${BASE}${path}${qstr ? `?${qstr}` : ""}`;
  let res: Response;
  try {
    res = await fetch(url, { headers: { "Content-Type": "application/json" }, ...init });
  } catch {
    throw new ApiError("Cannot reach the Log Sentry API. Is the backend running on port 8000?");
  }
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") msg = body.detail;
      else if (Array.isArray(body.detail)) msg = body.detail.map((d: { msg: string }) => d.msg).join("; ");
    } catch { /* keep default message */ }
    throw new ApiError(msg);
  }
  return res.json() as Promise<T>;
}

export interface LogQuery {
  q?: string;
  level?: string;
  service?: string;
  host?: string;
  time_range?: TimeRange;
  suspicious?: boolean;
  sort_by?: string;
  sort_dir?: "asc" | "desc";
  page?: number;
  page_size?: number;
}

export const api = {
  logs: (q: LogQuery) => request<LogPage>("/api/logs", undefined, q as Query),
  facets: () => request<Facets>("/api/logs/facets"),
  simulate: (scenario: string, count: number) =>
    request<SimulateResult>("/api/logs/simulate", { method: "POST", body: JSON.stringify({ scenario, count }) }),
  upload: (text: string, filename: string, host: string) =>
    request<UploadResult>("/api/logs/upload", { method: "POST", body: text, headers: { "Content-Type": "text/plain" } },
      { filename, host }),
  reset: () => request<{ status: string }>("/api/demo/reset", { method: "POST" }),
  alerts: (q: { severity?: Severity | ""; status?: AlertStatus | ""; q?: string; page?: number; page_size?: number }) =>
    request<Paged<Alert>>("/api/alerts", undefined, q as Query),
  alert: (id: string) => request<AlertDetail>(`/api/alerts/${encodeURIComponent(id)}`),
  setStatus: (id: string, status: AlertStatus, note?: string) =>
    request<Alert>(`/api/alerts/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ status, note }) }),
  metrics: (time_range: TimeRange) => request<Metrics>("/api/metrics", undefined, { time_range }),
  rules: () => request<Rule[]>("/api/rules"),
  updateRule: (id: string, body: { enabled?: boolean; params?: Record<string, number> }) =>
    request<Rule>(`/api/rules/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
};
