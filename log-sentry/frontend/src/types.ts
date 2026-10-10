export type Level = "DEBUG" | "INFO" | "WARN" | "ERROR" | "CRITICAL";
export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "investigating" | "resolved";
export type TimeRange = "1h" | "6h" | "24h" | "7d" | "all";

export interface LogEntry {
  id: string;
  timestamp: string;
  host: string;
  service: string;
  level: Level;
  source_ip: string | null;
  user: string | null;
  event_type: string;
  status_code: number | null;
  message: string;
  details: Record<string, unknown>;
  origin: "seed" | "simulated" | "uploaded";
  batch: number;
  suspicious: boolean;
  alert_ids: string[];
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}
export type LogPage = Paged<LogEntry> & { reference_time: string };

export interface Evidence {
  label: string;
  value: string;
}
export interface StatusChange {
  status: AlertStatus;
  at: string;
  note: string | null;
}
export interface Alert {
  id: string;
  rule_id: string;
  rule_name: string;
  category: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  source_ip: string | null;
  service: string | null;
  host: string | null;
  triggering_event: string;
  detected_at: string;
  first_seen: string;
  last_seen: string;
  evidence_summary: string;
  evidence: Evidence[];
  why_triggered: string;
  log_ids: string[];
  suggested_steps: string[];
  status_history: StatusChange[];
  updated_at: string | null;
}
export interface TimelineItem {
  timestamp: string;
  kind: "log" | "detection" | "status";
  title: string;
  detail: string | null;
  log_id: string | null;
  level: Level | null;
}
export interface AlertDetail {
  alert: Alert;
  related_logs: LogEntry[];
  related_logs_truncated: boolean;
  timeline: TimelineItem[];
}

export interface Bucket {
  bucket: string;
  total: number;
  errors: number;
  warnings: number;
  failed_logins: number;
  successful_logins: number;
}
export interface Metrics {
  time_range: TimeRange;
  reference_time: string;
  data_origin: "simulated";
  cards: { total_logs: number; critical_alerts: number; suspicious_events: number; failed_logins: number };
  timeline: Bucket[];
  severity_distribution: { level: Level; count: number }[];
  login_summary: { failed: number; successful: number };
  recent_events: Alert[];
  system_status: {
    overall: "normal" | "elevated" | "critical";
    open_critical: number;
    open_high: number;
    services: { service: string; recent_errors: number; status: "healthy" | "warning" | "degraded" }[];
  };
}

export interface Facets {
  services: string[];
  hosts: string[];
}
export interface SimulateResult {
  batch: number;
  scenario: string;
  generated: number;
  new_alerts: number;
  total_logs: number;
  total_alerts: number;
  note: string;
}
export interface Rule {
  id: string;
  name: string;
  category: string;
  description: string;
  severity: Severity;
  enabled: boolean;
  params: Record<string, number>;
  default_params: Record<string, number>;
  param_labels: Record<string, string>;
}

export interface UploadResult {
  filename: string;
  batch: number;
  formats: Record<string, number>;
  parsed: number;
  rejected: number;
  rejected_samples: { line: number; text: string }[];
  truncated: boolean;
  new_alerts: number;
  total_logs: number;
  total_alerts: number;
  earliest: string | null;
  latest: string | null;
}
