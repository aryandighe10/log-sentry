"""Pydantic models shared by the repository, detection engine and API."""
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

Level = Literal["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"]
Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "investigating", "resolved"]
EventType = Literal[
    "http_request",
    "login_success",
    "login_failed",
    "app_exception",
    "service_restart",
    "privilege_escalation",
    "system",
]


class LogEntry(BaseModel):
    id: str
    timestamp: datetime
    host: str
    service: str
    level: Level
    source_ip: Optional[str] = None
    user: Optional[str] = None
    event_type: EventType
    status_code: Optional[int] = None
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    origin: Literal["seed", "simulated", "uploaded"] = "seed"
    batch: int = 0


class LogOut(LogEntry):
    suspicious: bool = False
    alert_ids: list[str] = Field(default_factory=list)


class Page(BaseModel):
    total: int
    page: int
    page_size: int
    pages: int


class LogPage(Page):
    items: list[LogOut]
    reference_time: datetime


class Evidence(BaseModel):
    label: str
    value: str


class StatusChange(BaseModel):
    status: AlertStatus
    at: datetime
    note: Optional[str] = None


class Alert(BaseModel):
    id: str
    rule_id: str
    rule_name: str
    category: str
    description: str
    severity: Severity
    status: AlertStatus = "open"
    source_ip: Optional[str] = None
    service: Optional[str] = None
    host: Optional[str] = None
    triggering_event: str
    detected_at: datetime
    first_seen: datetime
    last_seen: datetime
    evidence_summary: str
    evidence: list[Evidence]
    why_triggered: str
    log_ids: list[str]
    suggested_steps: list[str]
    status_history: list[StatusChange] = Field(default_factory=list)
    updated_at: Optional[datetime] = None


class AlertPage(Page):
    items: list[Alert]


class TimelineItem(BaseModel):
    timestamp: datetime
    kind: Literal["log", "detection", "status"]
    title: str
    detail: Optional[str] = None
    log_id: Optional[str] = None
    level: Optional[Level] = None


class AlertDetail(BaseModel):
    alert: Alert
    related_logs: list[LogOut]
    related_logs_truncated: bool
    timeline: list[TimelineItem]


class AlertPatch(BaseModel):
    status: AlertStatus
    note: Optional[str] = Field(default=None, max_length=500)


class SimulateRequest(BaseModel):
    count: int = Field(default=30, ge=0, le=200, description="Normal background events to add")
    scenario: Literal[
        "auto", "normal", "brute_force", "http_auth_errors", "privilege_escalation", "error_spike"
    ] = "auto"


class SimulateResult(BaseModel):
    batch: int
    scenario: str
    generated: int
    new_alerts: int
    total_logs: int
    total_alerts: int
    note: str


class RuleInfo(BaseModel):
    id: str
    name: str
    category: str
    description: str
    severity: Severity
    enabled: bool
    params: dict[str, int]
    default_params: dict[str, int]
    param_labels: dict[str, str]


class RulePatch(BaseModel):
    enabled: Optional[bool] = None
    params: Optional[dict[str, int]] = None


class RejectedLine(BaseModel):
    line: int
    text: str


class UploadResult(BaseModel):
    filename: str
    batch: int
    formats: dict[str, int]
    parsed: int
    rejected: int
    rejected_samples: list[RejectedLine]
    truncated: bool
    new_alerts: int
    total_logs: int
    total_alerts: int
    earliest: Optional[datetime] = None
    latest: Optional[datetime] = None
