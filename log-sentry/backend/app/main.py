"""Log Sentry API. Run: uvicorn app.main:app --reload --port 8000  (docs at /docs)."""
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware

from . import services
from .config import CORS_ORIGINS
from .detection import RULES
from .repository import repo
from .schemas import (Alert, AlertDetail, AlertPage, AlertPatch, AlertStatus, LogPage, RuleInfo, RulePatch,
                      Severity, SimulateRequest, SimulateResult, UploadResult)

app = FastAPI(
    title="Log Sentry API",
    version="1.0.0",
    description="Prototype log-monitoring API. **All data is simulated**; no real logs are ingested.",
)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["*"], allow_headers=["*"])

TimeRange = Literal["1h", "6h", "24h", "7d", "all"]
LevelName = Literal["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"]


@app.get("/api/health", tags=["system"])
def health():
    return {"status": "ok", "data": "simulated", "logs": len(repo.logs), "alerts": len(repo.alerts)}


@app.get("/api/logs", response_model=LogPage, tags=["logs"])
def list_logs(
    q: Optional[str] = Query(None, max_length=200, description="Search message, host or source IP"),
    level: Optional[LevelName] = None,
    service: Optional[str] = None,
    host: Optional[str] = None,
    time_range: TimeRange = "all",
    suspicious: Optional[bool] = None,
    sort_by: Literal["timestamp", "host", "service", "level", "source_ip", "message"] = "timestamp",
    sort_dir: Literal["asc", "desc"] = "desc",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
):
    return services.query_logs(repo, q=q, level=level, service=service, host=host, time_range=time_range,
                               suspicious=suspicious, sort_by=sort_by, sort_dir=sort_dir, page=page,
                               page_size=page_size)


@app.get("/api/logs/facets", tags=["logs"])
def log_facets():
    """Distinct services/hosts for filter dropdowns."""
    return services.log_facets(repo)


@app.post("/api/logs/simulate", response_model=SimulateResult, tags=["logs"])
def simulate_logs(body: SimulateRequest = SimulateRequest()):
    """Append a deterministic batch of *simulated* logs and re-run detection."""
    result = repo.simulate(body.count, body.scenario)
    note = (f"Generated {result['generated']} simulated logs (scenario: {result['scenario']}). "
            f"{result['new_alerts']} new alert(s) from the rule engine.")
    return SimulateResult(**result, note=note)


MAX_UPLOAD_BYTES = 5 * 1024 * 1024


@app.post("/api/logs/upload", response_model=UploadResult, tags=["logs"])
async def upload_logs(
    request: Request,
    filename: str = Query("upload.log", max_length=200),
    host: str = Query("uploaded-host", max_length=100, description="Host name to attach to access-log lines"),
):
    """Upload a log file as the raw request body (text/plain, max 5 MB).

    Accepts Apache/Nginx access logs, sshd syslog auth lines and JSON Lines. Unparseable
    lines are counted and sampled in the response, never silently dropped.
    """
    raw = await request.body()
    if not raw.strip():
        raise HTTPException(400, "The file is empty")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "File exceeds the 5 MB limit for this prototype")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(400, "File must be UTF-8 text")
    result = repo.ingest_upload(text, filename, host)
    if result["parsed"] == 0:
        raise HTTPException(422, f"No lines could be parsed ({result['rejected']} rejected). "
                                 "Supported: Apache/Nginx access logs, sshd syslog, JSON Lines.")
    return result


@app.post("/api/demo/reset", tags=["system"])
def reset_demo():
    """Discard simulated/uploaded logs, alert status changes and rule edits (including saved ones); restore the seed dataset."""
    repo.reset()
    return {"status": "reset", "logs": len(repo.logs), "alerts": len(repo.alerts)}


@app.get("/api/alerts", response_model=AlertPage, tags=["alerts"])
def list_alerts(
    severity: Optional[Severity] = None,
    status: Optional[AlertStatus] = None,
    q: Optional[str] = Query(None, max_length=200),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
):
    return services.query_alerts(repo, severity=severity, status=status, q=q, page=page, page_size=page_size)


def _get_alert(alert_id: str) -> Alert:
    alert = repo.alerts.get(alert_id)
    if not alert:
        raise HTTPException(404, f"Alert '{alert_id}' not found")
    return alert


@app.get("/api/alerts/{alert_id}", response_model=AlertDetail, tags=["alerts"])
def get_alert(alert_id: str):
    return services.alert_detail(repo, _get_alert(alert_id))


@app.patch("/api/alerts/{alert_id}", response_model=Alert, tags=["alerts"])
def patch_alert(alert_id: str, body: AlertPatch):
    _get_alert(alert_id)
    try:
        return repo.update_alert(alert_id, body.status, body.note)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.get("/api/metrics", tags=["metrics"])
def get_metrics(time_range: TimeRange = "24h"):
    return services.metrics(repo, time_range)


def _rule_info(rule_id: str) -> RuleInfo:
    r, cfg = RULES[rule_id], repo.rule_settings[rule_id]
    return RuleInfo(id=r.id, name=r.name, category=r.category, description=r.description, severity=r.severity,
                    enabled=cfg["enabled"], params=cfg["params"], default_params=r.default_params,
                    param_labels=r.param_labels)


@app.get("/api/rules", response_model=list[RuleInfo], tags=["rules"])
def list_rules():
    return [_rule_info(rid) for rid in RULES]


@app.patch("/api/rules/{rule_id}", response_model=RuleInfo, tags=["rules"])
def patch_rule(rule_id: str, body: RulePatch):
    if rule_id not in RULES:
        raise HTTPException(404, f"Rule '{rule_id}' not found")
    try:
        repo.update_rule(rule_id, body.enabled, body.params)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return _rule_info(rule_id)
