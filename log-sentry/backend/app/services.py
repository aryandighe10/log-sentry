"""Query logic: log search/filter/sort/paginate, alert listing, investigation detail, metrics."""
import ipaddress
import math
from collections import Counter
from datetime import datetime, timedelta
from typing import Optional

from .config import LEVEL_RANK, LEVELS, SEVERITY_RANK
from .repository import Repository
from .schemas import Alert, AlertDetail, LogEntry, LogOut, TimelineItem

TIME_RANGES = {"1h": timedelta(hours=1), "6h": timedelta(hours=6), "24h": timedelta(hours=24),
               "7d": timedelta(days=7), "all": None}
# range -> (bucket size, label)
BUCKETS = {"1h": timedelta(minutes=5), "6h": timedelta(minutes=30), "24h": timedelta(hours=1),
           "7d": timedelta(hours=6), "all": timedelta(hours=1)}
LOG_SORT_FIELDS = {"timestamp", "host", "service", "level", "source_ip", "message"}


def _paginate(total: int, page: int, page_size: int) -> dict:
    return {"total": total, "page": page, "page_size": page_size, "pages": max(1, math.ceil(total / page_size))}


def _window(repo: Repository, time_range: str) -> Optional[datetime]:
    delta = TIME_RANGES[time_range]
    return repo.reference_time - delta if delta else None


def _to_out(log: LogEntry, flags: dict[str, list[str]]) -> LogOut:
    ids = flags.get(log.id, [])
    return LogOut(**log.model_dump(), suspicious=bool(ids), alert_ids=ids)


def _ip_key(ip: Optional[str]):
    try:
        return (0, int(ipaddress.ip_address(ip))) if ip else (1, 0)
    except ValueError:
        return (1, 0)


def query_logs(repo: Repository, *, q: Optional[str], level: Optional[str], service: Optional[str],
               host: Optional[str], time_range: str, suspicious: Optional[bool], sort_by: str,
               sort_dir: str, page: int, page_size: int) -> dict:
    flags = repo.log_flags()
    since = _window(repo, time_range)
    needle = q.strip().lower() if q else None
    items = []
    for l in repo.logs:
        if since and l.timestamp < since:
            continue
        if level and l.level != level:
            continue
        if service and l.service != service:
            continue
        if host and l.host != host:
            continue
        if suspicious is not None and bool(flags.get(l.id)) != suspicious:
            continue
        if needle and needle not in l.message.lower() and needle not in l.host.lower() \
                and needle not in (l.source_ip or ""):
            continue
        items.append(l)
    keyfn = {
        "timestamp": lambda l: (l.timestamp, l.id),
        "level": lambda l: (LEVEL_RANK[l.level], l.timestamp),
        "source_ip": lambda l: _ip_key(l.source_ip),
        "host": lambda l: (l.host, l.timestamp),
        "service": lambda l: (l.service, l.timestamp),
        "message": lambda l: (l.message.lower(), l.timestamp),
    }[sort_by]
    items.sort(key=keyfn, reverse=(sort_dir == "desc"))
    total = len(items)
    start = (page - 1) * page_size
    return {**_paginate(total, page, page_size),
            "items": [_to_out(l, flags) for l in items[start:start + page_size]],
            "reference_time": repo.reference_time}


def log_facets(repo: Repository) -> dict:
    return {"services": sorted({l.service for l in repo.logs}), "hosts": sorted({l.host for l in repo.logs}),
            "levels": LEVELS, "time_ranges": list(TIME_RANGES)}


def query_alerts(repo: Repository, *, severity: Optional[str], status: Optional[str], q: Optional[str],
                 page: int, page_size: int) -> dict:
    items = [a for a in repo.alerts.values()
             if (not severity or a.severity == severity) and (not status or a.status == status)]
    if q:
        n = q.strip().lower()
        items = [a for a in items if n in a.evidence_summary.lower() or n in (a.source_ip or "")
                 or n in a.category.lower() or n in a.id.lower()]
    # Most severe first, then most recent detection.
    items.sort(key=lambda a: (-SEVERITY_RANK[a.severity], -a.detected_at.timestamp()))
    start = (page - 1) * page_size
    return {**_paginate(len(items), page, page_size), "items": items[start:start + page_size]}


def alert_detail(repo: Repository, alert: Alert, max_logs: int = 200) -> AlertDetail:
    flags = repo.log_flags()
    ids = alert.log_ids[:max_logs]
    related = [_to_out(l, flags) for l in repo.get_logs(ids)]
    timeline = [TimelineItem(timestamp=l.timestamp, kind="log", log_id=l.id, level=l.level,
                             title=l.message, detail=f"{l.host} / {l.service}" + (f" / {l.source_ip}" if l.source_ip else ""))
                for l in related]
    timeline.append(TimelineItem(timestamp=alert.detected_at, kind="detection",
                                 title=f"Rule '{alert.rule_name}' threshold reached", detail=alert.why_triggered))
    for s in alert.status_history[1:]:
        timeline.append(TimelineItem(timestamp=s.at, kind="status", title=f"Status changed to {s.status}", detail=s.note))
    # Stable order: chronological; log events before the detection marker at equal timestamps.
    order = {"log": 0, "detection": 1, "status": 2}
    timeline.sort(key=lambda t: (t.timestamp, order[t.kind]))
    return AlertDetail(alert=alert, related_logs=related, related_logs_truncated=len(alert.log_ids) > max_logs,
                       timeline=timeline)


def metrics(repo: Repository, time_range: str) -> dict:
    flags = repo.log_flags()
    since = _window(repo, time_range)
    logs = [l for l in repo.logs if not since or l.timestamp >= since]
    ref = repo.reference_time
    bucket = BUCKETS[time_range]
    origin = (since or (logs[0].timestamp if logs else ref))
    # Align bucket start to the epoch grid so labels are stable.
    epoch = datetime(1970, 1, 1, tzinfo=origin.tzinfo)
    first = epoch + ((origin - epoch) // bucket) * bucket
    n_buckets = int((ref - first) // bucket) + 1
    timeline = [{"bucket": first + i * bucket, "total": 0, "errors": 0, "warnings": 0, "failed_logins": 0,
                 "successful_logins": 0} for i in range(n_buckets)]
    levels = Counter()
    for l in logs:
        b = timeline[int((l.timestamp - first) // bucket)]
        b["total"] += 1
        levels[l.level] += 1
        if l.level in ("ERROR", "CRITICAL"):
            b["errors"] += 1
        elif l.level == "WARN":
            b["warnings"] += 1
        if l.event_type == "login_failed":
            b["failed_logins"] += 1
        elif l.event_type == "login_success":
            b["successful_logins"] += 1
    failed = sum(b["failed_logins"] for b in timeline)
    success = sum(b["successful_logins"] for b in timeline)
    alerts = list(repo.alerts.values())
    open_critical = [a for a in alerts if a.severity == "critical" and a.status != "resolved"]
    open_high = [a for a in alerts if a.severity == "high" and a.status != "resolved"]
    # Per-service health: errors in the last 30 minutes of data.
    recent = [l for l in repo.logs if l.timestamp >= ref - timedelta(minutes=30)]
    services = []
    for svc in sorted({l.service for l in repo.logs}):
        errs = sum(1 for l in recent if l.service == svc and l.level in ("ERROR", "CRITICAL"))
        services.append({"service": svc, "recent_errors": errs,
                         "status": "degraded" if errs >= 5 else ("warning" if errs >= 1 else "healthy")})
    overall = "critical" if open_critical else ("elevated" if open_high else "normal")
    recent_alerts = sorted(alerts, key=lambda a: a.detected_at, reverse=True)[:8]
    return {
        "time_range": time_range, "reference_time": ref, "data_origin": "simulated",
        "cards": {
            "total_logs": len(logs),
            "critical_alerts": len(open_critical),
            "suspicious_events": sum(1 for l in logs if flags.get(l.id)),
            "failed_logins": failed,
        },
        "timeline": [{**b, "bucket": b["bucket"]} for b in timeline],
        "severity_distribution": [{"level": lv, "count": levels.get(lv, 0)} for lv in LEVELS],
        "login_summary": {"failed": failed, "successful": success},
        "recent_events": recent_alerts,
        "system_status": {"overall": overall, "open_critical": len(open_critical), "open_high": len(open_high),
                          "services": services},
    }
