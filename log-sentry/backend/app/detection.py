"""Deterministic, rule-based detection engine.

``detect(logs, settings)`` is a pure function: the same logs and settings always yield the
same alerts (same ids, timestamps and evidence). Windowed rules group events by a key
(source IP or service), find every sliding window that reaches the threshold, and merge
overlapping windows into one "episode" so a long attack produces one alert, not hundreds.
"""
import hashlib
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable, Optional

from .config import APPROVED_ADMINS, WATCHLIST_IPS
from .schemas import Alert, Evidence, LogEntry


@dataclass(frozen=True)
class RuleDef:
    id: str
    name: str
    category: str
    description: str
    severity: str
    default_params: dict[str, int]
    param_labels: dict[str, str]
    steps: list[str] = field(default_factory=list)


RULES: dict[str, RuleDef] = {r.id: r for r in [
    RuleDef(
        "repeated_failed_logins", "Repeated failed logins", "Failed Logins",
        "Same source IP produced N or more failed logins within a time window.", "medium",
        {"threshold": 5, "window_minutes": 10},
        {"threshold": "Failed logins", "window_minutes": "Window (minutes)"},
        ["Confirm with the account owner whether they were locked out or mistyping.",
         "Check whether the failures target one account or many.",
         "Review auth-service logs around the same time for successful logins from this IP."]),
    RuleDef(
        "brute_force", "Possible brute-force attack", "Brute Force",
        "Same source IP produced a large number of failed logins in a short window. Severity is "
        "raised to critical if the same IP then logs in successfully.", "high",
        {"threshold": 10, "window_minutes": 10},
        {"threshold": "Failed logins", "window_minutes": "Window (minutes)"},
        ["Verify whether the source IP belongs to a known scanner, VPN or user.",
         "If a login succeeded afterwards, treat the account as potentially compromised and review its activity.",
         "Consider rate limiting or temporarily blocking the source at the firewall after review.",
         "Force a password reset and check MFA status for any targeted account that exists."]),
    RuleDef(
        "suspicious_ip_access", "Access from watchlisted IP", "Suspicious IP",
        "Any event from an address on the demo watchlist. Watchlist membership means 'worth reviewing', "
        "not 'confirmed malicious'.", "medium",
        {"gap_minutes": 60},
        {"gap_minutes": "Group events within (minutes)"},
        ["Check why this address is on the watchlist (source of the entry, date added).",
         "Review what resources were requested and whether they were expected for this address.",
         "Correlate with other alerts from the same IP."]),
    RuleDef(
        "privilege_escalation", "Unexpected privilege escalation", "Privilege Escalation",
        "A privilege change was performed by an actor that is not on the approved-admin list "
        "and has no change ticket attached.", "high",
        {},
        {},
        ["Ask the actor and their manager whether the change was intended.",
         "Look for a matching change request; if none exists, review what was done as root.",
         "Review the actor's other recent activity and the target host's command history."]),
    RuleDef(
        "http_auth_errors", "Repeated HTTP 401/403 responses", "Auth Errors (401/403)",
        "Same source IP received N or more HTTP 401/403 responses within a time window.", "medium",
        {"threshold": 8, "window_minutes": 5},
        {"threshold": "401/403 responses", "window_minutes": "Window (minutes)"},
        ["Identify which endpoints were requested and whether the client was authenticated.",
         "Check whether an expired token or misconfigured integration explains the pattern.",
         "If the endpoints are sensitive (e.g. admin/export), review the access policy."]),
    RuleDef(
        "error_spike", "Unusual spike in error logs", "Error Spike",
        "A single service logged N or more ERROR/CRITICAL events within a time window.", "high",
        {"threshold": 8, "window_minutes": 5},
        {"threshold": "Error events", "window_minutes": "Window (minutes)"},
        ["Check recent deployments or configuration changes for the affected service.",
         "Inspect dependencies (database, upstream APIs) for the same time range.",
         "Review whether a restart occurred and whether errors stopped afterwards."]),
]}


def default_settings() -> dict[str, dict]:
    return {rid: {"enabled": True, "params": dict(r.default_params)} for rid, r in RULES.items()}


@dataclass
class Episode:
    logs: list[LogEntry]
    trigger: LogEntry


def find_episodes(events: list[LogEntry], threshold: int, window: timedelta) -> list[Episode]:
    """Merge every sliding window holding >= threshold events into episodes.

    ``events`` must be time-sorted. Consecutive covered events more than ``window`` apart
    start a new episode. The trigger is the event that first brought a window to threshold.
    """
    n = len(events)
    covered = [False] * n
    trigger_idx: dict[int, int] = {}
    j = 0
    for i in range(n):
        while j < n and events[j].timestamp - events[i].timestamp <= window:
            j += 1
        if j - i >= threshold:
            for k in range(i, j):
                covered[k] = True
            trigger_idx[i] = i + threshold - 1
    episodes: list[Episode] = []
    k = 0
    while k < n:
        if not covered[k]:
            k += 1
            continue
        start = k
        while k + 1 < n and covered[k + 1] and events[k + 1].timestamp - events[k].timestamp <= window:
            k += 1
        triggers = [t for i, t in trigger_idx.items() if start <= i <= k]
        episodes.append(Episode(events[start:k + 1], events[min(triggers)]))
        k += 1
    return episodes


def _alert_id(rule_id: str, key: str, first_log_id: str) -> str:
    return "ALT-" + hashlib.sha1(f"{rule_id}|{key}|{first_log_id}".encode()).hexdigest()[:8].upper()


def _fmt(ts) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S UTC")


def _make_alert(rule: RuleDef, key: str, logs: list[LogEntry], trigger: LogEntry, *, severity: str,
                summary: str, why: str, evidence: list[Evidence], ip: Optional[str]) -> Alert:
    hosts = sorted({l.host for l in logs})
    services = sorted({l.service for l in logs})
    return Alert(
        id=_alert_id(rule.id, key, logs[0].id),
        rule_id=rule.id, rule_name=rule.name, category=rule.category, description=rule.description,
        severity=severity, source_ip=ip,
        service=", ".join(services), host=", ".join(hosts),
        triggering_event=f"{trigger.id}: {trigger.message}",
        detected_at=trigger.timestamp, first_seen=logs[0].timestamp, last_seen=logs[-1].timestamp,
        evidence_summary=summary, evidence=evidence, why_triggered=why,
        log_ids=[l.id for l in logs], suggested_steps=rule.steps,
    )


def _group(logs: list[LogEntry], pred: Callable[[LogEntry], bool], key: Callable[[LogEntry], Optional[str]]):
    groups: dict[str, list[LogEntry]] = {}
    for l in logs:
        if pred(l):
            k = key(l)
            if k:
                groups.setdefault(k, []).append(l)
    return groups


def _span(logs: list[LogEntry]) -> str:
    secs = int((logs[-1].timestamp - logs[0].timestamp).total_seconds())
    return f"{secs // 60}m {secs % 60:02d}s"


def _rule_failed_logins(logs, params):
    rule, out = RULES["repeated_failed_logins"], []
    thr, win = params["threshold"], params["window_minutes"]
    for ip, evs in _group(logs, lambda l: l.event_type == "login_failed", lambda l: l.source_ip).items():
        for ep in find_episodes(evs, thr, timedelta(minutes=win)):
            users = sorted({l.user for l in ep.logs if l.user})
            out.append(_make_alert(
                rule, ip, ep.logs, ep.trigger, severity=rule.severity, ip=ip,
                summary=f"{len(ep.logs)} failed logins from {ip} over {_span(ep.logs)} ({len(users)} account(s))",
                why=f"{thr} or more failed logins from {ip} occurred within {win} minutes "
                    f"(threshold {thr}, window {win} min). The threshold was reached at {_fmt(ep.trigger.timestamp)}.",
                evidence=[Evidence(label="Source IP", value=ip),
                          Evidence(label="Failed logins in episode", value=str(len(ep.logs))),
                          Evidence(label="Accounts targeted", value=", ".join(users)),
                          Evidence(label="First / last attempt", value=f"{_fmt(ep.logs[0].timestamp)} / {_fmt(ep.logs[-1].timestamp)}")]))
    return out


def _rule_brute_force(logs, params):
    rule, out = RULES["brute_force"], []
    thr, win = params["threshold"], params["window_minutes"]
    successes: dict[str, list[LogEntry]] = _group(logs, lambda l: l.event_type == "login_success", lambda l: l.source_ip)
    for ip, evs in _group(logs, lambda l: l.event_type == "login_failed", lambda l: l.source_ip).items():
        for ep in find_episodes(evs, thr, timedelta(minutes=win)):
            users = sorted({l.user for l in ep.logs if l.user})
            later = [s for s in successes.get(ip, [])
                     if ep.logs[0].timestamp <= s.timestamp <= ep.logs[-1].timestamp + timedelta(minutes=win)]
            ev = [Evidence(label="Source IP", value=ip),
                  Evidence(label="Failed logins in episode", value=str(len(ep.logs))),
                  Evidence(label="Distinct accounts targeted", value=f"{len(users)} ({', '.join(users)})"),
                  Evidence(label="Duration", value=_span(ep.logs)),
                  Evidence(label="Successful login from same IP afterwards",
                           value=f"Yes - '{later[0].user}' at {_fmt(later[0].timestamp)}" if later else "No")]
            all_logs = sorted(ep.logs + later[:1], key=lambda l: l.timestamp)
            out.append(_make_alert(
                rule, ip, all_logs, ep.trigger, severity="critical" if later else rule.severity, ip=ip,
                summary=f"{len(ep.logs)} failed logins from {ip} across {len(users)} accounts"
                        + (f", followed by a successful login as '{later[0].user}'" if later else ""),
                why=f"{thr} or more failed logins from one IP within {win} minutes matches the brute-force pattern "
                    f"(threshold {thr}, window {win} min)."
                    + (" Severity is critical because the same IP then authenticated successfully." if later else ""),
                evidence=ev))
    return out


def _rule_watchlist(logs, params):
    rule, out = RULES["suspicious_ip_access"], []
    gap = timedelta(minutes=params["gap_minutes"])
    for ip, evs in _group(logs, lambda l: l.source_ip in WATCHLIST_IPS, lambda l: l.source_ip).items():
        for ep in find_episodes(evs, 1, gap):
            targets = sorted({l.host for l in ep.logs})
            out.append(_make_alert(
                rule, ip, ep.logs, ep.trigger, severity=rule.severity, ip=ip,
                summary=f"{len(ep.logs)} event(s) from watchlisted address {ip} on {', '.join(targets)}",
                why=f"{ip} is on the demo watchlist and generated {len(ep.logs)} event(s). "
                    "Watchlist membership is a prompt to review, not proof of malicious intent.",
                evidence=[Evidence(label="Source IP", value=ip),
                          Evidence(label="Watchlist", value=", ".join(WATCHLIST_IPS)),
                          Evidence(label="Events", value=str(len(ep.logs))),
                          Evidence(label="Hosts touched", value=", ".join(targets))]))
    return out


def _rule_priv_esc(logs, params):
    rule, out = RULES["privilege_escalation"], []
    for l in logs:
        if l.event_type != "privilege_escalation":
            continue
        if l.user in APPROVED_ADMINS or l.details.get("change_ticket"):
            continue
        out.append(_make_alert(
            rule, l.user or "?", [l], l, severity=rule.severity, ip=l.source_ip,
            summary=f"'{l.user}' elevated privileges to '{l.details.get('target_role', '?')}' on {l.host} with no change ticket",
            why=f"'{l.user}' is not in the approved-admin list ({', '.join(APPROVED_ADMINS)}) and the event "
                "carries no change ticket.",
            evidence=[Evidence(label="Actor", value=str(l.user)),
                      Evidence(label="Target role", value=str(l.details.get("target_role", "unknown"))),
                      Evidence(label="Mechanism", value=str(l.details.get("mechanism", "unknown"))),
                      Evidence(label="Change ticket", value="None recorded"),
                      Evidence(label="Host", value=l.host)]))
    return out


def _rule_http_auth(logs, params):
    rule, out = RULES["http_auth_errors"], []
    thr, win = params["threshold"], params["window_minutes"]
    groups = _group(logs, lambda l: l.event_type == "http_request" and l.status_code in (401, 403), lambda l: l.source_ip)
    for ip, evs in groups.items():
        for ep in find_episodes(evs, thr, timedelta(minutes=win)):
            c401 = sum(1 for l in ep.logs if l.status_code == 401)
            paths = sorted({str(l.details.get("path")) for l in ep.logs})
            out.append(_make_alert(
                rule, ip, ep.logs, ep.trigger, severity=rule.severity, ip=ip,
                summary=f"{len(ep.logs)} HTTP 401/403 responses to {ip} over {_span(ep.logs)}",
                why=f"{thr} or more 401/403 responses to one IP within {win} minutes (threshold {thr}, window {win} min).",
                evidence=[Evidence(label="Source IP", value=ip),
                          Evidence(label="401 / 403 responses", value=f"{c401} / {len(ep.logs) - c401}"),
                          Evidence(label="Paths requested", value=", ".join(paths)),
                          Evidence(label="Duration", value=_span(ep.logs))]))
    return out


def _rule_error_spike(logs, params):
    rule, out = RULES["error_spike"], []
    thr, win = params["threshold"], params["window_minutes"]
    groups = _group(logs, lambda l: l.level in ("ERROR", "CRITICAL"), lambda l: l.service)
    for service, evs in groups.items():
        for ep in find_episodes(evs, thr, timedelta(minutes=win)):
            crit = sum(1 for l in ep.logs if l.level == "CRITICAL")
            kinds = sorted({str(l.details.get("exception", "error")) for l in ep.logs})
            restarts = [l for l in logs if l.event_type == "service_restart" and l.service == service
                        and ep.logs[0].timestamp <= l.timestamp <= ep.logs[-1].timestamp + timedelta(minutes=win * 2)]
            all_logs = sorted(ep.logs + restarts, key=lambda l: l.timestamp)
            out.append(_make_alert(
                rule, service, all_logs, ep.trigger, severity=rule.severity, ip=None,
                summary=f"{len(ep.logs)} error events from {service} over {_span(ep.logs)}"
                        + (f"; service restarted at {_fmt(restarts[0].timestamp)}" if restarts else ""),
                why=f"{thr} or more ERROR/CRITICAL events from one service within {win} minutes "
                    f"(threshold {thr}, window {win} min).",
                evidence=[Evidence(label="Service", value=service),
                          Evidence(label="Error / critical events", value=f"{len(ep.logs) - crit} / {crit}"),
                          Evidence(label="Error types", value=", ".join(kinds)),
                          Evidence(label="Restart observed", value=_fmt(restarts[0].timestamp) if restarts else "No")]))
    return out


_EVALUATORS = {
    "repeated_failed_logins": _rule_failed_logins,
    "brute_force": _rule_brute_force,
    "suspicious_ip_access": _rule_watchlist,
    "privilege_escalation": _rule_priv_esc,
    "http_auth_errors": _rule_http_auth,
    "error_spike": _rule_error_spike,
}


def detect(logs: list[LogEntry], settings: Optional[dict[str, dict]] = None) -> list[Alert]:
    """Run all enabled rules over time-sorted logs; returns alerts sorted by detection time."""
    settings = settings or default_settings()
    alerts: list[Alert] = []
    for rule_id, fn in _EVALUATORS.items():
        cfg = settings.get(rule_id, {"enabled": True, "params": RULES[rule_id].default_params})
        if cfg.get("enabled", True):
            alerts += fn(logs, {**RULES[rule_id].default_params, **cfg.get("params", {})})
    return sorted(alerts, key=lambda a: (a.detected_at, a.id))
