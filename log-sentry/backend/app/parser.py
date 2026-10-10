"""Parsers for user-supplied log files.

Supported line formats (detected per line, so mixed files work):
  * Apache / Nginx access logs (Common and Combined Log Format)
  * sshd authentication lines in syslog format ("Failed password for ...", "Accepted ...")
  * JSON Lines, using the same field names as the API (``timestamp`` and ``message`` required)

Lines that match none of these are counted as rejected, never silently dropped.
"""
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Optional

ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "(?P<agent>[^"]*)")?'
)
SSH_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) (?P<host>\S+) sshd(?:\[\d+\])?: "
    r"(?P<result>Failed password|Accepted password|Accepted publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+)"
)
EVENT_TYPES = {"http_request", "login_success", "login_failed", "app_exception", "service_restart",
               "privilege_escalation", "system"}
LEVELS = {"DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"}
LEVEL_ALIASES = {"WARNING": "WARN", "FATAL": "CRITICAL", "ERR": "ERROR", "NOTICE": "INFO", "TRACE": "DEBUG"}


def _valid_ip(value: Optional[str]) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def _parse_access(line: str, host: str) -> Optional[dict]:
    m = ACCESS_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return None
    status = int(m["status"])
    user = None if m["user"] == "-" else m["user"]
    return {
        "timestamp": ts, "host": host, "service": "web-server",
        "level": "INFO" if status < 400 else ("WARN" if status < 500 else "ERROR"),
        "event_type": "http_request", "status_code": status, "source_ip": _valid_ip(m["ip"]), "user": user,
        "message": f'{m["method"]} {m["path"]} {status}',
        "details": {"method": m["method"], "path": m["path"], "bytes": m["size"], "user_agent": m["agent"]},
    }


def _parse_ssh(line: str, host: str, year: int) -> Optional[dict]:
    m = SSH_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(f'{year} {m["mon"]} {m["day"]} {m["time"]}', "%Y %b %d %H:%M:%S").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None
    failed = m["result"] == "Failed password"
    return {
        "timestamp": ts, "host": m["host"] or host, "service": "sshd", "level": "WARN" if failed else "INFO",
        "event_type": "login_failed" if failed else "login_success", "status_code": None,
        "source_ip": _valid_ip(m["ip"]), "user": m["user"],
        "message": f'{"Failed" if failed else "Accepted"} login for user \'{m["user"]}\' ({m["result"]})',
        "details": {"method": m["result"]},
    }


def _parse_json(line: str, host: str) -> Optional[dict]:
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
        ts = datetime.fromisoformat(str(obj["timestamp"]).replace("Z", "+00:00"))
        message = str(obj["message"])[:1000]
    except (ValueError, KeyError, TypeError):
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    level = str(obj.get("level", "INFO")).upper()
    level = LEVEL_ALIASES.get(level, level)
    etype = obj.get("event_type")
    status = obj.get("status_code")
    details = obj.get("details")
    return {
        "timestamp": ts.astimezone(timezone.utc), "host": str(obj.get("host") or host),
        "service": str(obj.get("service") or "unknown"), "level": level if level in LEVELS else "INFO",
        "event_type": etype if etype in EVENT_TYPES else "system",
        "status_code": status if isinstance(status, int) else None,
        "source_ip": _valid_ip(obj.get("source_ip")), "user": obj.get("user"), "message": message,
        "details": details if isinstance(details, dict) else {},
    }


def parse_text(text: str, *, host: str = "uploaded-host", year: Optional[int] = None, max_lines: int = 50000):
    """Returns (events, stats). stats: formats, parsed, rejected, rejected_samples, truncated."""
    year = year or datetime.now(timezone.utc).year
    events: list[dict] = []
    formats: dict[str, int] = {}
    rejected: list[tuple[int, str]] = []
    rejected_count = 0
    lines = text.splitlines()
    truncated = len(lines) > max_lines
    for n, raw in enumerate(lines[:max_lines], 1):
        line = raw.strip()
        if not line:
            continue
        for name, fn in (("access_log", lambda l: _parse_access(l, host)),
                         ("sshd_syslog", lambda l: _parse_ssh(l, host, year)),
                         ("json_lines", lambda l: _parse_json(l, host))):
            ev = fn(line)
            if ev:
                events.append(ev)
                formats[name] = formats.get(name, 0) + 1
                break
        else:
            rejected_count += 1
            if len(rejected) < 5:
                rejected.append((n, line[:200]))
    return events, {
        "formats": formats, "parsed": len(events), "rejected": rejected_count, "truncated": truncated,
        "rejected_samples": [{"line": n, "text": t} for n, t in rejected],
    }
