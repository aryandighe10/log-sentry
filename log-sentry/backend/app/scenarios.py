"""Synthetic event generators. Used by both the seed dataset and the log simulator.

Each generator returns plain dicts (no ids); the repository assigns ids. All randomness
comes from a caller-supplied ``random.Random`` so output is reproducible.
"""
from datetime import datetime, timedelta
from random import Random

AUTH_HOST = "auth-01.sentry.lab"
USERS = ["alice", "bob", "carol", "dave", "erin", "frank"]
USER_IPS = {
    "alice": "10.20.1.12",
    "bob": "10.20.1.15",
    "carol": "10.20.4.37",
    "dave": "10.20.2.21",
    "erin": "10.20.3.8",
    "frank": "10.20.1.33",
}
CLIENT_IPS = list(USER_IPS.values()) + [
    "10.20.5.41", "10.20.5.42", "10.20.6.7", "10.20.6.19", "192.168.10.23", "192.168.10.57",
    "192.168.10.88", "172.16.4.9", "172.16.4.30", "10.20.7.64",
]
WEB_HOSTS = [("web-01.sentry.lab", "web-gateway"), ("web-02.sentry.lab", "web-gateway")]
API_HOSTS = [("api-01.sentry.lab", "api-service"), ("api-02.sentry.lab", "api-service")]
PATHS = ["/", "/dashboard", "/api/orders", "/api/orders/18", "/api/users/me", "/static/app.js",
         "/api/reports", "/health", "/api/search?q=invoice", "/login"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0)", "Mozilla/5.0 (X11; Linux x86_64)", "curl/8.4.0", "okhttp/4.12"]
ATTACK_USERS = ["admin", "root", "test", "guest", "svc-backup", "oracle", "postgres", "ubuntu"]


def _ev(ts, host, service, level, event_type, message, ip=None, user=None, status=None, **details):
    return {
        "timestamp": ts, "host": host, "service": service, "level": level,
        "event_type": event_type, "message": message, "source_ip": ip, "user": user,
        "status_code": status, "details": details,
    }


def _jitter(rng: Random, start: datetime, span_seconds: float) -> datetime:
    return start + timedelta(seconds=rng.uniform(0, span_seconds))


def http_event(rng: Random, ts: datetime, ip: str, status: int | None = None, path: str | None = None,
               hosts=None):
    host, service = rng.choice(hosts or (WEB_HOSTS + API_HOSTS))
    if status is None:
        status = rng.choices([200, 201, 301, 304, 404, 500], [80, 4, 4, 6, 5, 1])[0]
    method = rng.choice(["GET", "GET", "GET", "POST", "PUT"])
    path = path or rng.choice(PATHS)
    ms = int(rng.lognormvariate(4.6, 0.5))
    level = "INFO" if status < 400 else ("WARN" if status < 500 else "ERROR")
    return _ev(ts, host, service, level, "http_request", f"{method} {path} {status} {ms}ms",
               ip=ip, status=status, method=method, path=path, response_ms=ms,
               user_agent=rng.choice(AGENTS))


def login_success(ts, user, ip, method="password+mfa"):
    return _ev(ts, AUTH_HOST, "auth-service", "INFO", "login_success",
               f"User '{user}' authenticated successfully ({method})", ip=ip, user=user, auth_method=method)


def login_failed(ts, user, ip, reason="invalid password"):
    return _ev(ts, AUTH_HOST, "auth-service", "WARN", "login_failed",
               f"Failed login for user '{user}': {reason}", ip=ip, user=user, reason=reason)


def normal_activity(rng: Random, start: datetime, span_seconds: float, count: int) -> list[dict]:
    """Benign background mix: requests, successful logins, a few isolated warnings/errors."""
    events = []
    for _ in range(count):
        ts = _jitter(rng, start, span_seconds)
        roll = rng.random()
        if roll < 0.70:
            events.append(http_event(rng, ts, rng.choice(CLIENT_IPS)))
        elif roll < 0.82:
            user = rng.choice(USERS)
            events.append(login_success(ts, user, USER_IPS[user]))
        elif roll < 0.88:
            user = rng.choice(USERS)
            events.append(login_failed(ts, user, USER_IPS[user], "invalid password (typo)"))
        elif roll < 0.93:
            host, service = rng.choice(API_HOSTS + [("db-01.sentry.lab", "db-proxy")])
            exc = rng.choice(["TimeoutError: upstream took longer than 5s",
                              "KeyError: 'customer_id' missing from payload",
                              "ConnectionResetError: peer closed connection"])
            events.append(_ev(ts, host, service, "ERROR", "app_exception", f"Unhandled exception: {exc}",
                              exception=exc.split(":")[0]))
        else:
            host, service = rng.choice(API_HOSTS + WEB_HOSTS + [("batch-01.sentry.lab", "scheduler")])
            msg, lvl = rng.choice([("Health check OK", "INFO"), ("Cache warmed (412 keys)", "INFO"),
                                   ("Config reloaded", "INFO"), ("Slow GC pause 180ms", "DEBUG")])
            events.append(_ev(ts, host, service, lvl, "system", msg))
    return events


def failed_logins(rng, start, ip, user, count=6, span=420, success_after=True):
    """A few failed attempts against ONE account, optionally followed by a success."""
    events = [login_failed(start + timedelta(seconds=i * span / max(count, 1) + rng.uniform(0, 8)),
                           user, ip, "invalid password") for i in range(count)]
    if success_after:
        events.append(login_success(start + timedelta(seconds=span + 30), user, ip))
    return events


def brute_force(rng, start, ip, count=14, span=480, success_after=True):
    """Many failed logins from one IP across several usernames."""
    events = []
    for i in range(count):
        user = ATTACK_USERS[i % len(ATTACK_USERS)]
        events.append(login_failed(start + timedelta(seconds=i * span / count + rng.uniform(0, 5)),
                                   user, ip, "invalid password" if user == "admin" else "unknown user"))
    if success_after:
        events.append(login_success(start + timedelta(seconds=span + 40), "admin", ip, "password"))
    return events


def http_auth_errors(rng, start, ip, count=12, span=180, host=("api-01.sentry.lab", "api-service")):
    events = []
    for i in range(count):
        ts = start + timedelta(seconds=i * span / count + rng.uniform(0, 4))
        status = 401 if i % 3 else 403
        events.append(http_event(rng, ts, ip, status=status,
                                 path=rng.choice(["/api/users/me", "/api/orders", "/api/admin/export"]),
                                 hosts=[host]))
    return events


def privilege_escalation(start, actor, host="db-01.sentry.lab", service="db-proxy", target="root", ticket=None,
                         ip="10.20.2.21"):
    msg = f"User '{actor}' elevated privileges to '{target}' via sudo"
    extra = {"target_role": target, "mechanism": "sudo"}
    if ticket:
        msg += f" (change ticket {ticket})"
        extra["change_ticket"] = ticket
    return [_ev(start, host, service, "WARN", "privilege_escalation", msg, ip=ip, user=actor, **extra)]


def error_spike(rng, start, service="payments-service", host="pay-01.sentry.lab", count=14, span=240,
                restart=True):
    events = []
    for i in range(count):
        ts = start + timedelta(seconds=i * span / count + rng.uniform(0, 3))
        exc = rng.choice(["DatabaseTimeout: pool exhausted", "UpstreamError: 502 from ledger",
                          "OutOfMemoryError: heap"])
        events.append(_ev(ts, host, service, "ERROR" if i % 5 else "CRITICAL", "app_exception",
                          f"Unhandled exception: {exc}", exception=exc.split(":")[0]))
    if restart:
        events.append(_ev(start + timedelta(seconds=span + 90), host, service, "WARN", "service_restart",
                          f"Service {service} restarted by supervisor after repeated failures",
                          reason="crash-loop guard"))
    return events


def suspicious_ip_access(rng, start, ip, count=3, host="web-01.sentry.lab"):
    return [http_event(rng, start + timedelta(seconds=i * 40 + rng.uniform(0, 5)), ip, status=200,
                       path=rng.choice(["/", "/login", "/dashboard"]), hosts=[(host, "web-gateway")])
            for i in range(count)]
