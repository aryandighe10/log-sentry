"""Repository: owns logs, alerts and rule settings (in memory, optionally mirrored to SQLite).

The seed dataset is rebuilt on every start; simulated/uploaded logs, alert statuses and rule
edits are persisted through ``Storage`` when a database path is configured. To move to
PostgreSQL later, replace this class (and storage.py) with one exposing the same methods.
"""
import copy
import threading
from datetime import datetime, timedelta, timezone
from random import Random
from typing import Optional

from . import scenarios as sc
from .config import DB_PATH, SEED
from .detection import RULES, default_settings, detect
from .parser import parse_text
from .schemas import Alert, LogEntry, StatusChange
from .seed import build_seed_events
from .storage import Storage

ALLOWED_TRANSITIONS = {
    "open": {"investigating", "resolved"},
    "investigating": {"open", "resolved"},
    "resolved": {"open"},
}
SCENARIO_CYCLE = ["brute_force", "http_auth_errors", "privilege_escalation", "error_spike", "normal"]


class Repository:
    def __init__(self, db_path: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self.storage = Storage(db_path)
        self._load()

    # ---- lifecycle -------------------------------------------------------------------
    def _load(self) -> None:
        """Seed data + anything persisted from earlier sessions."""
        with self._lock:
            self.logs: list[LogEntry] = []
            self.alerts: dict[str, Alert] = {}
            self.rule_settings = default_settings()
            self._next_id = 1
            self._append(build_seed_events(), origin="seed", batch=0, persist=False)
            saved = self.storage.load_logs()
            if saved:
                self.logs = sorted(self.logs + saved, key=lambda l: (l.timestamp, l.id))
                self._next_id = max(int(l.id.split("-")[1]) for l in self.logs) + 1
            self.batch_counter = self.storage.get_meta("batch_counter")
            for rid, cfg in self.storage.load_rules().items():
                if rid in self.rule_settings:
                    self.rule_settings[rid]["enabled"] = cfg.get("enabled", True)
                    self.rule_settings[rid]["params"].update(cfg.get("params", {}))
            self.run_detection()
            for aid, st in self.storage.load_alert_states().items():
                if aid in self.alerts:
                    a = self.alerts[aid]
                    a.status, a.status_history = st["status"], st["history"]
                    a.updated_at = datetime.fromisoformat(st["updated_at"]) if st["updated_at"] else None

    def reset(self) -> None:
        """Discard all user state (persisted too) and restore the seed dataset."""
        with self._lock:
            self.storage.clear()
            self._load()

    def _append(self, events: list[dict], origin: str, batch: int, persist: bool = True) -> list[LogEntry]:
        out = []
        for e in sorted(events, key=lambda e: e["timestamp"]):
            e = {**e, "timestamp": e["timestamp"].replace(microsecond=0)}
            out.append(LogEntry(id=f"LOG-{self._next_id:06d}", origin=origin, batch=batch, **e))
            self._next_id += 1
        self.logs.extend(out)
        self.logs.sort(key=lambda l: (l.timestamp, l.id))  # uploads may predate existing logs
        if persist:
            self.storage.save_logs(out)
        return out

    # ---- logs ------------------------------------------------------------------------
    @property
    def reference_time(self) -> datetime:
        return self.logs[-1].timestamp if self.logs else datetime.now(timezone.utc)

    def log_flags(self) -> dict[str, list[str]]:
        """log id -> ids of alerts whose evidence includes that log."""
        flags: dict[str, list[str]] = {}
        for a in self.alerts.values():
            for lid in a.log_ids:
                flags.setdefault(lid, []).append(a.id)
        return flags

    def get_logs(self, ids: list[str]) -> list[LogEntry]:
        wanted = set(ids)
        return [l for l in self.logs if l.id in wanted]

    # ---- detection / alerts ------------------------------------------------------------
    def run_detection(self) -> int:
        """Re-run all rules. Existing alerts keep their status; returns count of new alerts."""
        with self._lock:
            detected = {a.id: a for a in detect(self.logs, self.rule_settings)}
            new = 0
            for aid, fresh in detected.items():
                old = self.alerts.get(aid)
                if old:
                    fresh.status, fresh.status_history, fresh.updated_at = old.status, old.status_history, old.updated_at
                else:
                    fresh.status_history = [StatusChange(status="open", at=fresh.detected_at, note="Created by detection rule")]
                    new += 1
                self.alerts[aid] = fresh
            # Alerts that no longer fire (e.g. threshold raised) are dropped unless someone has worked on them.
            for aid in [i for i, a in self.alerts.items() if i not in detected and a.status == "open"]:
                del self.alerts[aid]
            return new

    def update_alert(self, alert_id: str, status: str, note: Optional[str]) -> Alert:
        with self._lock:
            alert = self.alerts[alert_id]
            if status not in ALLOWED_TRANSITIONS[alert.status]:
                raise ValueError(f"Cannot move alert from '{alert.status}' to '{status}'")
            now = datetime.now(timezone.utc)
            alert.status = status  # type: ignore[assignment]
            alert.updated_at = now
            alert.status_history.append(StatusChange(status=status, at=now, note=note))  # type: ignore[arg-type]
            self.storage.save_alert_state(alert.id, alert.status, alert.status_history, now)
            return copy.deepcopy(alert)

    # ---- rules -----------------------------------------------------------------------
    def update_rule(self, rule_id: str, enabled: Optional[bool], params: Optional[dict[str, int]]) -> None:
        with self._lock:
            cfg = self.rule_settings[rule_id]
            if params:
                unknown = set(params) - set(RULES[rule_id].default_params)
                if unknown:
                    raise ValueError(f"Unknown parameter(s): {', '.join(sorted(unknown))}")
                if any(v < 1 for v in params.values()):
                    raise ValueError("Parameter values must be 1 or greater")
                cfg["params"].update(params)
            if enabled is not None:
                cfg["enabled"] = enabled
            self.storage.save_rule(rule_id, cfg)
            self.run_detection()

    # ---- simulation / upload -----------------------------------------------------------
    def _next_batch(self) -> int:
        self.batch_counter += 1
        self.storage.set_meta("batch_counter", self.batch_counter)
        return self.batch_counter

    def simulate(self, count: int, scenario: str) -> dict:
        with self._lock:
            batch = self._next_batch()
            rng = Random(SEED + batch)  # deterministic per batch number
            if scenario == "auto":
                scenario = SCENARIO_CYCLE[(batch - 1) % len(SCENARIO_CYCLE)]
            base = self.reference_time + timedelta(minutes=1)
            ip = f"10.77.{batch % 250}.{rng.randint(10, 250)}"
            events = sc.normal_activity(rng, base, 15 * 60, count)
            t0 = base + timedelta(minutes=2)
            if scenario == "brute_force":
                events += sc.brute_force(rng, t0, ip, count=12, success_after=bool(batch % 2))
            elif scenario == "http_auth_errors":
                events += sc.http_auth_errors(rng, t0, ip, count=10)
            elif scenario == "privilege_escalation":
                events += sc.privilege_escalation(t0, rng.choice(["frank", "bob"]), host="api-01.sentry.lab",
                                                  service="api-service", ip=sc.USER_IPS["frank"])
            elif scenario == "error_spike":
                events += sc.error_spike(rng, t0, service="orders-service", host="ord-01.sentry.lab", count=11)
            entries = self._append(events, origin="simulated", batch=batch)
            new_alerts = self.run_detection()
            return {"batch": batch, "scenario": scenario, "generated": len(entries), "new_alerts": new_alerts,
                    "total_logs": len(self.logs), "total_alerts": len(self.alerts)}

    def ingest_upload(self, text: str, filename: str, host: str) -> dict:
        """Parse an uploaded file and add its events. Rejected lines are counted and reported."""
        with self._lock:
            events, stats = parse_text(text, host=host)
            batch = self._next_batch()
            for e in events:
                e["details"] = {**e["details"], "source_file": filename}
            entries = self._append(events, origin="uploaded", batch=batch) if events else []
            new_alerts = self.run_detection() if events else 0
            return {**stats, "filename": filename, "batch": batch, "new_alerts": new_alerts,
                    "total_logs": len(self.logs), "total_alerts": len(self.alerts),
                    "earliest": entries[0].timestamp if entries else None,
                    "latest": entries[-1].timestamp if entries else None}


repo = Repository(DB_PATH)
