"""Optional SQLite persistence (Python stdlib, free, no server).

Only *user-generated* state is stored: simulated/uploaded logs, alert status history and
rule settings. The seed dataset is regenerated deterministically on every start, and alerts
are recomputed by the detection engine (their ids are stable, so saved statuses re-attach).
With ``path`` empty the storage is a no-op and everything stays in memory.
"""
import json
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from .schemas import LogEntry, StatusChange

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alert_state (id TEXT PRIMARY KEY, status TEXT NOT NULL,
    history TEXT NOT NULL, updated_at TEXT);
CREATE TABLE IF NOT EXISTS rule_settings (rule_id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Storage:
    def __init__(self, path: Optional[str]) -> None:
        self.enabled = bool(path)
        self._lock = threading.Lock()
        self._db: Optional[sqlite3.Connection] = None
        if self.enabled:
            Path(path).parent.mkdir(parents=True, exist_ok=True)  # type: ignore[arg-type]
            self._db = sqlite3.connect(path, check_same_thread=False)  # type: ignore[arg-type]
            self._db.executescript(SCHEMA)

    def _run(self, sql: str, args: tuple = ()) -> None:
        if not self._db:
            return
        with self._lock, self._db:
            self._db.execute(sql, args)

    # ---- writes --------------------------------------------------------------------
    def save_logs(self, logs: list[LogEntry]) -> None:
        if not self._db:
            return
        with self._lock, self._db:
            self._db.executemany("INSERT OR REPLACE INTO logs VALUES (?, ?)",
                                 [(l.id, l.model_dump_json()) for l in logs])

    def save_alert_state(self, alert_id: str, status: str, history: list[StatusChange], updated_at) -> None:
        self._run("INSERT OR REPLACE INTO alert_state VALUES (?, ?, ?, ?)",
                  (alert_id, status, json.dumps([h.model_dump(mode="json") for h in history]),
                   updated_at.isoformat() if updated_at else None))

    def save_rule(self, rule_id: str, cfg: dict) -> None:
        self._run("INSERT OR REPLACE INTO rule_settings VALUES (?, ?)", (rule_id, json.dumps(cfg)))

    def set_meta(self, key: str, value: int) -> None:
        self._run("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))

    def clear(self) -> None:
        if not self._db:
            return
        with self._lock, self._db:
            for t in ("logs", "alert_state", "rule_settings", "meta"):
                self._db.execute(f"DELETE FROM {t}")

    # ---- reads ---------------------------------------------------------------------
    def load_logs(self) -> list[LogEntry]:
        if not self._db:
            return []
        return [LogEntry.model_validate_json(r[0]) for r in self._db.execute("SELECT data FROM logs")]

    def load_alert_states(self) -> dict[str, dict]:
        if not self._db:
            return {}
        return {r[0]: {"status": r[1], "history": [StatusChange(**h) for h in json.loads(r[2])], "updated_at": r[3]}
                for r in self._db.execute("SELECT id, status, history, updated_at FROM alert_state")}

    def load_rules(self) -> dict[str, dict]:
        if not self._db:
            return {}
        return {r[0]: json.loads(r[1]) for r in self._db.execute("SELECT rule_id, data FROM rule_settings")}

    def get_meta(self, key: str, default: int = 0) -> int:
        if not self._db:
            return default
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return int(row[0]) if row else default
