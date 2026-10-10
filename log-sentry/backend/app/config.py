"""Runtime configuration and detection-rule defaults."""
import os
from pathlib import Path
from datetime import datetime, timezone

from dotenv import load_dotenv

load_dotenv()

CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()
]
# SQLite file for persisted state (simulated/uploaded logs, alert statuses, rule edits).
# Set LOGSENTRY_DB= (empty) for pure in-memory mode.
_default_db = str(Path(__file__).resolve().parents[1] / "data" / "logsentry.db")
DB_PATH = os.getenv("LOGSENTRY_DB", _default_db)
# Future: DATABASE_URL (PostgreSQL). The prototype uses the in-memory repository.
DATABASE_URL = os.getenv("DATABASE_URL", "")

SEED = int(os.getenv("DEMO_SEED", "20261009"))
# Fixed anchor so the seeded dataset (and every metric) is identical on every launch.
DATASET_END = datetime(2026, 10, 9, 12, 0, 0, tzinfo=timezone.utc)

# Source IPs on the *demo* watchlist. Appearing here only means "worth a look" in this
# synthetic dataset; it is not a claim that the address is malicious.
WATCHLIST_IPS = ["10.66.6.21", "10.66.6.88", "10.66.6.103"]

# Actors allowed to change privileges without raising an alert.
APPROVED_ADMINS = ["admin", "erin", "svc-deploy"]

LEVELS = ["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"]
LEVEL_RANK = {lvl: i for i, lvl in enumerate(LEVELS)}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
