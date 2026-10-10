"""Deterministic demo dataset: 24h of synthetic events ending at DATASET_END."""
from datetime import datetime, timedelta
from random import Random

from . import scenarios as sc
from .config import DATASET_END, SEED


def build_seed_events() -> list[dict]:
    rng = Random(SEED)
    start = DATASET_END - timedelta(hours=24)
    events: list[dict] = []

    # Background traffic: busier during working hours (UTC 06-18).
    for h in range(24):
        hour_start = start + timedelta(hours=h)
        busy = 6 <= hour_start.hour < 18
        events += sc.normal_activity(rng, hour_start, 3600, rng.randint(55, 75) if busy else rng.randint(18, 30))

    def at(hour: int, minute: int) -> datetime:
        """Wall-clock time within the 24h window ending at DATASET_END."""
        t = DATASET_END.replace(hour=hour, minute=minute, second=0)
        return t if t < DATASET_END else t - timedelta(days=1)

    # Benign: scheduled maintenance restart, and an approved privilege change with a ticket.
    events.append(sc._ev(at(18, 0), "batch-01.sentry.lab", "scheduler", "INFO", "service_restart",
                         "Service scheduler restarted (scheduled maintenance window)", reason="maintenance"))
    events += sc.privilege_escalation(at(21, 15), "erin", ticket="CHG-1042", ip="10.20.3.8")

    # Triggering scenarios (each fires a different subset of rules).
    events += sc.brute_force(rng, at(3, 12), "10.66.6.21")                      # failed logins + brute force + watchlist
    events += sc.suspicious_ip_access(rng, at(5, 30), "10.66.6.88")             # watchlist only
    events += sc.http_auth_errors(rng, at(7, 40), "192.168.50.14")              # 401/403 burst
    events += sc.failed_logins(rng, at(9, 5), "10.20.4.37", "carol", count=6)   # repeated failures, single account
    events += sc.privilege_escalation(at(10, 30), "dave", ticket=None)          # unapproved escalation
    events += sc.error_spike(rng, at(11, 20))                                   # error spike + restart
    return events
