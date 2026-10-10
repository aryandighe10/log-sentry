# Detection rules

All rules are deterministic: the same logs and settings always produce the same alerts (same IDs, timestamps, evidence). Implementation: `backend/app/detection.py`. Thresholds can be edited on the **Settings** page or via `PATCH /api/rules/{rule_id}`.

Windowed rules look at every sliding window of the configured length. Overlapping windows are merged into one **episode**, so a long attack yields one alert. The alert's *detection time* is the timestamp of the event that first brought a window up to the threshold.

| Rule id | Category | Severity | Fires when | Defaults |
|---|---|---|---|---|
| `repeated_failed_logins` | Failed Logins | medium | One source IP has `threshold` or more `login_failed` events within `window_minutes` | 5 in 10 min |
| `brute_force` | Brute Force | high (critical if the same IP logs in successfully afterwards) | One source IP has `threshold` or more `login_failed` events within `window_minutes` | 10 in 10 min |
| `suspicious_ip_access` | Suspicious IP | medium | Any event from an address on the demo watchlist (`config.WATCHLIST_IPS`); events less than `gap_minutes` apart are grouped | gap 60 min |
| `privilege_escalation` | Privilege Escalation | high | A `privilege_escalation` event whose actor is not in `config.APPROVED_ADMINS` and that has no `change_ticket` | none |
| `http_auth_errors` | Auth Errors (401/403) | medium | One source IP receives `threshold` or more HTTP 401/403 responses within `window_minutes` | 8 in 5 min |
| `error_spike` | Error Spike | high | One service logs `threshold` or more ERROR/CRITICAL events within `window_minutes` | 8 in 5 min |

Every alert carries: rule name and description, severity, triggering event, detection timestamp, evidence (labelled facts), a "why it triggered" explanation, the IDs of the logs involved, and suggested investigation steps. Evidence and suggested steps are kept separate in the UI; watchlist membership and alerts are never presented as proof of malicious activity.

## Seed dataset scenarios

The seed (`backend/app/seed.py`, 1,123 events over 24 h ending 2026-10-09 ~12:00 UTC) is fixed, so results are identical on every launch.

| Scenario | Expected alerts |
|---|---|
| 14 failures from 10.66.6.21 across 8 usernames at ~03:12, then a login as `admin` | Failed Logins, Brute Force (critical), Suspicious IP |
| 3 requests from watchlisted 10.66.6.88 at ~05:30 | Suspicious IP |
| 12 × 401/403 from 192.168.50.14 on api-01 at ~07:40 | Auth Errors |
| 6 failed logins for `carol` from 10.20.4.37 at ~09:05, then success | Failed Logins only (below brute-force threshold) |
| `dave` sudo to root, no ticket, at 10:30 | Privilege Escalation |
| 14 errors on payments-service at ~11:20 then a supervisor restart | Error Spike |
| `erin` sudo to root with ticket CHG-1042; scheduled scheduler restart; typo'd single login failures; ordinary traffic | **No alerts** |

## Simulated batches

`POST /api/logs/simulate` appends events after the latest log, using a generator seeded by the batch number (reproducible). With `scenario: "auto"` batches cycle: brute force → 401/403 burst → privilege escalation → error spike → normal only.
