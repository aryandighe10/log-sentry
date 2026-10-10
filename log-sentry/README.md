# Log Sentry (prototype)

A SIEM-style log monitoring dashboard: React + TypeScript + Tailwind + Recharts frontend, FastAPI backend with a deterministic rule-based detection engine. The built-in dataset is **simulated**; you can also upload your own log files. Alerts mean a rule threshold was met, never that an attack is confirmed.

```
log-sentry/
  backend/    FastAPI app (app/), tests (tests/), requirements.txt, .env.example
  frontend/   Vite + React + TS + Tailwind, package.json, .env.example
  docs/       DETECTION_RULES.md
  sample_logs/seed_logs.jsonl   exported seed dataset
  sample_logs/sample_upload.log  file to try the Upload feature (access log + sshd lines)
```

Requirements: Python 3.10+ and Node.js 18+ (tested with Python 3.14, Node 24, Windows 11).

## Setup (PowerShell)

```powershell
cd log-sentry\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
Copy-Item .env.example .env       # optional

cd ..\frontend
npm install
Copy-Item .env.example .env       # optional
```

## Run (two terminals)

```powershell
# Terminal 1 - API on http://127.0.0.1:8000 (Swagger UI at /docs)
cd log-sentry\backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000

# Terminal 2 - UI on http://localhost:5173
cd log-sentry\frontend
npm run dev
```

Open http://localhost:5173. The dev server proxies `/api` to the backend.

## Tests

```powershell
cd log-sentry\backend
.\.venv\Scripts\Activate.ps1
pytest                      # 41 tests: detection, API, upload parser, SQLite persistence
cd ..\frontend; npm run build   # type-checks and builds the UI
```

## Demo walkthrough

1. **Overview** - cards, charts and recent alerts, all computed from the seed dataset. Switch the range (1h/6h/24h/7d).
2. **Threat Detection** - 8 alerts. Filter by severity/status; *Mark investigating*, *Resolve*, *Reopen* are saved to SQLite and survive restarts.
3. **Incident Investigation** - click *View details* on the critical Brute Force alert: summary, why the rule fired, observed evidence vs. suggested next steps, related logs, timeline.
4. **Live Logs** - search `10.66.6.21`, sort columns, expand a row, tick *Suspicious only*. Click **Generate simulated logs** (scenario *Brute-force login pattern*): new rows appear and new alerts show in Threat Detection.
5. **Upload** - on Live Logs, choose `sample_logs\sample_upload.log`: 28 lines parsed, 1 rejected (shown with a sample), 2 new alerts. Supported: Apache/Nginx access logs, sshd syslog, JSON Lines (e.g. `sample_logs\seed_logs.jsonl`); max 5 MB.
6. **Settings** - lower a threshold (e.g. Repeated failed logins to 20) and watch alerts update; *Reset demo data* restores the seed.

## API

`GET /api/health`, `GET /api/logs`, `GET /api/logs/facets`, `POST /api/logs/simulate`, `POST /api/logs/upload` (raw text body), `GET /api/alerts`, `GET /api/alerts/{id}`, `PATCH /api/alerts/{id}`, `GET /api/metrics`, `GET /api/rules`, `PATCH /api/rules/{id}`, `POST /api/demo/reset`. Filters, sorting and pagination are documented in Swagger UI.

## Design notes

- Persistence: simulated/uploaded logs, alert statuses and rule edits are saved to a local SQLite file (`backend/data/logsentry.db`, free, stdlib only) and restored on restart. The seed dataset is regenerated each start and alerts are recomputed (alert IDs are stable, so saved statuses re-attach). **Settings -> Reset demo data** wipes the saved state; set `LOGSENTRY_DB=` (empty) for in-memory mode. `repository.py`/`storage.py` are the only storage code, so PostgreSQL can replace them later.
- Detection (`detection.py`) is a pure function of logs + settings. Rules and thresholds: `docs/DETECTION_RULES.md`.
- Time ranges are relative to the newest log, not the wall clock, so the demo looks the same whenever you run it.
- Uploaded logs are not tied to the 24h seed window: use the **All** range on Overview or Live Logs to see them if their dates differ. Unparseable lines are always counted and sampled, never silently dropped.
- Out of scope for v1: ML, live streaming, cloud integrations, authentication.
