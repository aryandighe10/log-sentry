# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Layout

- `PBL 3- LogSentry SRS document.docx` - course SRS (v1.0). Describes a *different* stack (Node/Express/PostgreSQL, Apache/Nginx file upload, JWT/RBAC). See "SRS vs. prototype" below.
- `log-sentry/` - the working prototype (FastAPI backend + React/TS frontend). Its README has full setup/demo steps.

## Commands (PowerShell, from `log-sentry/`)

```powershell
# backend (venv already at backend\.venv)
cd backend; .\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000    # API + Swagger at /docs
pytest                                       # all tests
pytest tests/test_detection.py::test_brute_force_escalates_to_critical_after_success   # single test
python -m app.export_sample                  # regenerate ../sample_logs/seed_logs.jsonl

# frontend
cd frontend; npm run dev                     # http://localhost:5173, proxies /api -> :8000
npm run build                                # tsc type-check + production build (no lint/test runner configured)
```

## Architecture

**Backend (`backend/app`)** - one `Repository` singleton (`repository.py`) holds logs/alerts/rule settings in memory and mirrors user state to SQLite via `storage.py` (simulated/uploaded logs, alert status history, rule edits; seed data and alerts are recomputed on start, saved statuses re-attach by stable alert id). Tests disable the DB with `LOGSENTRY_DB=""` (set in `tests/conftest.py`). Swapping in PostgreSQL means reimplementing these two modules.
- `parser.py` parses uploaded files (Apache/Nginx access logs, sshd syslog, JSON Lines) per line; rejects are counted/sampled, never dropped. `POST /api/logs/upload` takes the raw text body (no multipart dependency). Log ids come from a monotonically increasing counter and `repo.logs` is kept time-sorted (uploads can predate existing logs).
- `scenarios.py` generates synthetic events (benign mix + attack patterns). Used by both `seed.py` (fixed seed + fixed `DATASET_END` anchor, so the dataset is identical every launch) and `Repository.simulate` (RNG seeded by batch number; appends logs after the newest timestamp).
- `detection.py` - `detect(logs, settings)` is a **pure, deterministic** function. Windowed rules use `find_episodes` (sliding window -> merged episodes). Alert IDs are a hash of rule + key + first log id, so re-running detection is idempotent.
- `Repository.run_detection` re-runs all rules after every simulate/threshold change and merges results by alert ID, preserving user-set `status`/history. Open alerts that stop firing are dropped; worked-on ones are kept.
- `services.py` holds log filtering/sorting/pagination, alert detail (timeline) and metrics. Time ranges are relative to the **newest log**, not wall-clock.
- `main.py` is thin routing + validation; `schemas.py` has all Pydantic models.
- Log "suspicious" flags are derived (a log is suspicious iff some alert cites it), never stored.

**Frontend (`frontend/src`)** - Vite + React Router; one page per sidebar item in `pages/`, shared UI in `components/ui.tsx`, typed fetch wrapper in `api.ts`, `useAsync` hook in `hooks.ts`. No global store; pages refetch on mount/param change.

## Invariants to preserve
- Everything shown is labelled simulated; UI copy must not claim an IP/attack is confirmed malicious. Keep "observed evidence" separate from "suggested next steps".
- Metrics must be derived from the dataset; no random values at render/request time.
- Detection must stay deterministic (no ML, no wall-clock in `detect`).
- Alert status transitions: open<->investigating, open/investigating->resolved, resolved->open (others 409).

## SRS vs. prototype
The SRS mandates Node/Express/PostgreSQL, real Apache/Nginx log upload, JWT + Admin/Viewer/Super Admin roles, audit trail, reports (CSV/PDF), and a 3-rule set. The prototype intentionally uses FastAPI + simulated data per the v1 brief (no auth, no upload). Check with the user before aligning code to the SRS.
