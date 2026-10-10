from app.parser import parse_text
from app.repository import Repository

ACCESS = '203.0.113.9 - - [10/Oct/2026:13:55:36 +0000] "GET /admin HTTP/1.1" 403 199 "-" "curl/8.0"'
ACCESS_COMMON = '198.51.100.4 - bob [10/Oct/2026:13:56:00 +0000] "POST /login HTTP/1.1" 200 512'
SSH_FAIL = "Oct 10 14:00:01 srv1 sshd[991]: Failed password for invalid user admin from 203.0.113.50 port 5522 ssh2"
SSH_OK = "Oct 10 14:01:00 srv1 sshd[991]: Accepted password for alice from 10.0.0.5 port 4000 ssh2"
JSONL = '{"timestamp": "2026-10-10T14:05:00Z", "message": "boom", "level": "warning", "service": "api", "event_type": "bogus"}'


# ---- parser -----------------------------------------------------------------------
def test_parser_handles_all_formats_and_counts_rejects():
    text = "\n".join([ACCESS, ACCESS_COMMON, SSH_FAIL, SSH_OK, JSONL, "garbage line", "", '{"no": "timestamp"}'])
    events, stats = parse_text(text, year=2026)
    assert stats["parsed"] == 5 and stats["rejected"] == 2
    assert stats["formats"] == {"access_log": 2, "sshd_syslog": 2, "json_lines": 1}
    assert [s["line"] for s in stats["rejected_samples"]] == [6, 8]
    by_type = {e["event_type"] for e in events}
    assert by_type == {"http_request", "login_failed", "login_success", "system"}
    access = events[0]
    assert access["status_code"] == 403 and access["source_ip"] == "203.0.113.9" and access["level"] == "WARN"
    assert events[-1]["level"] == "WARN"  # "warning" normalised; unknown event_type -> system


def test_parser_rejects_invalid_ip_but_keeps_line():
    events, stats = parse_text('999.1.1.1 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 5')
    assert stats["parsed"] == 1 and events[0]["source_ip"] is None


# ---- upload API --------------------------------------------------------------------
def test_upload_triggers_detection(client):
    lines = [f'203.0.113.77 - - [10/Oct/2026:13:{i // 3:02d}:{i * 20 % 60:02d} +0000] "GET /api/admin HTTP/1.1" 401 10' for i in range(10)]
    r = client.post("/api/logs/upload", params={"filename": "access.log"}, content="\n".join(lines + ["bad"]))
    body = r.json()
    assert r.status_code == 200 and body["parsed"] == 10 and body["rejected"] == 1 and body["new_alerts"] == 1
    found = client.get("/api/logs", params={"q": "203.0.113.77", "page_size": 50}).json()
    assert found["total"] == 10 and all(i["origin"] == "uploaded" and i["suspicious"] for i in found["items"])
    assert found["items"][0]["details"]["source_file"] == "access.log"
    assert client.get("/api/alerts", params={"q": "203.0.113.77"}).json()["total"] == 1


def test_upload_older_logs_keep_time_order_and_ids_unique(client):
    old = '10.9.9.9 - - [01/Jan/2020:00:00:00 +0000] "GET / HTTP/1.1" 200 1'
    assert client.post("/api/logs/upload", content=old).status_code == 200
    asc = client.get("/api/logs", params={"sort_dir": "asc", "page_size": 2}).json()["items"]
    assert asc[0]["timestamp"].startswith("2020-01-01")
    total = client.get("/api/logs").json()["total"]
    ids = {i["id"] for i in client.get("/api/logs", params={"page_size": 200, "sort_dir": "asc"}).json()["items"]}
    assert total == 1124 and len(ids) == 200
    client.post("/api/logs/simulate", json={"scenario": "normal", "count": 5})  # still works afterwards


def test_upload_errors(client):
    assert client.post("/api/logs/upload", content="   ").status_code == 400
    assert client.post("/api/logs/upload", content="nothing parseable here").status_code == 422
    assert client.post("/api/logs/upload", content=b"\xff\xfe\x00bad").status_code in (400, 422)
    assert client.post("/api/logs/upload", content="x" * (5 * 1024 * 1024 + 1)).status_code == 413


# ---- persistence --------------------------------------------------------------------
def test_state_survives_restart(tmp_path):
    db = str(tmp_path / "t.db")
    first = Repository(db)
    first.simulate(10, "brute_force")
    first.ingest_upload(ACCESS + "\n" + SSH_FAIL, "mix.log", "h1")
    first.update_rule("error_spike", None, {"threshold": 20})
    crit = next(a for a in first.alerts.values() if a.severity == "critical")
    first.update_alert(crit.id, "investigating", "checking")
    first.update_alert(crit.id, "resolved", None)
    logs, alerts = len(first.logs), len(first.alerts)

    second = Repository(db)  # simulates a backend restart
    assert len(second.logs) == logs and len(second.alerts) == alerts
    assert second.alerts[crit.id].status == "resolved"
    assert [h.status for h in second.alerts[crit.id].status_history] == ["open", "investigating", "resolved"]
    assert second.rule_settings["error_spike"]["params"]["threshold"] == 20
    assert second.batch_counter == 2
    second.simulate(5, "normal")  # ids keep increasing, no collisions
    assert len({l.id for l in second.logs}) == len(second.logs)

    second.reset()
    assert len(Repository(db).logs) == 1123  # reset also clears the database
