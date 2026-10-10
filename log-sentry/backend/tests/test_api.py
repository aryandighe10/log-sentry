def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_logs_default_pagination_and_shape(client):
    r = client.get("/api/logs", params={"page_size": 10})
    body = r.json()
    assert r.status_code == 200
    assert len(body["items"]) == 10 and body["total"] > 1000 and body["pages"] > 1
    stamps = [i["timestamp"] for i in body["items"]]
    assert stamps == sorted(stamps, reverse=True)  # newest first by default
    assert {"id", "host", "service", "level", "source_ip", "message", "suspicious"} <= set(body["items"][0])


def test_logs_search_by_ip_and_host_and_message(client):
    by_ip = client.get("/api/logs", params={"q": "10.66.6.21", "page_size": 200}).json()
    assert by_ip["total"] == 15 and all(i["source_ip"] == "10.66.6.21" for i in by_ip["items"])
    assert client.get("/api/logs", params={"q": "payments-service", "page_size": 5}).json()["total"] > 0
    assert client.get("/api/logs", params={"q": "AUTH-01", "page_size": 5}).json()["total"] > 0  # case-insensitive host
    assert client.get("/api/logs", params={"q": "zzz-no-match"}).json()["items"] == []


def test_logs_filters_and_sorting(client):
    crit = client.get("/api/logs", params={"level": "CRITICAL"}).json()
    assert crit["total"] > 0 and all(i["level"] == "CRITICAL" for i in crit["items"])
    sus = client.get("/api/logs", params={"suspicious": True, "page_size": 200}).json()
    assert sus["total"] > 0 and all(i["suspicious"] and i["alert_ids"] for i in sus["items"])
    one_hour = client.get("/api/logs", params={"time_range": "1h", "page_size": 200}).json()
    assert 0 < one_hour["total"] < client.get("/api/logs").json()["total"]
    asc = client.get("/api/logs", params={"sort_by": "host", "sort_dir": "asc", "page_size": 50}).json()["items"]
    assert [i["host"] for i in asc] == sorted(i["host"] for i in asc)


def test_logs_validation_errors(client):
    assert client.get("/api/logs", params={"page": 0}).status_code == 422
    assert client.get("/api/logs", params={"level": "LOUD"}).status_code == 422
    assert client.get("/api/logs", params={"sort_by": "bogus"}).status_code == 422


def test_alerts_list_filters(client):
    all_alerts = client.get("/api/alerts").json()
    assert all_alerts["total"] == 8
    crit = client.get("/api/alerts", params={"severity": "critical"}).json()
    assert crit["total"] == 1 and crit["items"][0]["rule_id"] == "brute_force"
    assert client.get("/api/alerts", params={"status": "resolved"}).json()["total"] == 0
    # most severe first
    assert all_alerts["items"][0]["severity"] == "critical"


def test_alert_detail_has_evidence_timeline_and_steps(client):
    alert_id = client.get("/api/alerts", params={"severity": "critical"}).json()["items"][0]["id"]
    d = client.get(f"/api/alerts/{alert_id}").json()
    assert d["alert"]["suggested_steps"] and d["alert"]["evidence"] and d["alert"]["why_triggered"]
    assert len(d["related_logs"]) == len(d["alert"]["log_ids"])
    times = [t["timestamp"] for t in d["timeline"]]
    assert times == sorted(times)
    assert any(t["kind"] == "detection" for t in d["timeline"])


def test_alert_not_found(client):
    assert client.get("/api/alerts/ALT-NOPE").status_code == 404
    assert client.patch("/api/alerts/ALT-NOPE", json={"status": "resolved"}).status_code == 404


def test_alert_status_lifecycle_and_persistence(client):
    aid = client.get("/api/alerts").json()["items"][0]["id"]
    url = f"/api/alerts/{aid}"
    assert client.patch(url, json={"status": "investigating", "note": "looking"}).json()["status"] == "investigating"
    assert client.patch(url, json={"status": "resolved"}).json()["status"] == "resolved"
    assert client.patch(url, json={"status": "open"}).json()["status"] == "open"  # reopen
    hist = client.get(url).json()["alert"]["status_history"]
    assert [h["status"] for h in hist] == ["open", "investigating", "resolved", "open"]
    # invalid transitions / values
    assert client.patch(url, json={"status": "open"}).status_code == 409
    assert client.patch(url, json={"status": "banana"}).status_code == 422
    # filter by status reflects the change
    assert client.patch(url, json={"status": "resolved"}).status_code == 200
    assert client.get("/api/alerts", params={"status": "resolved"}).json()["total"] == 1


def test_status_survives_new_simulation(client):
    aid = client.get("/api/alerts").json()["items"][0]["id"]
    client.patch(f"/api/alerts/{aid}", json={"status": "resolved"})
    client.post("/api/logs/simulate", json={"scenario": "normal", "count": 10})
    assert client.get(f"/api/alerts/{aid}").json()["alert"]["status"] == "resolved"


def test_simulate_adds_logs_and_runs_detection(client):
    before = client.get("/api/logs").json()["total"]
    r = client.post("/api/logs/simulate", json={"scenario": "brute_force", "count": 20})
    body = r.json()
    assert r.status_code == 200 and body["new_alerts"] >= 2 and body["generated"] > 20
    assert client.get("/api/logs").json()["total"] == before + body["generated"]
    assert client.get("/api/alerts").json()["total"] == 8 + body["new_alerts"]
    assert client.get("/api/logs", params={"suspicious": True, "q": "10.77."}).json()["total"] > 0


def test_simulate_normal_creates_no_alerts_and_is_deterministic(client):
    assert client.post("/api/logs/simulate", json={"scenario": "normal", "count": 40}).json()["new_alerts"] == 0
    first = client.get("/api/logs", params={"page_size": 5}).json()["items"]
    client.post("/api/demo/reset")
    client.post("/api/logs/simulate", json={"scenario": "normal", "count": 40})
    assert client.get("/api/logs", params={"page_size": 5}).json()["items"] == first


def test_simulate_validation(client):
    assert client.post("/api/logs/simulate", json={"count": 5000}).status_code == 422
    assert client.post("/api/logs/simulate", json={"scenario": "nope"}).status_code == 422


def test_metrics_are_derived_from_data(client):
    m = client.get("/api/metrics").json()
    logs_24h = client.get("/api/logs", params={"time_range": "24h"}).json()["total"]
    assert m["cards"]["total_logs"] == logs_24h
    assert sum(b["total"] for b in m["timeline"]) == logs_24h
    assert sum(s["count"] for s in m["severity_distribution"]) == logs_24h
    assert m["cards"]["critical_alerts"] == 1
    assert m["login_summary"]["failed"] == m["cards"]["failed_logins"] > 0
    assert m["system_status"]["overall"] == "critical"
    assert m["data_origin"] == "simulated"


def test_metrics_follow_alert_resolution(client):
    crit = client.get("/api/alerts", params={"severity": "critical"}).json()["items"][0]["id"]
    client.patch(f"/api/alerts/{crit}", json={"status": "resolved"})
    m = client.get("/api/metrics").json()
    assert m["cards"]["critical_alerts"] == 0 and m["system_status"]["overall"] == "elevated"


def test_metrics_invalid_range(client):
    assert client.get("/api/metrics", params={"time_range": "1y"}).status_code == 422


def test_rules_listing_and_threshold_update(client):
    rules = client.get("/api/rules").json()
    assert len(rules) == 6
    r = client.patch("/api/rules/repeated_failed_logins", json={"params": {"threshold": 20}})
    assert r.json()["params"]["threshold"] == 20
    # carol's 6 failures no longer trip the rule; the open alert disappears
    assert client.get("/api/alerts", params={"q": "10.20.4.37"}).json()["total"] == 0
    assert client.patch("/api/rules/repeated_failed_logins", json={"params": {"bogus": 1}}).status_code == 422
    assert client.patch("/api/rules/repeated_failed_logins", json={"params": {"threshold": 0}}).status_code == 422
    assert client.patch("/api/rules/nope", json={"enabled": False}).status_code == 404


def test_reset_restores_seed(client):
    client.post("/api/logs/simulate", json={"scenario": "brute_force"})
    client.post("/api/demo/reset")
    assert client.get("/api/alerts").json()["total"] == 8
