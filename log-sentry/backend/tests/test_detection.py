from datetime import datetime, timedelta, timezone

from app.detection import default_settings, detect, find_episodes
from app.repository import repo
from app.schemas import LogEntry

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def mk(i, offset_s, etype="login_failed", ip="10.1.1.1", user="bob", level="WARN", service="auth-service",
       status=None, **details):
    return LogEntry(id=f"L{i:03d}", timestamp=T0 + timedelta(seconds=offset_s), host="h1.lab", service=service,
                    level=level, source_ip=ip, user=user, event_type=etype, status_code=status,
                    message=f"{etype} {i}", details=details)


def failed(n, spacing=30, **kw):
    return [mk(i, i * spacing, **kw) for i in range(n)]


def rule_ids(alerts):
    return sorted(a.rule_id for a in alerts)


# ---- episode helper -------------------------------------------------------------------
def test_episodes_below_threshold_is_empty():
    assert find_episodes(failed(4), 5, timedelta(minutes=10)) == []


def test_episodes_at_threshold_and_trigger_is_nth_event():
    eps = find_episodes(failed(5), 5, timedelta(minutes=10))
    assert len(eps) == 1 and len(eps[0].logs) == 5
    assert eps[0].trigger.id == "L004"


def test_events_outside_window_do_not_count():
    # 5 events but spaced 3 minutes apart -> only 4 fit in any 10 minute window
    assert find_episodes(failed(5, spacing=180), 5, timedelta(minutes=10)) == []


def test_distant_clusters_make_separate_episodes():
    evs = failed(5) + [mk(10 + i, 7200 + i * 30) for i in range(5)]
    assert len(find_episodes(evs, 5, timedelta(minutes=10))) == 2


# ---- individual rules -----------------------------------------------------------------
def test_repeated_failed_logins_fires_at_five_not_four():
    assert rule_ids(detect(failed(4))) == []
    assert rule_ids(detect(failed(5))) == ["repeated_failed_logins"]


def test_failed_logins_from_different_ips_are_not_combined():
    logs = [mk(i, i * 30, ip=f"10.1.1.{i % 2 + 1}") for i in range(8)]
    assert detect(logs) == []


def test_brute_force_fires_at_ten_and_is_high_without_success():
    alerts = detect(failed(10))
    assert rule_ids(alerts) == ["brute_force", "repeated_failed_logins"]
    assert next(a for a in alerts if a.rule_id == "brute_force").severity == "high"


def test_brute_force_escalates_to_critical_after_success():
    logs = failed(10) + [mk(99, 400, etype="login_success", level="INFO", user="admin")]
    bf = next(a for a in detect(logs) if a.rule_id == "brute_force")
    assert bf.severity == "critical"
    assert "L099" in bf.log_ids


def test_watchlisted_ip_alerts_but_other_ips_do_not():
    assert rule_ids(detect([mk(1, 0, etype="http_request", ip="10.66.6.21", status=200, level="INFO")])) == [
        "suspicious_ip_access"]
    assert detect([mk(1, 0, etype="http_request", ip="10.20.1.1", status=200, level="INFO")]) == []


def test_privilege_escalation_unapproved_vs_approved_vs_ticketed():
    kw = dict(etype="privilege_escalation", level="WARN", target_role="root")
    assert rule_ids(detect([mk(1, 0, user="dave", **kw)])) == ["privilege_escalation"]
    assert detect([mk(1, 0, user="erin", **kw)]) == []  # approved admin
    assert detect([mk(1, 0, user="dave", change_ticket="CHG-1", **kw)]) == []  # ticketed


def test_http_auth_errors_counts_401_and_403_only():
    mixed = [mk(i, i * 20, etype="http_request", status=401 if i % 2 else 403, level="WARN", path="/x")
             for i in range(8)]
    assert rule_ids(detect(mixed)) == ["http_auth_errors"]
    not_auth = [mk(i, i * 20, etype="http_request", status=404, level="WARN", path="/x") for i in range(8)]
    assert detect(not_auth) == []


def test_error_spike_groups_by_service():
    logs = [mk(i, i * 20, etype="app_exception", level="ERROR", service="svc-a") for i in range(8)]
    assert rule_ids(detect(logs)) == ["error_spike"]
    split = [mk(i, i * 20, etype="app_exception", level="ERROR", service=f"svc-{i % 2}") for i in range(8)]
    assert detect(split) == []


def test_thresholds_are_configurable_and_rules_can_be_disabled():
    settings = default_settings()
    settings["repeated_failed_logins"]["params"]["threshold"] = 3
    assert rule_ids(detect(failed(3), settings)) == ["repeated_failed_logins"]
    settings["repeated_failed_logins"]["enabled"] = False
    assert detect(failed(3), settings) == []


# ---- seed dataset ---------------------------------------------------------------------
def test_detection_is_deterministic():
    first = [a.model_dump() for a in detect(repo.logs)]
    second = [a.model_dump() for a in detect(repo.logs)]
    assert first == second


def test_seed_triggers_each_rule_exactly_as_designed():
    by_rule = {}
    for a in repo.alerts.values():
        by_rule.setdefault(a.rule_id, []).append(a)
    assert {k: len(v) for k, v in by_rule.items()} == {
        "repeated_failed_logins": 2, "brute_force": 1, "suspicious_ip_access": 2,
        "privilege_escalation": 1, "http_auth_errors": 1, "error_spike": 1}
    assert by_rule["brute_force"][0].severity == "critical"
    assert by_rule["brute_force"][0].source_ip == "10.66.6.21"
    assert by_rule["privilege_escalation"][0].evidence[0].value == "dave"


def test_seed_benign_activity_does_not_alert():
    alerting_ips = {a.source_ip for a in repo.alerts.values()}
    # Everyday users and the approved change by 'erin' must not be flagged.
    assert not alerting_ips & {"10.20.1.12", "10.20.1.15", "10.20.3.8"}
    assert not any(a.rule_id == "privilege_escalation" and a.evidence[0].value == "erin"
                   for a in repo.alerts.values())
    # Scheduled-maintenance restart is in the logs but never part of an alert.
    maint = next(l for l in repo.logs if "maintenance" in l.message)
    assert all(maint.id not in a.log_ids for a in repo.alerts.values())


def test_every_alert_has_required_fields():
    for a in repo.alerts.values():
        assert a.rule_name and a.description and a.severity and a.triggering_event
        assert a.detected_at and a.evidence and a.evidence_summary and a.suggested_steps and a.log_ids
