"""Innovation engine: password spraying, distributed brute force, Detection Lab evaluation."""

from datetime import timedelta

from src.analysis import compare_results, evaluate, load_labels, run_analysis
from src.config import DetectionConfig
from src.innovation_engine import detect_distributed_bruteforce, detect_password_spraying
from tests.conftest import BASE, build, fail

CFG = DetectionConfig()


def spray(ip: str, users: list[str], step_s: int = 30) -> list[str]:
    return [fail(BASE + timedelta(seconds=i * step_s), u, ip, 40000 + i) for i, u in enumerate(users)]


def test_password_spraying_is_detected():
    r = build(spray("192.0.2.10", ["admin", "root", "guest", "student", "developer"]))
    alerts = detect_password_spraying(r.events, CFG)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "IN1" and a.source_ips == ["192.0.2.10"]
    assert a.usernames == sorted(["admin", "root", "guest", "student", "developer"])
    assert a.metrics["max_attempts_per_username"] == 1
    assert "password-spraying" in a.explanation


def test_spraying_needs_enough_distinct_usernames():
    r = build(spray("192.0.2.10", ["admin", "root", "admin", "root", "admin"]))
    assert detect_password_spraying(r.events, CFG) == []


def test_spraying_window_is_respected():
    # one attempt every 15 minutes: any 30-minute window holds at most 3 usernames (< 4)
    r = build(spray("192.0.2.10", ["a", "b", "c", "d", "e"], step_s=900))
    assert detect_password_spraying(r.events, CFG) == []
    assert len(detect_password_spraying(r.events, CFG.copy(spray_window_minutes=60))) == 1


def test_distributed_bruteforce_is_detected():
    ips = ["192.0.2.10", "198.51.100.15", "203.0.113.20"]
    lines = [fail(BASE + timedelta(minutes=i), "admin", ip, 30000 + i) for i, ip in enumerate(ips * 2)]
    alerts = detect_distributed_bruteforce(build(lines).events, CFG)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "IN2" and a.usernames == ["admin"]
    assert a.source_ips == sorted(ips)
    assert a.failed_count == 6
    assert a.first_seen == BASE and a.last_seen == BASE + timedelta(minutes=5)
    assert len(a.evidence) == 6 and "not proof" in a.explanation


def test_distributed_needs_enough_ips():
    lines = [fail(BASE + timedelta(minutes=i), "admin", ip, 30000 + i)
             for i, ip in enumerate(["192.0.2.10", "198.51.100.15"] * 3)]
    assert detect_distributed_bruteforce(build(lines).events, CFG) == []
    assert len(detect_distributed_bruteforce(build(lines).events, CFG.copy(distributed_min_ips=2))) == 1


def test_sample_dataset_matches_every_baseline_label(sample_parse):
    """Every labelled scenario must behave exactly as documented for the baseline config."""
    result = run_analysis(sample_parse.events, CFG)
    ev = evaluate(result, load_labels())
    labels = load_labels()
    for lab, row in zip(labels, ev["table"].itertuples()):
        assert row.detected == lab.baseline_expected, f"{lab.scenario_id} {lab.rule_id} {lab.source_ip}"
    assert (ev["tp"], ev["fp"], ev["fn"]) == (9, 2, 1)
    assert ev["unlabelled_alerts"] == []


def test_lab_tuning_changes_evaluation_predictably(sample_parse):
    base = run_analysis(sample_parse.events, CFG)
    wider = run_analysis(sample_parse.events, CFG.copy(time_window_minutes=120))
    eb, ew = evaluate(base, load_labels()), evaluate(wider, load_labels())
    assert eb["fn"] == 1 and ew["fn"] == 0  # the low-and-slow S09 attack is now caught
    diff = compare_results(base, wider)
    assert "198.51.100.99|backup" in set(diff.loc[diff["change"] == "New", "entity"])
