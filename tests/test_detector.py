"""Mandatory rules 1-4."""

from datetime import timedelta

from src.config import DetectionConfig
from src.detector import (detect_invalid_users, detect_repeated_failures, detect_success_after_failures,
                          find_invalid_user_attempts, group_events)
from tests.conftest import BASE, accept, build, burst, fail

CFG = DetectionConfig()  # max_failed_attempts=4, time_window=10 min


def test_single_failed_login_does_not_trigger():
    r = build([fail(BASE, "root", "192.0.2.1")])
    assert detect_repeated_failures(r.events, CFG) == []


def test_threshold_boundary_is_exclusive():
    # exactly max_failed_attempts (4) failures -> no alert; 5 -> alert
    assert detect_repeated_failures(build(burst("root", "192.0.2.1", 4)).events, CFG) == []
    assert len(detect_repeated_failures(build(burst("root", "192.0.2.1", 5)).events, CFG)) == 1


def test_repeated_failures_within_window_trigger_alert():
    r = build(burst("root", "192.0.2.1", 8))
    alerts = detect_repeated_failures(r.events, CFG)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "R1" and a.failed_count == 8
    assert a.source_ips == ["192.0.2.1"] and a.usernames == ["root"]
    assert a.detected_at == BASE + timedelta(seconds=4 * 20)  # the 5th failure crossed the threshold


def test_failures_outside_window_are_evaluated_separately():
    lines = burst("root", "192.0.2.1", 3) + burst("root", "192.0.2.1", 3, start=BASE + timedelta(hours=1))
    assert detect_repeated_failures(build(lines).events, CFG) == []
    # two separate bursts that each exceed the threshold -> two alerts
    lines = burst("root", "192.0.2.1", 5) + burst("root", "192.0.2.1", 5, start=BASE + timedelta(hours=1))
    alerts = detect_repeated_failures(build(lines).events, CFG)
    assert len(alerts) == 2 and all(a.failed_count == 5 for a in alerts)


def test_different_ips_are_grouped_separately():
    lines = burst("root", "192.0.2.1", 3) + burst("root", "198.51.100.2", 3, port0=60000)
    assert detect_repeated_failures(build(lines).events, CFG) == []
    lines = burst("root", "192.0.2.1", 5) + burst("root", "198.51.100.2", 5, port0=60000)
    alerts = detect_repeated_failures(build(lines).events, CFG)
    assert sorted(a.source_ips[0] for a in alerts) == ["192.0.2.1", "198.51.100.2"]


def test_success_after_repeated_failures_is_detected():
    lines = burst("deploy", "203.0.113.7", 3) + [accept(BASE + timedelta(minutes=2), "deploy", "203.0.113.7")]
    alerts = detect_success_after_failures(build(lines).events, CFG)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "R2" and a.failed_count == 3 and a.success_count == 1
    assert a.evidence[-1].result == "Success"


def test_success_with_few_failures_or_outside_window_is_not_flagged():
    few = burst("bob", "192.0.2.5", 2) + [accept(BASE + timedelta(minutes=1), "bob", "192.0.2.5")]
    assert detect_success_after_failures(build(few).events, CFG) == []
    late = burst("bob", "192.0.2.5", 3) + [accept(BASE + timedelta(minutes=45), "bob", "192.0.2.5")]
    assert detect_success_after_failures(build(late).events, CFG) == []
    other_ip = burst("bob", "192.0.2.5", 3) + [accept(BASE + timedelta(minutes=1), "bob", "192.0.2.6")]
    assert detect_success_after_failures(build(other_ip).events, CFG) == []


def test_invalid_usernames_are_identified():
    lines = [fail(BASE, "oracle", "192.0.2.9", 1, invalid=True),
             fail(BASE + timedelta(minutes=1), "ftp", "192.0.2.9", 2, invalid=True),
             fail(BASE, "alice", "192.0.2.9", 3)]
    r = build(lines)
    inv = find_invalid_user_attempts(r.events)
    assert sorted(e.username for e in inv) == ["ftp", "oracle"]
    alerts = detect_invalid_users(r.events, CFG)
    assert len(alerts) == 1 and alerts[0].usernames == ["ftp", "oracle"]


def test_event_grouping_creates_chronological_sequences():
    lines = burst("root", "192.0.2.1", 3) + [accept(BASE + timedelta(minutes=2), "root", "192.0.2.1")] \
        + burst("root", "192.0.2.1", 2, start=BASE + timedelta(hours=2), port0=52000)
    groups = group_events(build(lines).events, gap_minutes=10)
    assert len(groups) == 2
    assert groups[0].sequence == "F F F S"
    assert groups[1].failures == 2
    assert groups[0].first_seen < groups[1].first_seen


def test_alert_evidence_contains_original_lines():
    lines = burst("root", "192.0.2.1", 5)
    alert = detect_repeated_failures(build(lines).events, CFG)[0]
    assert [e.raw_line for e in alert.evidence] == lines


def test_changing_threshold_changes_results_predictably():
    events = build(burst("root", "192.0.2.1", 6)).events
    counts = [len(detect_repeated_failures(events, CFG.copy(max_failed_attempts=m))) for m in (3, 5, 6, 10)]
    assert counts == [1, 1, 0, 0]
    spread = build(burst("root", "192.0.2.1", 6, step_s=300)).events  # 6 failures over 25 minutes
    assert detect_repeated_failures(spread, CFG) == []
    assert len(detect_repeated_failures(spread, CFG.copy(time_window_minutes=30))) == 1
