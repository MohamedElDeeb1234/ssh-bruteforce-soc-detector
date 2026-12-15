"""Explainable risk scoring."""

from datetime import timedelta

from src.analysis import run_analysis
from src.config import DetectionConfig, RiskWeights
from src.risk_scoring import severity_for
from tests.conftest import BASE, accept, build, burst


def _only(result, rule):
    alerts = [a for a in result.alerts if a.rule_id == rule]
    assert len(alerts) == 1
    return alerts[0]


def test_score_equals_sum_of_listed_factors_and_is_bounded():
    r = run_analysis(build(burst("root", "192.0.2.1", 8)).events)
    a = _only(r, "R1")
    assert 0 <= a.risk_score <= 100
    assert a.risk_score == round(sum(f.points for f in a.risk_factors))


def test_success_after_failures_raises_score_and_severity():
    plain = run_analysis(build(burst("deploy", "203.0.113.7", 6)).events)
    with_success = run_analysis(build(burst("deploy", "203.0.113.7", 6)
                                      + [accept(BASE + timedelta(minutes=3), "deploy", "203.0.113.7")]).events)
    r1_plain, r1_succ = _only(plain, "R1"), _only(with_success, "R1")
    r2 = _only(with_success, "R2")
    assert r1_succ.risk_score > r1_plain.risk_score
    assert r2.risk_score >= DetectionConfig().weights.escalation_floor
    assert r2.severity in ("High", "Critical")
    names = {f.name for f in r2.risk_factors if f.points > 0}
    assert "Success after failures" in names


def test_risk_factors_reflect_triggered_rules():
    r = run_analysis(build(burst("root", "192.0.2.1", 8)).events)
    a = _only(r, "R1")
    contributing = {f.name for f in a.risk_factors if f.points > 0}
    assert "Failed attempts" in contributing
    assert "Success after failures" not in contributing
    assert "Distinct usernames" not in contributing      # only one username
    assert "Distinct source IPs" not in contributing     # only one IP
    assert a.related_rules == ["R1"]


def test_scores_are_deterministic():
    events = build(burst("root", "192.0.2.1", 8)).events
    s1 = [(a.alert_id, a.risk_score) for a in run_analysis(events).alerts]
    s2 = [(a.alert_id, a.risk_score) for a in run_analysis(events).alerts]
    assert s1 == s2


def test_weights_change_scores():
    events = build(burst("root", "192.0.2.1", 8)).events
    base = _only(run_analysis(events), "R1").risk_score
    heavier = _only(run_analysis(events, DetectionConfig(weights=RiskWeights(failed_attempts=40))), "R1").risk_score
    zero = _only(run_analysis(events, DetectionConfig(weights=RiskWeights(failed_attempts=0, frequency=0))),
                 "R1").risk_score
    assert heavier > base > zero == 0


def test_severity_bands():
    w = RiskWeights()
    assert [severity_for(s, w) for s in (0, 24, 25, 49, 50, 74, 75, 100)] == \
        ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


def test_multi_stage_attack_in_sample_is_critical(sample_parse):
    r = run_analysis(sample_parse.events)
    spray = [a for a in r.alerts if a.rule_id == "IN1" and a.source_ips == ["203.0.113.77"]][0]
    assert spray.severity == "Critical"
    assert set(spray.related_rules) == {"R1", "R2", "R4", "IN1"}
