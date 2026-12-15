"""Explainable risk scoring (Innovation 3).

The score is a deterministic *risk indicator* between 0 and 100. It is NOT a
probability that an account was compromised. Every point can be traced to one
of six documented factors:

=========================  ===========================================================
Factor                     Points
=========================  ===========================================================
Failed attempts            weight * min(failures, cap) / cap
Attempt frequency          weight * min(failures per minute, cap) / cap
Distinct usernames         weight * min(users - 1, cap - 1) / (cap - 1)
Distinct source IPs        weight * min(ips - 1, cap - 1) / (cap - 1)
Success after failures     weight if a successful login from the same source
                           followed the failures within the correlation window
Rules triggered            weight * min(rules - 1, cap - 1) / (cap - 1), where rules =
                           distinct rule types among alerts sharing a source IP
=========================  ===========================================================

Escalation floor: if a success followed the failures, the score is raised to at
least ``escalation_floor`` (default 50 = High). The raise is shown as its own
factor so the total always equals the sum of the listed factors.

The final score is rounded and clamped to 0..100. Severity bands:
Low < medium_from <= Medium < high_from <= High < critical_from <= Critical.
"""

from __future__ import annotations

from datetime import timedelta

from .config import DetectionConfig, RiskWeights
from .models import Alert, AuthEvent, RiskFactor


def severity_for(score: int, weights: RiskWeights) -> str:
    if score >= weights.critical_from:
        return "Critical"
    if score >= weights.high_from:
        return "High"
    if score >= weights.medium_from:
        return "Medium"
    return "Low"


def _scaled(weight: float, value: float, cap: float) -> float:
    if cap <= 0:
        return weight if value > 0 else 0.0
    return weight * min(max(value, 0.0), cap) / cap


def find_related_successes(alert: Alert, events: list[AuthEvent], config: DetectionConfig) -> list[AuthEvent]:
    """Successful logins from the alert's source IP(s) after its first failure
    and no later than ``correlation_window_minutes`` after its last failure.

    Username scope: R1/R2/IN2 only count a success for the targeted username(s);
    R4 and IN1 (which target many usernames) count a success for any username.
    """
    if alert.rule_id == "R2":
        return list(alert.related_successes)
    window_end = alert.last_seen + timedelta(minutes=config.correlation_window_minutes)
    ips = set(alert.source_ips)
    any_user = alert.rule_id in ("R4", "IN1")
    users = set(alert.usernames)
    return [
        e for e in events
        if e.is_success and e.source_ip in ips and alert.first_seen <= e.timestamp <= window_end
        and (any_user or e.username in users)
    ]


def related_rule_ids(alert: Alert, all_alerts: list[Alert]) -> list[str]:
    """Distinct rule ids of every alert that shares at least one source IP."""
    ips = set(alert.source_ips)
    return sorted({a.rule_id for a in all_alerts if ips & set(a.source_ips)} | {alert.rule_id})


def score_alert(alert: Alert, all_alerts: list[Alert], events: list[AuthEvent], config: DetectionConfig) -> Alert:
    """Calculate ``risk_score``, ``severity`` and ``risk_factors`` in place."""
    w = config.weights
    failures = alert.failed_count
    duration_min = max((alert.last_seen - alert.first_seen).total_seconds() / 60.0, 1.0)
    rate = failures / duration_min
    n_users = len(set(alert.usernames))
    n_ips = len(set(alert.source_ips))
    successes = find_related_successes(alert, events, config)
    alert.related_successes = successes
    alert.success_count = len(successes)
    rules = related_rule_ids(alert, all_alerts)
    alert.related_rules = rules

    factors = [
        RiskFactor("Failed attempts", _scaled(w.failed_attempts, failures, w.failed_attempts_cap),
                   w.failed_attempts, f"{failures} failed attempt(s) (full weight at {w.failed_attempts_cap})"),
        RiskFactor("Attempt frequency", _scaled(w.frequency, rate, w.frequency_cap_per_minute), w.frequency,
                   f"{rate:.2f} failures/minute over {duration_min:.1f} min (full weight at "
                   f"{w.frequency_cap_per_minute:g}/min)"),
        RiskFactor("Distinct usernames", _scaled(w.distinct_usernames, n_users - 1, w.usernames_cap - 1),
                   w.distinct_usernames, f"{n_users} username(s) targeted (full weight at {w.usernames_cap})"),
        RiskFactor("Distinct source IPs", _scaled(w.distinct_ips, n_ips - 1, w.ips_cap - 1), w.distinct_ips,
                   f"{n_ips} source IP(s) involved (full weight at {w.ips_cap})"),
        RiskFactor("Success after failures", w.success_after_failures if successes else 0.0,
                   w.success_after_failures,
                   (f"{len(successes)} successful login(s) followed the failures (first: "
                    f"{successes[0].username or '(empty)'} at {successes[0].timestamp:%H:%M:%S})")
                   if successes else "No successful login followed the failures"),
        RiskFactor("Rules triggered", _scaled(w.rules_triggered, len(rules) - 1, w.rules_cap - 1),
                   w.rules_triggered, f"{len(rules)} rule type(s) fired for the same source: {', '.join(rules)}"),
    ]
    raw = sum(f.points for f in factors)
    if successes and raw < w.escalation_floor:
        factors.append(RiskFactor("Escalation floor", w.escalation_floor - raw, 0.0,
                                  f"Success after failures raises the score to at least {w.escalation_floor}"))
        raw = w.escalation_floor
    alert.risk_score = int(round(min(max(raw, 0.0), 100.0)))
    alert.severity = severity_for(alert.risk_score, w)
    alert.risk_factors = factors
    return alert


def score_alerts(alerts: list[Alert], events: list[AuthEvent], config: DetectionConfig) -> list[Alert]:
    for alert in alerts:
        score_alert(alert, alerts, events, config)
    return alerts
