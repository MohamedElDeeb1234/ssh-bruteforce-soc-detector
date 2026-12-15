"""Analysis orchestration, investigation views and Detection Lab evaluation.

This module glues the parser output, the rules, the innovation engine and the
risk scorer together. The UI only calls functions from here, so the numbers
shown on screen and the numbers exported come from the same code.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

from .config import DetectionConfig
from .detector import (
    EventGroup, detect_invalid_users, detect_repeated_failures, detect_success_after_failures,
    find_invalid_user_attempts, group_events,
)
from .innovation_engine import detect_distributed_bruteforce, detect_password_spraying
from .models import Alert, AuthEvent
from .risk_scoring import score_alerts
from .utils import EVALUATION_LABELS, SEVERITY_ORDER


@dataclass
class AnalysisResult:
    config: DetectionConfig
    events: list[AuthEvent]
    alerts: list[Alert]
    groups: list[EventGroup] = field(default_factory=list)

    def alert_by_id(self, alert_id: str) -> Alert | None:
        return next((a for a in self.alerts if a.alert_id == alert_id), None)


def run_analysis(events: list[AuthEvent], config: DetectionConfig | None = None) -> AnalysisResult:
    """Run every rule, then score all alerts. Deterministic for the same input."""
    config = config or DetectionConfig()
    problems = config.validate()
    if problems:
        raise ValueError("Invalid detection configuration: " + "; ".join(problems))
    alerts: list[Alert] = []
    alerts += detect_repeated_failures(events, config)
    alerts += detect_success_after_failures(events, config)
    alerts += detect_invalid_users(events, config)
    alerts += detect_password_spraying(events, config)
    alerts += detect_distributed_bruteforce(events, config)
    score_alerts(alerts, events, config)
    alerts.sort(key=lambda a: (-a.risk_score, a.detected_at, a.rule_id, a.alert_id))
    groups = group_events(events, config.time_window_minutes)
    return AnalysisResult(config=config, events=events, alerts=alerts, groups=groups)


# --------------------------------------------------------------------------- #
# Tables used by the dashboard and by the exporter
# --------------------------------------------------------------------------- #
def alerts_to_dataframe(alerts: list[Alert], reviews: dict[str, dict] | None = None) -> pd.DataFrame:
    reviews = reviews or {}
    rows = []
    for a in alerts:
        rows.append({
            "alert_id": a.alert_id,
            "rule_id": a.rule_id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "risk_score": a.risk_score,
            "source_ips": ", ".join(a.source_ips),
            "usernames": ", ".join(u if u else "(empty)" for u in a.usernames),
            "detected_at": a.detected_at,
            "first_seen": a.first_seen,
            "last_seen": a.last_seen,
            "related_events": a.event_count,
            "failed_attempts": a.failed_count,
            "successful_logins_after": a.success_count,
            "rules_for_same_source": ", ".join(a.related_rules),
            "mitre_attack": a.mitre,
            "review_status": reviews.get(a.alert_id, {}).get("status", "New"),
            "risk_reasons": " | ".join(a.reasons()),
            "explanation": a.explanation,
            "evidence_lines": ", ".join(str(n) for n in a.evidence_line_numbers),
        })
    cols = ["alert_id", "rule_id", "alert_type", "severity", "risk_score", "source_ips", "usernames",
            "detected_at", "first_seen", "last_seen", "related_events", "failed_attempts",
            "successful_logins_after", "rules_for_same_source", "mitre_attack", "review_status",
            "risk_reasons", "explanation", "evidence_lines"]
    return pd.DataFrame(rows, columns=cols)


def evidence_dataframe(alert: Alert) -> pd.DataFrame:
    rows = [{"line": e.line_number, "timestamp": e.timestamp, "result": e.result, "source_ip": e.source_ip,
             "username": e.username, "event_type": e.event_type,
             "counted": e.counts_as_attempt, "original_log_line": e.raw_line} for e in alert.evidence]
    extra = [e for e in alert.related_successes if e not in alert.evidence]
    rows += [{"line": e.line_number, "timestamp": e.timestamp, "result": e.result, "source_ip": e.source_ip,
              "username": e.username, "event_type": "related success",
              "counted": True, "original_log_line": e.raw_line} for e in extra]
    return pd.DataFrame(rows).sort_values(["timestamp", "line"]).reset_index(drop=True) if rows else pd.DataFrame()


def compute_kpis(result: AnalysisResult) -> dict[str, int]:
    events = result.events
    suspicious_ips = {ip for a in result.alerts for ip in a.source_ips}
    return {
        "total_events": len(events),
        "successful_logins": sum(1 for e in events if e.is_success),
        "failed_logins": sum(1 for e in events if e.is_counted_failure),
        "suspicious_ips": len(suspicious_ips),
        "alerts": len(result.alerts),
        "critical_alerts": sum(1 for a in result.alerts if a.severity == "Critical"),
        "high_alerts": sum(1 for a in result.alerts if a.severity == "High"),
        "invalid_user_attempts": sum(1 for e in find_invalid_user_attempts(events) if e.counts_as_attempt),
    }


def groups_to_dataframe(groups: list[EventGroup]) -> pd.DataFrame:
    return pd.DataFrame([{
        "group_id": g.group_id, "source_ip": g.source_ip, "username": g.username or "(empty)",
        "first_seen": g.first_seen, "last_seen": g.last_seen, "events": len(g.events),
        "failures": g.failures, "successes": g.successes, "sequence": g.sequence,
    } for g in groups])


# --------------------------------------------------------------------------- #
# Investigation profiles
# --------------------------------------------------------------------------- #
def ip_profile(result: AnalysisResult, ip: str) -> dict[str, Any]:
    ev = [e for e in result.events if e.source_ip == ip]
    alerts = [a for a in result.alerts if ip in a.source_ips]
    return {
        "ip": ip,
        "attempts": sum(1 for e in ev if e.counts_as_attempt),
        "failures": sum(1 for e in ev if e.is_counted_failure),
        "successes": sum(1 for e in ev if e.is_success),
        "usernames": sorted({e.username for e in ev}),
        "invalid_usernames": sorted({e.username for e in ev if e.invalid_user}),
        "first_seen": ev[0].timestamp if ev else None,
        "last_seen": ev[-1].timestamp if ev else None,
        "events": ev,
        "alerts": alerts,
        "max_severity": max((a.severity for a in alerts), key=SEVERITY_ORDER.get, default="None"),
    }


def user_profile(result: AnalysisResult, username: str) -> dict[str, Any]:
    ev = [e for e in result.events if e.username == username]
    alerts = [a for a in result.alerts if username in a.usernames]
    return {
        "username": username,
        "failures": sum(1 for e in ev if e.is_counted_failure),
        "successes": [e for e in ev if e.is_success],
        "source_ips": sorted({e.source_ip for e in ev}),
        "failing_ips": sorted({e.source_ip for e in ev if e.is_counted_failure}),
        "is_invalid": any(e.invalid_user for e in ev),
        "first_seen": ev[0].timestamp if ev else None,
        "last_seen": ev[-1].timestamp if ev else None,
        "events": ev,
        "alerts": alerts,
    }


# --------------------------------------------------------------------------- #
# Detection Lab: baseline vs adjusted comparison
# --------------------------------------------------------------------------- #
def _summarise_by_entity(alerts: list[Alert]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for a in alerts:
        cur = out.setdefault(a.entity_key, {"rule_id": a.rule_id, "alert_type": a.alert_type,
                                            "count": 0, "score": 0, "severity": "Low"})
        cur["count"] += 1
        if a.risk_score >= cur["score"]:
            cur["score"] = a.risk_score
            cur["severity"] = a.severity
    return out


def compare_results(baseline: AnalysisResult, adjusted: AnalysisResult) -> pd.DataFrame:
    """Per detected entity: was it added, removed, or did its severity change?"""
    b, a = _summarise_by_entity(baseline.alerts), _summarise_by_entity(adjusted.alerts)
    rows = []
    for key in sorted(set(b) | set(a)):
        bb, aa = b.get(key), a.get(key)
        if bb and not aa:
            change = "Removed"
        elif aa and not bb:
            change = "New"
        elif bb["severity"] != aa["severity"]:
            change = "Escalated" if SEVERITY_ORDER[aa["severity"]] > SEVERITY_ORDER[bb["severity"]] else "De-escalated"
        elif bb["score"] != aa["score"]:
            change = "Score changed"
        else:
            change = "Unchanged"
        info = aa or bb
        rows.append({
            "entity": key.split("|", 1)[1], "rule_id": info["rule_id"], "alert_type": info["alert_type"],
            "baseline_alerts": bb["count"] if bb else 0, "baseline_score": bb["score"] if bb else None,
            "baseline_severity": bb["severity"] if bb else "-",
            "adjusted_alerts": aa["count"] if aa else 0, "adjusted_score": aa["score"] if aa else None,
            "adjusted_severity": aa["severity"] if aa else "-", "change": change,
        })
    return pd.DataFrame(rows)


def severity_counts(alerts: list[Alert]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for a in alerts:
        counts[a.severity] += 1
    return counts


# --------------------------------------------------------------------------- #
# Detection Lab: evaluation against labelled synthetic scenarios
# --------------------------------------------------------------------------- #
@dataclass
class Label:
    scenario_id: str
    scenario: str
    rule_id: str           # R1, R2, R4, IN1, IN2 or ANY
    source_ip: str         # "" = any
    username: str          # "" = any
    is_malicious: bool     # ground truth used for the metrics
    baseline_expected: bool  # what the DEFAULT configuration is expected to produce
    notes: str


def load_labels(path: str | Path = EVALUATION_LABELS) -> list[Label]:
    labels = []
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            labels.append(Label(
                scenario_id=row["scenario_id"], scenario=row["scenario"], rule_id=row["rule_id"],
                source_ip=row["source_ip"].strip(), username=row["username"].strip(),
                is_malicious=row["is_malicious"].strip() == "1",
                baseline_expected=row["baseline_expected"].strip() == "1", notes=row["notes"]))
    return labels


def label_matches(label: Label, alert: Alert) -> bool:
    if label.rule_id != "ANY" and alert.rule_id != label.rule_id:
        return False
    if label.source_ip and label.source_ip not in alert.source_ips:
        return False
    if label.username and label.username not in alert.usernames:
        return False
    return True


def evaluate(result: AnalysisResult, labels: list[Label]) -> dict[str, Any]:
    """Compare detections with labelled ground truth.

    TP = malicious & detected, FN = malicious & missed,
    FP = benign & detected,   TN = benign & not detected.
    Alerts that match no label at all are reported as ``unlabelled_alerts``.
    """
    rows = []
    for lab in labels:
        matched = [a for a in result.alerts if label_matches(lab, a)]
        detected = bool(matched)
        if lab.is_malicious:
            outcome = "TP" if detected else "FN (missed)"
        else:
            outcome = "FP (false positive)" if detected else "TN"
        rows.append({
            "scenario_id": lab.scenario_id, "scenario": lab.scenario, "rule_id": lab.rule_id,
            "source_ip": lab.source_ip or "*", "username": lab.username or "*",
            "ground_truth": "malicious" if lab.is_malicious else "benign",
            "detected": detected, "outcome": outcome,
            "max_severity": max((a.severity for a in matched), key=SEVERITY_ORDER.get, default="-"),
            "matched_alerts": ", ".join(a.alert_id for a in matched), "notes": lab.notes,
        })
    df = pd.DataFrame(rows)
    tp = int((df["outcome"] == "TP").sum()) if not df.empty else 0
    fn = int(df["outcome"].str.startswith("FN").sum()) if not df.empty else 0
    fp = int(df["outcome"].str.startswith("FP").sum()) if not df.empty else 0
    tn = int((df["outcome"] == "TN").sum()) if not df.empty else 0
    unlabelled = [a.alert_id for a in result.alerts if not any(label_matches(l, a) for l in labels)]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "table": df, "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "unlabelled_alerts": unlabelled,
    }
