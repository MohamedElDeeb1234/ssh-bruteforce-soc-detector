"""Intelligent multi-pattern attack detection (innovation rules).

Rule 1 looks at one (IP, username) pair at a time, so it cannot see attacks
that are deliberately spread out:

* IN1 - Password spraying: one source IP tries a few passwords against MANY
  usernames, staying under a per-account lockout threshold
  (MITRE ATT&CK T1110.003; analytic idea from DET0463 "password spraying
  across a user pool in a short interval").
* IN2 - Distributed brute force: MANY source IPs try the SAME username, each
  staying under a per-IP threshold (MITRE ATT&CK T1110; DET0551 describes
  correlating failures "from one or more remote IPs" against the same account).

Both functions are our own implementation; they re-use the O(n) sliding
window from ``detector.find_episodes`` with a *distinct-value* condition.
Results are labelled "possible" because they indicate a pattern, not proof.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from .config import DetectionConfig
from .detector import _group, find_episodes
from .models import Alert, AuthEvent
from .utils import RULE_MITRE, RULE_NAMES, display_user, fmt_ts, minutes_between, stable_id


def detect_password_spraying(events: list[AuthEvent], config: DetectionConfig) -> list[Alert]:
    """IN1: one source IP fails against at least ``spray_min_usernames``
    distinct usernames and at least ``spray_min_failures`` times within
    ``spray_window_minutes``."""
    window = timedelta(minutes=config.spray_window_minutes)
    failures = [e for e in events if e.is_counted_failure]
    alerts: list[Alert] = []
    for (ip,), group in sorted(_group(failures, lambda e: (e.source_ip,)).items()):
        episodes = find_episodes(group, window, config.spray_min_failures,
                                 distinct_key=lambda e: e.username, min_distinct=config.spray_min_usernames)
        for ep in episodes:
            per_user = Counter(e.username for e in ep.events)
            users = sorted(per_user)
            first, last = ep.events[0].timestamp, ep.events[-1].timestamp
            max_per_user = max(per_user.values())
            invalid = sorted({e.username for e in ep.events if e.invalid_user})
            alerts.append(Alert(
                alert_id=stable_id("IN1", ip, *[f"{e.line_number}.{e.repeat_index}" for e in ep.events]),
                rule_id="IN1", alert_type=RULE_NAMES["IN1"],
                source_ips=[ip], usernames=users,
                first_seen=first, last_seen=last, detected_at=ep.trigger.timestamp,
                failed_count=len(ep.events), success_count=0,
                explanation=(
                    f"{ip} failed to authenticate against {len(users)} different usernames "
                    f"({', '.join(display_user(u) for u in users)}) with {len(ep.events)} failures between "
                    f"{fmt_ts(first)} and {fmt_ts(last)}. One window contained {ep.peak_distinct} distinct usernames "
                    f"(threshold {config.spray_min_usernames}) within {config.spray_window_minutes} minutes. "
                    f"At most {max_per_user} attempt(s) per username suggests a password-spraying pattern that "
                    "avoids per-account thresholds."
                    + (f" {len(invalid)} of the usernames do not exist on the server." if invalid else "")),
                evidence=list(ep.events), mitre=RULE_MITRE["IN1"],
                metrics={"distinct_usernames": len(users),
                         "peak_distinct_usernames_in_window": ep.peak_distinct,
                         "max_attempts_per_username": max_per_user,
                         "invalid_usernames": len(invalid),
                         "attempts_per_username": dict(sorted(per_user.items()))},
            ))
    return alerts


def detect_distributed_bruteforce(events: list[AuthEvent], config: DetectionConfig) -> list[Alert]:
    """IN2: one username receives failures from at least
    ``distributed_min_ips`` distinct source IPs and at least
    ``distributed_min_failures`` failures within ``distributed_window_minutes``."""
    window = timedelta(minutes=config.distributed_window_minutes)
    failures = [e for e in events if e.is_counted_failure]
    alerts: list[Alert] = []
    for (user,), group in sorted(_group(failures, lambda e: (e.username,)).items()):
        episodes = find_episodes(group, window, config.distributed_min_failures,
                                 distinct_key=lambda e: e.source_ip, min_distinct=config.distributed_min_ips)
        for ep in episodes:
            per_ip = Counter(e.source_ip for e in ep.events)
            ips = sorted(per_ip)
            first, last = ep.events[0].timestamp, ep.events[-1].timestamp
            alerts.append(Alert(
                alert_id=stable_id("IN2", user, *[f"{e.line_number}.{e.repeat_index}" for e in ep.events]),
                rule_id="IN2", alert_type=RULE_NAMES["IN2"],
                source_ips=ips, usernames=[user],
                first_seen=first, last_seen=last, detected_at=ep.trigger.timestamp,
                failed_count=len(ep.events), success_count=0,
                explanation=(
                    f"Username '{display_user(user)}' received {len(ep.events)} failed attempts from {len(ips)} "
                    f"distinct source IPs ({', '.join(ips)}) between {fmt_ts(first)} and {fmt_ts(last)} "
                    f"({minutes_between(first, last):.1f} minutes). Each IP made at most {max(per_ip.values())} "
                    "attempt(s), so per-IP rules may not fire. This is a possible distributed attack pattern, "
                    "not proof of compromise."),
                evidence=list(ep.events), mitre=RULE_MITRE["IN2"],
                metrics={"distinct_source_ips": len(ips),
                         "peak_distinct_ips_in_window": ep.peak_distinct,
                         "max_attempts_per_ip": max(per_ip.values()),
                         "attempts_per_ip": dict(sorted(per_ip.items()))},
            ))
    return alerts
