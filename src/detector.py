"""Mandatory detection rules (Rules 1-4).

Each rule is a separate, pure function: it receives parsed ``AuthEvent``
objects plus a ``DetectionConfig`` and returns results without side effects,
which keeps every rule independently testable.

Rule 1  detect_repeated_failures         -> R1 alerts
Rule 2  detect_success_after_failures    -> R2 alerts
Rule 3  group_events                     -> chronological event groups (no alerts)
Rule 4  detect_invalid_users             -> R4 alerts (+ find_invalid_user_attempts)

The sliding-window helper ``find_episodes`` is shared with the innovation
engine.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Iterable

from .config import DetectionConfig
from .models import Alert, AuthEvent
from .utils import RULE_MITRE, RULE_NAMES, display_user, fmt_ts, minutes_between, stable_id


@dataclass
class Episode:
    """A run of events in which a window condition held at least once."""

    events: list[AuthEvent]
    trigger: AuthEvent          # event at which the threshold was first reached
    peak_count: int             # largest number of events inside one window
    peak_distinct: int          # largest number of distinct keys inside one window


def find_episodes(
    events: list[AuthEvent],
    window: timedelta,
    min_count: int,
    distinct_key: Callable[[AuthEvent], str] | None = None,
    min_distinct: int = 0,
) -> list[Episode]:
    """Sliding-window detector used by all time-window rules.

    ``events`` must be sorted by time. For every event ``r`` the window is the
    set of events ``l..r`` whose time is within ``window`` of event ``r``. The
    condition holds when the window contains at least ``min_count`` events and
    (optionally) at least ``min_distinct`` distinct values of ``distinct_key``.

    Overlapping windows in which the condition holds are merged into one
    episode, so a long attack produces one alert instead of dozens, while two
    bursts separated by more than the window are reported separately.
    Runs in O(n) using two pointers and a counter.
    """
    episodes: list[Episode] = []
    if not events or min_count < 1:
        return episodes

    counts: Counter[str] = Counter()
    left = 0
    current: tuple[int, int, int, int, int] | None = None  # start, end, trigger, peak_count, peak_distinct

    for right, ev in enumerate(events):
        if distinct_key:
            counts[distinct_key(ev)] += 1
        while ev.timestamp - events[left].timestamp > window:
            if distinct_key:
                key = distinct_key(events[left])
                counts[key] -= 1
                if counts[key] == 0:
                    del counts[key]
            left += 1
        size = right - left + 1
        distinct = len(counts) if distinct_key else 0
        if size >= min_count and (not distinct_key or distinct >= min_distinct):
            if current is not None and left <= current[1]:
                current = (current[0], right, current[2], max(current[3], size), max(current[4], distinct))
            else:
                if current is not None:
                    episodes.append(_make_episode(events, current))
                current = (left, right, right, size, distinct)
    if current is not None:
        episodes.append(_make_episode(events, current))
    return episodes


def _make_episode(events: list[AuthEvent], state: tuple[int, int, int, int, int]) -> Episode:
    start, end, trigger, peak_count, peak_distinct = state
    return Episode(events=events[start:end + 1], trigger=events[trigger],
                   peak_count=peak_count, peak_distinct=peak_distinct)


def _sorted(events: Iterable[AuthEvent]) -> list[AuthEvent]:
    return sorted(events, key=lambda e: e.sort_key)


def _group(events: Iterable[AuthEvent], key: Callable[[AuthEvent], tuple]) -> dict[tuple, list[AuthEvent]]:
    groups: dict[tuple, list[AuthEvent]] = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    return {k: _sorted(v) for k, v in groups.items()}


# --------------------------------------------------------------------------- #
# Rule 1 - Repeated failed authentication attempts
# --------------------------------------------------------------------------- #
def detect_repeated_failures(events: list[AuthEvent], config: DetectionConfig) -> list[Alert]:
    """Alert when one source IP fails against one username more than
    ``max_failed_attempts`` times inside ``time_window_minutes``."""
    window = timedelta(minutes=config.time_window_minutes)
    failures = [e for e in events if e.is_counted_failure]
    alerts: list[Alert] = []
    for (ip, user), group in sorted(_group(failures, lambda e: (e.source_ip, e.username)).items()):
        for ep in find_episodes(group, window, config.max_failed_attempts + 1):
            first, last = ep.events[0].timestamp, ep.events[-1].timestamp
            alerts.append(Alert(
                alert_id=stable_id("R1", ip, user, *[f"{e.line_number}.{e.repeat_index}" for e in ep.events]),
                rule_id="R1", alert_type=RULE_NAMES["R1"],
                source_ips=[ip], usernames=[user],
                first_seen=first, last_seen=last, detected_at=ep.trigger.timestamp,
                failed_count=len(ep.events), success_count=0,
                explanation=(
                    f"{len(ep.events)} failed authentication attempts from {ip} against "
                    f"'{display_user(user)}' between {fmt_ts(first)} and {fmt_ts(last)}. Up to "
                    f"{ep.peak_count} failures fell inside one {config.time_window_minutes}-minute window, "
                    f"exceeding the tolerated maximum of {config.max_failed_attempts}."),
                evidence=list(ep.events), mitre=RULE_MITRE["R1"],
                metrics={"peak_failures_in_window": ep.peak_count,
                         "window_minutes": config.time_window_minutes,
                         "duration_minutes": round(minutes_between(first, last), 2)},
            ))
    return alerts


# --------------------------------------------------------------------------- #
# Rule 2 - Successful login after repeated failures
# --------------------------------------------------------------------------- #
def detect_success_after_failures(events: list[AuthEvent], config: DetectionConfig) -> list[Alert]:
    """Alert when a successful login is preceded, within the correlation
    window, by at least ``min_failures_before_success`` failures from the same
    source IP for the same username (counted since the previous success)."""
    window = timedelta(minutes=config.correlation_window_minutes)
    relevant = [e for e in events if e.is_success or e.is_counted_failure]
    alerts: list[Alert] = []
    for (ip, user), group in sorted(_group(relevant, lambda e: (e.source_ip, e.username)).items()):
        pending: list[AuthEvent] = []
        for ev in group:
            if ev.is_counted_failure:
                pending.append(ev)
                continue
            # ev is a success: keep only failures inside the correlation window
            prior = [f for f in pending if ev.timestamp - f.timestamp <= window]
            pending = []  # a success resets the sequence
            if len(prior) < config.min_failures_before_success:
                continue
            first = prior[0].timestamp
            alerts.append(Alert(
                alert_id=stable_id("R2", ip, user, ev.line_number, *[f.line_number for f in prior]),
                rule_id="R2", alert_type=RULE_NAMES["R2"],
                source_ips=[ip], usernames=[user],
                first_seen=first, last_seen=ev.timestamp, detected_at=ev.timestamp,
                failed_count=len(prior), success_count=1,
                explanation=(
                    f"Successful {ev.method} login for '{display_user(user)}' from {ip} at {fmt_ts(ev.timestamp)} "
                    f"followed {len(prior)} failed attempts within {config.correlation_window_minutes} minutes. "
                    "Escalated: the account may have been accessed with a guessed password. "
                    "This is a reason to investigate, not proof of compromise."),
                evidence=prior + [ev], mitre=RULE_MITRE["R2"],
                metrics={"failures_before_success": len(prior),
                         "minutes_from_first_failure_to_success": round(minutes_between(first, ev.timestamp), 2)},
                related_successes=[ev],
            ))
    return alerts


# --------------------------------------------------------------------------- #
# Rule 3 - Authentication event grouping
# --------------------------------------------------------------------------- #
@dataclass
class EventGroup:
    """A chronological sequence of events for one (source IP, username)."""

    group_id: str
    source_ip: str
    username: str
    events: list[AuthEvent] = field(default_factory=list)

    @property
    def first_seen(self) -> datetime:
        return self.events[0].timestamp

    @property
    def last_seen(self) -> datetime:
        return self.events[-1].timestamp

    @property
    def failures(self) -> int:
        return sum(1 for e in self.events if e.is_counted_failure)

    @property
    def successes(self) -> int:
        return sum(1 for e in self.events if e.is_success)

    @property
    def sequence(self) -> str:
        """Compact pattern such as ``F F F S`` for quick reading."""
        return " ".join("S" if e.is_success else ("F" if e.counts_as_attempt else "n") for e in self.events)


def group_events(events: list[AuthEvent], gap_minutes: int) -> list[EventGroup]:
    """Group events by (source IP, username) and split each group into
    sessions whenever two consecutive events are more than ``gap_minutes``
    apart. Groups are returned in chronological order of their first event."""
    gap = timedelta(minutes=gap_minutes)
    groups: list[EventGroup] = []
    for (ip, user), group in _group(events, lambda e: (e.source_ip, e.username)).items():
        current: list[AuthEvent] = []
        for ev in group:
            if current and ev.timestamp - current[-1].timestamp > gap:
                groups.append(_new_group(ip, user, current))
                current = []
            current.append(ev)
        if current:
            groups.append(_new_group(ip, user, current))
    groups.sort(key=lambda g: (g.first_seen, g.source_ip, g.username))
    return groups


def _new_group(ip: str, user: str, events: list[AuthEvent]) -> EventGroup:
    return EventGroup(group_id=stable_id("GRP", ip, user, events[0].line_number), source_ip=ip,
                      username=user, events=list(events))


# --------------------------------------------------------------------------- #
# Rule 4 - Invalid user detection
# --------------------------------------------------------------------------- #
def find_invalid_user_attempts(events: list[AuthEvent]) -> list[AuthEvent]:
    """Every event in which sshd reported a non-existent username."""
    return [e for e in events if e.invalid_user]


def detect_invalid_users(events: list[AuthEvent], config: DetectionConfig) -> list[Alert]:
    """Alert when one source IP makes at least ``invalid_user_min_attempts``
    attempts against non-existent usernames within the configured window."""
    window = timedelta(minutes=config.invalid_user_window_minutes)
    invalid = [e for e in events if e.invalid_user and e.counts_as_attempt]
    alerts: list[Alert] = []
    for (ip,), group in sorted(_group(invalid, lambda e: (e.source_ip,)).items()):
        for ep in find_episodes(group, window, config.invalid_user_min_attempts):
            users = sorted({e.username for e in ep.events})
            first, last = ep.events[0].timestamp, ep.events[-1].timestamp
            # include the paired "Invalid user" notices as supporting evidence
            notices = [e for e in events if e.event_type == "invalid_user" and not e.counts_as_attempt
                       and e.source_ip == ip and first <= e.timestamp <= last]
            alerts.append(Alert(
                alert_id=stable_id("R4", ip, *[f"{e.line_number}.{e.repeat_index}" for e in ep.events]),
                rule_id="R4", alert_type=RULE_NAMES["R4"],
                source_ips=[ip], usernames=users,
                first_seen=first, last_seen=last, detected_at=ep.trigger.timestamp,
                failed_count=len(ep.events), success_count=0,
                explanation=(
                    f"{ip} made {len(ep.events)} attempt(s) against {len(users)} username(s) that do not exist on "
                    f"the server ({', '.join(display_user(u) for u in users)}) within "
                    f"{config.invalid_user_window_minutes} minutes. Guessing non-existent accounts is typical of "
                    "automated username enumeration or dictionary attacks."),
                evidence=_sorted(ep.events + notices), mitre=RULE_MITRE["R4"],
                metrics={"distinct_invalid_usernames": len(users)},
            ))
    return alerts
