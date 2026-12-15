"""Core data model shared by every module.

The application passes three kinds of objects between layers:

* ``AuthEvent``   - one authentication event extracted from one log line.
* ``Alert``       - one detection produced by a rule, with its evidence.
* ``RiskFactor``  - one explainable contribution to an alert's risk score.

Keeping them in one small module means the parser, detector, innovation
engine, scorer, exporter and UI all agree on field names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

SUCCESS = "Success"
FAILURE = "Failure"


@dataclass
class AuthEvent:
    """A single SSH authentication event.

    Attributes:
        line_number: 1-based line number in the original file.
        timestamp: Event time (naive datetime; see parser notes on year/timezone).
        hostname: Host that wrote the log line (from the syslog header).
        process: Process name, e.g. ``sshd`` or ``sshd-session``.
        pid: Process id when present, otherwise ``None``.
        event_type: Normalised message type (``failed_auth``, ``accepted_auth``,
            ``invalid_user``).
        result: ``Success`` or ``Failure``.
        username: Username exactly as written in the log ("" if the log had none).
        source_ip: Normalised IPv4/IPv6 address.
        port: Source port, or ``None`` if the line did not contain one.
        method: Authentication method (``password``, ``publickey`` ...) or ``unknown``.
        invalid_user: True when sshd reported that the user does not exist.
        counts_as_attempt: False for an "Invalid user" notice that duplicates a
            "Failed ... for invalid user" line (same IP, user and port). This
            prevents one attempt from being counted twice.
        raw_line: The untouched original log line (evidence).
        repeat_index: For "message repeated N times" lines, which copy this is.
    """

    line_number: int
    timestamp: datetime
    hostname: str
    process: str
    pid: int | None
    event_type: str
    result: str
    username: str
    source_ip: str
    port: int | None
    method: str
    invalid_user: bool
    raw_line: str
    counts_as_attempt: bool = True
    repeat_index: int = 0

    @property
    def is_failure(self) -> bool:
        return self.result == FAILURE

    @property
    def is_counted_failure(self) -> bool:
        """A failure that represents a distinct authentication attempt."""
        return self.result == FAILURE and self.counts_as_attempt

    @property
    def is_success(self) -> bool:
        return self.result == SUCCESS

    @property
    def sort_key(self) -> tuple[datetime, int, int]:
        return (self.timestamp, self.line_number, self.repeat_index)

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "process": self.process,
            "pid": self.pid,
            "event_type": self.event_type,
            "result": self.result,
            "username": self.username,
            "source_ip": self.source_ip,
            "port": self.port,
            "method": self.method,
            "invalid_user": self.invalid_user,
            "counts_as_attempt": self.counts_as_attempt,
            "repeat_index": self.repeat_index,
            "raw_line": self.raw_line,
        }


@dataclass
class RiskFactor:
    """One explainable component of a risk score."""

    name: str
    points: float
    max_points: float
    detail: str


@dataclass
class Alert:
    """A detection produced by one rule.

    ``evidence`` always contains the original ``AuthEvent`` objects (and so the
    original log lines) that caused the alert. ``related_successes`` contains
    successful logins from the same source that happened after the suspicious
    activity; they are used by the risk scorer and shown to the analyst.
    """

    alert_id: str
    rule_id: str
    alert_type: str
    source_ips: list[str]
    usernames: list[str]
    first_seen: datetime
    last_seen: datetime
    detected_at: datetime
    failed_count: int
    success_count: int
    explanation: str
    evidence: list[AuthEvent]
    mitre: str
    metrics: dict[str, Any] = field(default_factory=dict)
    related_successes: list[AuthEvent] = field(default_factory=list)
    risk_score: int = 0
    severity: str = "Low"
    risk_factors: list[RiskFactor] = field(default_factory=list)
    related_rules: list[str] = field(default_factory=list)

    @property
    def event_count(self) -> int:
        return len(self.evidence)

    @property
    def evidence_line_numbers(self) -> list[int]:
        return sorted({e.line_number for e in self.evidence})

    @property
    def entity_key(self) -> str:
        """Stable identity used to compare alerts between two configurations."""
        if self.rule_id in ("R1", "R2"):
            return f"{self.rule_id}|{self.source_ips[0]}|{self.usernames[0]}"
        if self.rule_id in ("R4", "IN1"):
            return f"{self.rule_id}|{self.source_ips[0]}"
        if self.rule_id == "IN2":
            return f"{self.rule_id}|{self.usernames[0]}"
        return f"{self.rule_id}|{','.join(self.source_ips)}|{','.join(self.usernames)}"

    def reasons(self) -> list[str]:
        """Human-readable list of the factors that contributed points."""
        return [f"{f.name} (+{f.points:.1f}): {f.detail}" for f in self.risk_factors if f.points > 0]
