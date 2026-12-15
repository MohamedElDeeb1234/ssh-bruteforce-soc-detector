"""Detection and risk-scoring configuration.

Every threshold used by the detection rules and every weight used by the risk
scorer lives here, so the Detection Lab can create an adjusted copy and compare
it against the baseline (the defaults below).
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, replace
from typing import Any


@dataclass
class RiskWeights:
    """Weights (maximum points) and saturation caps for the risk score.

    A factor earns ``weight * min(value, cap) / cap`` points, so each factor is
    bounded by its weight. With the defaults the weights add up to 100.
    """

    failed_attempts: float = 20.0
    frequency: float = 10.0
    distinct_usernames: float = 15.0
    distinct_ips: float = 15.0
    success_after_failures: float = 30.0
    rules_triggered: float = 10.0

    failed_attempts_cap: int = 15          # failures at which the factor is full
    frequency_cap_per_minute: float = 3.0  # failures/minute at which the factor is full
    usernames_cap: int = 5                 # distinct usernames at which the factor is full
    ips_cap: int = 5                       # distinct IPs at which the factor is full
    rules_cap: int = 4                     # distinct rules at which the factor is full

    escalation_floor: int = 50             # minimum score once a success followed failures

    # Severity bands (lower bound, inclusive).
    medium_from: int = 25
    high_from: int = 50
    critical_from: int = 75

    @property
    def total_weight(self) -> float:
        return (
            self.failed_attempts + self.frequency + self.distinct_usernames
            + self.distinct_ips + self.success_after_failures + self.rules_triggered
        )


@dataclass
class DetectionConfig:
    """Thresholds for the four mandatory rules and two innovation rules."""

    # Rule 1 - repeated failures per (source IP, username)
    max_failed_attempts: int = 4          # alert when failures EXCEED this value
    time_window_minutes: int = 10

    # Rule 2 - success after repeated failures
    min_failures_before_success: int = 3
    correlation_window_minutes: int = 30

    # Rule 4 - invalid usernames per source IP
    invalid_user_min_attempts: int = 2
    invalid_user_window_minutes: int = 60

    # Innovation 1 - password spraying per source IP
    spray_window_minutes: int = 30
    spray_min_usernames: int = 4
    spray_min_failures: int = 4

    # Innovation 2 - distributed brute force per username
    distributed_window_minutes: int = 30
    distributed_min_ips: int = 3
    distributed_min_failures: int = 4

    weights: RiskWeights = field(default_factory=RiskWeights)

    def validate(self) -> list[str]:
        """Return a list of problems; an empty list means the config is usable."""
        problems: list[str] = []
        positive = [
            "time_window_minutes", "correlation_window_minutes", "invalid_user_window_minutes",
            "spray_window_minutes", "distributed_window_minutes", "min_failures_before_success",
            "invalid_user_min_attempts", "spray_min_usernames", "spray_min_failures",
            "distributed_min_ips", "distributed_min_failures",
        ]
        for name in positive:
            if getattr(self, name) < 1:
                problems.append(f"{name} must be at least 1")
        if self.max_failed_attempts < 0:
            problems.append("max_failed_attempts cannot be negative")
        w = self.weights
        for name in ("failed_attempts", "frequency", "distinct_usernames", "distinct_ips",
                     "success_after_failures", "rules_triggered"):
            if getattr(w, name) < 0:
                problems.append(f"weight {name} cannot be negative")
        if not (0 <= w.medium_from <= w.high_from <= w.critical_from <= 100):
            problems.append("severity bands must satisfy 0 <= medium <= high <= critical <= 100")
        return problems

    def copy(self, **changes: Any) -> "DetectionConfig":
        return replace(self, weights=replace(self.weights), **changes)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DetectionConfig":
        data = dict(data)
        weights = RiskWeights(**data.pop("weights", {}))
        return cls(weights=weights, **data)
