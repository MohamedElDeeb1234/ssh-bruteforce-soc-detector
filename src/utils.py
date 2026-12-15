"""Small helpers shared across modules (no third-party dependencies)."""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_DIR = PROJECT_ROOT / "database"
SAMPLE_LOG = DATA_DIR / "sample_auth.log"
EVALUATION_LABELS = DATA_DIR / "evaluation_labels.csv"
DEFAULT_DB_PATH = DATABASE_DIR / "soc_reviews.db"

RULE_NAMES: dict[str, str] = {
    "R1": "Repeated Failed Authentication",
    "R2": "Successful Login After Repeated Failures",
    "R4": "Invalid Username Attempts",
    "IN1": "Possible Password Spraying",
    "IN2": "Possible Distributed Brute Force",
}

# MITRE ATT&CK mapping used for context only (it is not proof of an attack).
RULE_MITRE: dict[str, str] = {
    "R1": "T1110.001 Password Guessing (DET0551)",
    "R2": "T1110 Brute Force (DET0463) -> possible T1078 Valid Accounts",
    "R4": "T1110 Brute Force (DET0463) - attempts against non-existent accounts",
    "IN1": "T1110.003 Password Spraying (DET0463)",
    "IN2": "T1110 Brute Force (DET0463) - multi-source correlation",
}

SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
REVIEW_STATUSES = ["New", "Under Investigation", "Confirmed Suspicious", "Benign / False Positive"]


def normalise_ip(value: str) -> str | None:
    """Return a canonical IP string or ``None`` if ``value`` is not an IP.

    Handles IPv6 in brackets and IPv4-mapped IPv6 (``::ffff:192.0.2.1``).
    """
    candidate = value.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def ip_version(value: str) -> int | None:
    try:
        return ipaddress.ip_address(value).version
    except ValueError:
        return None


def stable_id(prefix: str, *parts: object) -> str:
    """Deterministic short id: the same inputs always give the same id.

    Alert ids must be stable so that analyst reviews saved in SQLite still
    match the same alert after the application restarts.
    """
    digest = hashlib.sha1("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return f"{prefix}-{digest[:8].upper()}"


def fmt_ts(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "unknown"


def display_user(username: str) -> str:
    """Show an empty username explicitly instead of inventing a value."""
    return username if username != "" else "(empty username)"


def minutes_between(start: datetime, end: datetime) -> float:
    return max((end - start).total_seconds() / 60.0, 0.0)
