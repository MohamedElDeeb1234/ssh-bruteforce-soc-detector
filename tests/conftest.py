"""Shared fixtures and helpers for the test-suite."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.parser import parse_file, parse_text  # noqa: E402
from src.utils import SAMPLE_LOG  # noqa: E402

BASE = datetime(2026, 3, 10, 12, 0, 0)


def syslog_line(ts: datetime, msg: str, host: str = "testhost", pid: int = 1000) -> str:
    return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} {host} sshd[{pid}]: {msg}"


def fail(ts: datetime, user: str, ip: str, port: int = 50000, invalid: bool = False) -> str:
    who = f"invalid user {user}" if invalid else user
    return syslog_line(ts, f"Failed password for {who} from {ip} port {port} ssh2")


def accept(ts: datetime, user: str, ip: str, port: int = 51000) -> str:
    return syslog_line(ts, f"Accepted password for {user} from {ip} port {port} ssh2")


def build(lines: list[str]):
    """Parse a list of synthetic lines (year 2026)."""
    return parse_text("\n".join(lines), year=2026, source_name="test")


def burst(user: str, ip: str, n: int, start: datetime = BASE, step_s: int = 20, port0: int = 50000) -> list[str]:
    return [fail(start + timedelta(seconds=i * step_s), user, ip, port0 + i) for i in range(n)]


@pytest.fixture(scope="session")
def sample_parse():
    return parse_file(SAMPLE_LOG, year=2026)
