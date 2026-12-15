"""SSH authentication log parser.

Turns raw Linux ``auth.log`` / ``secure`` text into ``AuthEvent`` objects.

Design rules
------------
* The parser never raises on bad input: every line ends up in exactly one of
  three buckets - ``events`` (authentication events), ``ignored`` (well-formed
  lines that are not authentication attempts) or ``malformed`` (lines that
  cannot be trusted or are truncated/unsupported authentication messages).
* The original line text and line number are kept for every event.
* Missing information is never invented. A missing port stays ``None`` and an
  unknown method is reported as ``unknown``.

Supported header formats
------------------------
1. Traditional syslog:  ``Mar 10 09:00:05 srv-lab01 sshd[2101]: <message>``
   (no year - see YEAR ASSUMPTION below)
2. RFC 3339 / ISO 8601 (rsyslog high precision, journalctl ``-o short-iso``):
   ``2026-03-10T09:00:05.123456+00:00 srv-lab01 sshd[2101]: <message>``

Supported messages (``sshd`` and ``sshd-session``)
---------------------------------------------------
* ``Failed <method> for [invalid user ]<user> from <ip> port <port> [ssh2]``
* ``Accepted <method> for <user> from <ip> port <port> [ssh2][: key info]``
* ``Invalid user <user> from <ip>[ port <port>]``
* ``message repeated <N> times: [ <one of the messages above> ]``

YEAR ASSUMPTION
---------------
Traditional syslog timestamps have no year. The caller supplies ``year`` (the
UI lets the analyst choose it; the default is the current year). If the month
goes backwards by six or more months between consecutive lines (for example
December followed by January) the parser assumes the log crossed New Year and
adds one to the year. Each assumption is reported in ``ParseResult.assumptions``.

TIMEZONE ASSUMPTION
-------------------
Syslog times are treated as the log host's local time. ISO timestamps that carry
a UTC offset are converted to UTC and stored without timezone information.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

import pandas as pd

from .models import FAILURE, SUCCESS, AuthEvent
from .utils import normalise_ip

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

SYSLOG_HEADER = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
ISO_HEADER = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

# The IP group is deliberately permissive; the value is validated with the
# ``ipaddress`` module afterwards so that e.g. 999.1.1.1 is rejected.
_IP = r"(?P<ip>\[?[0-9A-Fa-f:.]+\]?)"

FAILED_RE = re.compile(
    rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from {_IP}"
    rf" port (?P<port>\d+)(?: ssh\d)?\s*$"
)
ACCEPTED_RE = re.compile(
    rf"^Accepted (?P<method>\S+) for (?P<user>.*?) from {_IP} port (?P<port>\d+)(?: ssh\d)?(?::.*)?\s*$"
)
INVALID_RE = re.compile(rf"^Invalid user (?P<user>.*?) from {_IP}(?: port (?P<port>\d+))?\s*$")
REPEATED_RE = re.compile(r"^message repeated (?P<count>\d+) times: \[\s*(?P<inner>.*?)\s*\]\s*$")

# Message prefixes that look like authentication results. If one of these does
# not fully match a pattern above, the line is reported as malformed rather
# than silently ignored.
AUTH_PREFIXES = ("Failed ", "Accepted ", "Invalid user ", "message repeated ")

MAX_REPEAT_EXPANSION = 1000  # defensive cap for "message repeated N times"


@dataclass
class LineIssue:
    line_number: int
    raw_line: str
    reason: str


@dataclass
class ParseResult:
    """Everything the parser learned from one file."""

    events: list[AuthEvent] = field(default_factory=list)
    malformed: list[LineIssue] = field(default_factory=list)
    ignored: list[LineIssue] = field(default_factory=list)
    total_lines: int = 0
    blank_lines: int = 0
    assumptions: list[str] = field(default_factory=list)
    source_name: str = ""

    @property
    def parsed_lines(self) -> int:
        """Number of distinct log lines that produced at least one event."""
        return len({e.line_number for e in self.events})

    def summary(self) -> dict[str, int]:
        return {
            "total_lines": self.total_lines,
            "auth_events": len(self.events),
            "parsed_lines": self.parsed_lines,
            "ignored_lines": len(self.ignored),
            "malformed_lines": len(self.malformed),
            "blank_lines": self.blank_lines,
        }

    def to_dataframe(self) -> pd.DataFrame:
        return events_to_dataframe(self.events)


def events_to_dataframe(events: Iterable[AuthEvent]) -> pd.DataFrame:
    rows = [e.to_dict() for e in events]
    columns = list(AuthEvent.__dataclass_fields__.keys())
    df = pd.DataFrame(rows, columns=[c for c in columns if c != "raw_line"] + ["raw_line"])
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


class _YearTracker:
    """Applies the documented year assumption to year-less syslog timestamps."""

    def __init__(self, year: int, result: ParseResult) -> None:
        self.year = year
        self.last_month: int | None = None
        self.result = result

    def resolve(self, month: int, line_number: int) -> int:
        if self.last_month is not None and self.last_month - month >= 6:
            self.year += 1
            self.result.assumptions.append(
                f"Line {line_number}: month changed from {self.last_month:02d} to {month:02d}; "
                f"assumed New Year rollover and continued with year {self.year}."
            )
        self.last_month = month
        return self.year


def _parse_header(line: str, years: _YearTracker, line_number: int):
    """Return (timestamp, host, process, pid, message) or a string error reason."""
    m = SYSLOG_HEADER.match(line)
    if m:
        month = MONTHS.get(m.group("month"))
        if month is None:
            return f"Unknown month '{m.group('month')}'"
        year = years.resolve(month, line_number)
        try:
            ts = datetime.strptime(
                f"{year}-{month:02d}-{int(m.group('day')):02d} {m.group('time')}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return "Invalid date or time in syslog header"
        pid = int(m.group("pid")) if m.group("pid") else None
        return ts, m.group("host"), m.group("proc"), pid, m.group("msg").strip()

    m = ISO_HEADER.match(line)
    if m:
        raw = m.group("iso").replace(" ", "T", 1).replace("Z", "+00:00")
        try:
            ts = datetime.fromisoformat(raw)
        except ValueError:
            return "Invalid ISO 8601 timestamp"
        if ts.tzinfo is not None:
            ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
        pid = int(m.group("pid")) if m.group("pid") else None
        return ts, m.group("host"), m.group("proc"), pid, m.group("msg").strip()

    return "Line does not start with a recognised syslog or ISO 8601 header"


def _parse_message(msg: str):
    """Return a dict describing one auth message, ``None`` if not an auth message,
    or a string error reason for a broken auth message."""
    m = FAILED_RE.match(msg)
    if m:
        return {"event_type": "failed_auth", "result": FAILURE, "method": m.group("method"),
                "user": m.group("user"), "ip": m.group("ip"), "port": m.group("port"),
                "invalid": bool(m.group("invalid"))}
    m = ACCEPTED_RE.match(msg)
    if m:
        return {"event_type": "accepted_auth", "result": SUCCESS, "method": m.group("method"),
                "user": m.group("user"), "ip": m.group("ip"), "port": m.group("port"),
                "invalid": False}
    m = INVALID_RE.match(msg)
    if m:
        return {"event_type": "invalid_user", "result": FAILURE, "method": "unknown",
                "user": m.group("user"), "ip": m.group("ip"), "port": m.group("port"),
                "invalid": True}
    if msg.startswith(AUTH_PREFIXES):
        return "Truncated or unsupported authentication message"
    return None


def parse_lines(lines: Iterable[str], year: int | None = None, source_name: str = "") -> ParseResult:
    """Parse an iterable of log lines. Never raises for bad lines."""
    result = ParseResult(source_name=source_name)
    years = _YearTracker(year or datetime.now().year, result)
    any_syslog = False

    for line_number, raw in enumerate(lines, start=1):
        result.total_lines += 1
        line = raw.rstrip("\r\n")
        if not line.strip():
            result.blank_lines += 1
            continue
        try:
            _parse_one(line, line_number, years, result)
            if SYSLOG_HEADER.match(line):
                any_syslog = True
        except Exception as exc:  # pragma: no cover - last-resort safety net
            result.malformed.append(LineIssue(line_number, line, f"Unexpected parser error: {exc}"))

    if any_syslog:
        result.assumptions.insert(0, (
            f"Syslog timestamps contain no year; year {year or datetime.now().year} was assumed "
            "(change it in the Log Analysis page if the log is from another year)."))
    result.assumptions.append(
        "Times are used exactly as written (host local time); ISO timestamps with an offset were converted to UTC.")
    _link_invalid_user_notices(result.events)
    if any(not e.counts_as_attempt for e in result.events):
        result.assumptions.append(
            "'Invalid user' notices that share IP, username and port with a 'Failed ... for invalid user' "
            "line were kept as evidence but not counted twice as attempts.")
    if any(e.repeat_index > 0 for e in result.events):
        result.assumptions.append(
            "'message repeated N times' lines were expanded into N events with the timestamp of that line.")
    result.events.sort(key=lambda e: e.sort_key)
    return result


def _parse_one(line: str, line_number: int, years: _YearTracker, result: ParseResult) -> None:
    header = _parse_header(line, years, line_number)
    if isinstance(header, str):
        result.malformed.append(LineIssue(line_number, line, header))
        return
    ts, host, proc, pid, msg = header

    if "sshd" not in proc:
        result.ignored.append(LineIssue(line_number, line, f"Not an SSH daemon line ({proc})"))
        return

    repeat = 1
    rep = REPEATED_RE.match(msg)
    if rep:
        repeat = min(int(rep.group("count")), MAX_REPEAT_EXPANSION)
        msg = rep.group("inner")

    parsed = _parse_message(msg)
    if parsed is None:
        result.ignored.append(LineIssue(line_number, line, "SSH message that is not an authentication result"))
        return
    if isinstance(parsed, str):
        result.malformed.append(LineIssue(line_number, line, parsed))
        return

    ip = normalise_ip(parsed["ip"])
    if ip is None:
        result.malformed.append(LineIssue(line_number, line, f"Invalid IP address '{parsed['ip']}'"))
        return

    port = int(parsed["port"]) if parsed["port"] else None
    if port is not None and not 0 <= port <= 65535:
        result.malformed.append(LineIssue(line_number, line, f"Invalid port {port}"))
        return

    for i in range(repeat):
        result.events.append(AuthEvent(
            line_number=line_number, timestamp=ts, hostname=host, process=proc, pid=pid,
            event_type=parsed["event_type"], result=parsed["result"], username=parsed["user"],
            source_ip=ip, port=port, method=parsed["method"], invalid_user=parsed["invalid"],
            raw_line=line, repeat_index=i,
        ))


def _link_invalid_user_notices(events: list[AuthEvent]) -> None:
    """Mark 'Invalid user' notices that duplicate a 'Failed ... invalid user' line.

    OpenSSH usually writes both lines for one attempt. They share source IP,
    username and source port, so that triple is used as the matching key.
    """
    failed_keys = {
        (e.source_ip, e.username, e.port)
        for e in events if e.event_type == "failed_auth" and e.invalid_user and e.port is not None
    }
    for e in events:
        if e.event_type == "invalid_user" and e.port is not None and (e.source_ip, e.username, e.port) in failed_keys:
            e.counts_as_attempt = False


def parse_text(text: str, year: int | None = None, source_name: str = "") -> ParseResult:
    return parse_lines(text.splitlines(), year=year, source_name=source_name)


def parse_file(path, year: int | None = None, encoding: str = "utf-8") -> ParseResult:
    with open(path, "r", encoding=encoding, errors="replace") as handle:
        return parse_lines(handle, year=year, source_name=str(path))
