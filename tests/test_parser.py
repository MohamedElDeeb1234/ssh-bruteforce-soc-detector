"""Parser tests: field extraction, variations, malformed input, evidence."""

from datetime import datetime

from src.parser import parse_text
from tests.conftest import build


def test_failed_password_fields_are_extracted():
    r = build(["Mar 10 09:00:05 srv-lab01 sshd[2101]: Failed password for admin from 192.0.2.10 port 50120 ssh2"])
    assert len(r.events) == 1
    e = r.events[0]
    assert e.timestamp == datetime(2026, 3, 10, 9, 0, 5)
    assert (e.hostname, e.process, e.pid) == ("srv-lab01", "sshd", 2101)
    assert (e.username, e.source_ip, e.port, e.method) == ("admin", "192.0.2.10", 50120, "password")
    assert e.result == "Failure" and not e.invalid_user
    assert e.line_number == 1


def test_all_required_message_variants():
    lines = [
        "Mar 10 09:00:05 h sshd[1]: Failed password for admin from 192.0.2.10 port 50120 ssh2",
        "Mar 10 09:00:06 h sshd[1]: Failed password for invalid user guest from 192.0.2.10 port 50121 ssh2",
        "Mar 10 09:00:07 h sshd[1]: Accepted password for admin from 192.0.2.10 port 50122 ssh2",
        "Mar 10 09:00:08 h sshd[1]: Invalid user test from 192.0.2.10",
        "Mar 10 09:00:09 h sshd[1]: Accepted publickey for alice from 192.0.2.21 port 22 ssh2: ED25519 SHA256:abc",
        "Mar 10 09:00:10 h sshd-session[9]: Failed keyboard-interactive/pam for root from 192.0.2.5 port 1 ssh2",
    ]
    r = build(lines)
    assert len(r.events) == 6 and not r.malformed
    by_line = {e.line_number: e for e in r.events}
    assert by_line[2].invalid_user and by_line[2].username == "guest"
    assert by_line[3].result == "Success"
    assert by_line[4].event_type == "invalid_user" and by_line[4].port is None and by_line[4].method == "unknown"
    assert by_line[5].method == "publickey"
    assert by_line[6].process == "sshd-session" and by_line[6].method == "keyboard-interactive/pam"


def test_ipv6_and_ipv4_mapped_addresses():
    r = build([
        "Mar 10 09:00:05 h sshd[1]: Failed password for root from 2001:db8::20 port 4000 ssh2",
        "Mar 10 09:00:06 h sshd[1]: Failed password for root from ::ffff:192.0.2.9 port 4001 ssh2",
    ])
    assert [e.source_ip for e in r.events] == ["2001:db8::20", "192.0.2.9"]


def test_iso_timestamp_with_offset_is_converted_to_utc():
    r = parse_text("2026-03-10T11:00:00+02:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")
    assert r.events[0].timestamp == datetime(2026, 3, 10, 9, 0, 0)


def test_message_repeated_is_expanded():
    r = build(["Mar 10 09:00:05 h sshd[1]: message repeated 3 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]"])
    assert len(r.events) == 3
    assert {e.line_number for e in r.events} == {1}
    assert sorted(e.repeat_index for e in r.events) == [0, 1, 2]


def test_malformed_lines_are_reported_without_crashing():
    lines = [
        "complete garbage",
        "Mar 10 09:00:05 h sshd[1]: Failed password for root from 999.1.1.1 port 22 ssh2",
        "Mar 10 09:00:06 h sshd[1]: Failed password for root from",
        "Foo 10 09:00:07 h sshd[1]: Accepted password for bob from 192.0.2.1 port 1 ssh2",
        "Feb 30 09:00:07 h sshd[1]: Accepted password for bob from 192.0.2.1 port 1 ssh2",
        "\x00\x01\x02",
        "Mar 10 09:00:08 h sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2",
    ]
    r = build(lines)
    assert len(r.malformed) == 6
    assert len(r.events) == 1 and r.events[0].line_number == 7
    assert all(m.reason for m in r.malformed)


def test_non_auth_lines_are_ignored_not_malformed():
    r = build([
        "Mar 10 09:00:05 h CRON[5]: pam_unix(cron:session): session opened for user root",
        "Mar 10 09:00:06 h sshd[1]: Received disconnect from 192.0.2.1 port 22:11: bye",
    ])
    assert len(r.ignored) == 2 and not r.malformed and not r.events


def test_original_evidence_lines_are_preserved():
    line = "Mar 10 09:00:05 srv sshd[7]: Failed password for invalid user  weird name from 192.0.2.10 port 5 ssh2"
    r = build(["", line])
    assert r.events[0].raw_line == line
    assert r.events[0].line_number == 2
    assert r.blank_lines == 1


def test_year_assumption_and_rollover_are_reported():
    r = parse_text("\n".join([
        "Dec 31 23:59:50 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        "Jan  1 00:00:10 h sshd[1]: Failed password for root from 192.0.2.1 port 2 ssh2",
    ]), year=2025)
    assert [e.timestamp.year for e in r.events] == [2025, 2026]
    assert any("2025" in a for a in r.assumptions)
    assert any("rollover" in a for a in r.assumptions)


def test_invalid_user_notice_is_not_double_counted():
    r = build([
        "Mar 10 09:00:05 h sshd[1]: Invalid user test from 192.0.2.1 port 4444",
        "Mar 10 09:00:05 h sshd[1]: Failed password for invalid user test from 192.0.2.1 port 4444 ssh2",
    ])
    assert len(r.events) == 2
    assert sum(e.counts_as_attempt for e in r.events) == 1


def test_sample_dataset_has_expected_counts(sample_parse):
    s = sample_parse.summary()
    assert s["auth_events"] >= 50
    assert s["malformed_lines"] == 6
    assert s["ignored_lines"] == 7
