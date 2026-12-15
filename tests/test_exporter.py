"""CSV/report export and SQLite persistence."""

import csv
import io

import pytest

from src.analysis import alerts_to_dataframe, run_analysis
from src.exporter import alerts_csv, events_csv, investigation_summary_html, investigation_summary_markdown
from src.storage import ReviewStore
from tests.conftest import build, burst, fail, BASE


def _rows(text: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(text)))


def test_events_csv_contains_the_correct_records(sample_parse):
    rows = _rows(events_csv(sample_parse.events))
    assert len(rows) == len(sample_parse.events)
    for row, ev in zip(rows, sample_parse.events):
        assert int(row["line_number"]) == ev.line_number
        assert row["source_ip"] == ev.source_ip
        assert row["result"] == ev.result
        assert row["raw_line"] == ev.raw_line


def test_alerts_csv_matches_displayed_alerts(sample_parse):
    result = run_analysis(sample_parse.events)
    rows = _rows(alerts_csv(result))
    shown = alerts_to_dataframe(result.alerts)
    assert [r["alert_id"] for r in rows] == shown["alert_id"].tolist()
    assert [int(r["risk_score"]) for r in rows] == shown["risk_score"].tolist()
    assert all(r["evidence_lines"] for r in rows)


def test_csv_injection_is_neutralised():
    r = build([fail(BASE, "=HYPERLINK(\"x\")", "192.0.2.1")])
    rows = _rows(events_csv(r.events))
    assert rows[0]["username"].startswith("'=")


def test_reports_contain_alerts_and_disclaimer(sample_parse):
    result = run_analysis(sample_parse.events)
    md = investigation_summary_markdown(result, sample_parse)
    html = investigation_summary_html(result, sample_parse)
    for a in result.alerts:
        assert a.alert_id in md and a.alert_id in html
    assert "do not prove" in md and "do not prove" in html
    # the successful login that drives the score is shown as evidence in both formats
    assert "related success" in md and "related success" in html


def test_review_decisions_persist_after_restart(tmp_path):
    db = tmp_path / "reviews.db"
    result = run_analysis(build(burst("root", "192.0.2.1", 6)).events)
    alert_id = result.alerts[0].alert_id
    ReviewStore(db).save_review(alert_id, "R1", "Confirmed Suspicious", "A1", "checked with owner")

    # "restart": new store object, re-parse and re-analyse the same log
    reopened = ReviewStore(db)
    again = run_analysis(build(burst("root", "192.0.2.1", 6)).events)
    assert again.alerts[0].alert_id == alert_id  # alert ids are deterministic
    review = reopened.get_review(alert_id)
    assert review["status"] == "Confirmed Suspicious" and review["note"] == "checked with owner"
    assert len(reopened.get_history(alert_id)) == 1


def test_review_rejects_unknown_status(tmp_path):
    with pytest.raises(ValueError):
        ReviewStore(tmp_path / "r.db").save_review("X", "R1", "Hacked!!")
