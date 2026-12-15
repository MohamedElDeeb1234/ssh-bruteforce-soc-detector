# Architecture

## Layers

```
            ┌─────────────────────────── Streamlit UI (ui/, app.py) ───────────────────────────┐
            │ Overview │ Log Analysis │ Security Alerts │ Detection Lab │ Investigation │ Reports │
            └────┬───────────────────────────────┬──────────────────────────────┬──────────────┘
                 │ ui/state.py (session, cache)   │                              │
                 ▼                                ▼                              ▼
  upload ──► validator.py ──► parser.py ──► analysis.run_analysis ─────► exporter.py (CSV/MD/HTML)
             (type, size,     (AuthEvent      │
              binary, enc.)    list +         ├─► detector.py           Rules 1–4
                               malformed/     ├─► innovation_engine.py  IN1 spraying, IN2 distributed
                               ignored)       └─► risk_scoring.py       explainable 0–100 score
                                                         │
                                 storage.py (SQLite) ◄───┘ analyst reviews, review history, run log
```

- **`src/` never imports Streamlit.** The whole backend can be tested with pytest and reused from a CLI.
- **`ui/` contains no detection logic.** Every number on screen comes from `src/analysis.py`.
  The exporter uses the same functions, so exports match the screen.
- **Configuration is data.** `DetectionConfig` and `RiskWeights` hold every threshold and weight. The
  Detection Lab builds a second config and runs the same pipeline on it.

## Workflow

1. **Import**: `validator.validate_upload` checks the extension (.log/.txt), size (≤ 10 MiB), emptiness,
   NUL bytes, encoding (UTF-8, falling back to Latin-1 with a warning) and line count.
2. **Parse**: `parser.parse_lines` sends every line to exactly one bucket: events, ignored or malformed.
   It applies the year assumption, expands `message repeated N times`, normalises IPs and links duplicate
   `Invalid user` notices.
3. **Detect**: `analysis.run_analysis` runs R1, R2, R4, IN1 and IN2 (pure functions), then scores all alerts,
   because the "rules triggered" factor needs to see every alert. R3 grouping is computed for display.
4. **Present**: `ui/state.current()` caches `(ParseResult, AnalysisResult)` keyed by
   (log text, year, config JSON), so pages switch instantly.
5. **Review**: `storage.ReviewStore` saves the status and note under the alert id. Alert ids are SHA-1 hashes
   of the rule, entities and evidence line numbers, so the same log and config always give the same ids.
   This lets reviews survive restarts.
6. **Export**: `exporter` writes CSV (with formula-injection protection), Markdown and printable HTML.

## Data flow objects

| Object | Produced by | Consumed by |
|---|---|---|
| `ParseResult` (events, malformed, ignored, assumptions) | parser | analysis, UI, exporter |
| `AuthEvent` | parser | all rules, UI tables, CSV |
| `Alert` (+ `RiskFactor` list) | detector / innovation_engine, enriched by risk_scoring | UI, exporter, storage (id only) |
| `DetectionConfig` | defaults / Detection Lab | all rules and the scorer |

## Database schema (`database/soc_reviews.db`)

| Table | Columns | Purpose |
|---|---|---|
| `alert_reviews` | alert_id (PK), rule_id, status, analyst, note, updated_at | current review decision |
| `review_history` | id, alert_id, status, analyst, note, changed_at | audit trail of every change |
| `analysis_runs` | id, run_at, source_name, total_lines, auth_events, malformed, alerts, config_json | run log |

All SQL uses `?` parameters. Raw log lines are never stored in the database.

## Security design

- Offline only: no sockets, HTTP clients or subprocesses. `server.headless` is set and Streamlit telemetry is off.
- Uploaded bytes are decoded to text in memory and never executed, imported or written to disk.
- Regexes are anchored and non-nested to avoid catastrophic backtracking. `message repeated` expansion is
  capped at 1000 copies.
- HTML reports escape all log-derived text. CSV cells starting with `= + - @` get an apostrophe prefix.
- Review statuses come from a fixed allow-list. Notes are length-limited.
