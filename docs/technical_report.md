# 1. Cover Page

| | |
|---|---|
| **Project title** | SSH Authentication Log Brute-Force Detector with an Intelligent Multi-Pattern Attack Detection Engine |
| **Project number** | Project 6 |
| **Course** | CyberOps – Year Two Cybersecurity |
| **Institution** | University of East London – European Universities in Egypt |
| **Team members** | `[Mohamed Hazem El Deeb - ID: 25104355]`, `[Ammar Adham Tharwat Ahmed – ID: 25102850]`, `[Fares Karim Ragaee – ID:25104456]`, `[adham mahmoud – ID:24101182]`, `[Aly wael taha – ID:24100427]``[Mohamed Emadeldin Elyan – ID:24102314]` |
| **Instructor** | `[Instructor name]` |
| **Submission date** | `[DD Month YYYY]` |
| **Software version** | 1.0.0 |

> Placeholders in `[brackets]` must be completed by the team. Do not add names of people who did not contribute.

---

# 2. Abstract and Project Concept

SSH is the main remote-administration channel for Linux servers, so it is a constant target of
password-guessing attacks. Each attempt leaves a line in the authentication log (`auth.log` / `secure`).
This project delivers an offline, Python-based SOC investigation tool that parses these logs, detects
brute-force behaviour with four mandatory rules, and adds an **Intelligent Multi-Pattern Attack Detection
Engine**. The engine detects password spraying and distributed brute force, scores every alert with an
explainable 0–100 risk score, and includes a Detection Lab for tuning thresholds against labelled synthetic
scenarios. The Streamlit dashboard has six pages: overview, log analysis, alerts with analyst review in
SQLite, Detection Lab, IP/username investigation, and reports/export. On the bundled 87-line synthetic
dataset, the baseline configuration detected 9 of 10 malicious labelled behaviours, produced 2 documented
false positives, and missed one low-and-slow attack, which the Detection Lab then shows how to catch.
All 49 automated tests pass (Section 13).

# 3. Problem Statement, Objectives, Scope and Limitations

**Problem.** Reading auth logs by hand does not scale. Simple "N failures from one IP" rules miss attacks
that spread their attempts across many accounts (spraying) or many IPs (distributed). They also give no
explanation of how urgent an alert is. Analysts need a tool that finds these patterns, shows the evidence,
and explains its reasoning.

**Objectives.**
1. Import and validate local SSH logs safely, without ever crashing on bad input.
2. Extract timestamp, IP, username, result, method, hostname, original line and line number.
3. Implement Rules 1–4 as separate, testable functions.
4. Add detection of spraying and distributed attacks, explainable scoring, and a tuning lab.
5. Provide evidence-based investigation, analyst review persistence and exportable reports.
6. Verify the behaviour with automated tests and labelled scenarios.

**Scope.** OpenSSH `sshd`/`sshd-session` messages in syslog or ISO 8601 text logs. Offline, single analyst.

**Out of scope / limitations.** No live monitoring, no automated blocking, no journald binary/auditd/Windows
logs, no threat-intelligence lookups (they would need network access). Thresholds are generic. Evaluation
metrics apply to synthetic data only. See Section 14.

# 4. Relevant CyberOps Concepts

- **Brute force (MITRE ATT&CK T1110, tactic Credential Access TA0006)** and its sub-techniques
  **T1110.001 Password Guessing**, **T1110.003 Password Spraying** and T1110.004 Credential Stuffing.
- **Detection strategies.** **DET0551** *Password Guessing via Multi-Source Authentication Failure
  Correlation* (maps to T1110.001). Its Linux analytic looks for repeated SSH `Failed password` messages
  followed by a possible success from the same host, with tunable attempt thresholds and time windows.
  **DET0463** *Brute Force Authentication Failures with Multi-Platform Log Correlation* (maps to T1110).
  It covers failures followed by success, and spraying across a pool of users within a short interval.
  Both use the data component *User Account Authentication (DC0002)*. MITRE presents all thresholds as
  examples to tune, which is why this project includes a Detection Lab.
- **T1078 Valid Accounts**: a success after guessing may mean an attacker now has a valid credential.
- **SOC workflow**: alert triage → investigation → disposition (true/false positive) → reporting.
- **Detection engineering metrics**: true/false positives and negatives, precision, recall, the
  alert-fatigue trade-off, and threshold tuning.
- **Log management**: syslog format, missing year, time zones, duplicate and multi-line messages, log integrity.
- **Defence in depth**: this tool complements preventive controls such as key-only authentication,
  fail2ban/rate limiting and MFA. It does not replace them.

# 5. Functional and Non-Functional Requirements

## Functional

| ID | Requirement | Implementation |
|---|---|---|
| FR1 | Upload .log/.txt, sample dataset, validation, counts | `validator.py`, `ui/page_logs.py` |
| FR2 | Parse timestamp, IP (v4/v6), user, result, method, host, line, line number; never crash | `parser.py` |
| FR3 | Year assumption with user-selected year; report assumptions | `parser._YearTracker`, Log Analysis year input |
| FR4 | Rule 1 repeated failures | `detector.detect_repeated_failures` |
| FR5 | Rule 2 success after failures (escalated) | `detector.detect_success_after_failures`, scorer floor |
| FR6 | Rule 3 event grouping and chronological sequences | `detector.group_events`, Log Analysis tab |
| FR7 | Rule 4 invalid usernames | `detector.find_invalid_user_attempts`, `detect_invalid_users` |
| FR8 | Password spraying | `innovation_engine.detect_password_spraying` |
| FR9 | Distributed brute force | `innovation_engine.detect_distributed_bruteforce` |
| FR10 | Explainable 0–100 risk score with severity | `risk_scoring.py` |
| FR11 | Detection Lab with baseline/adjusted comparison and evaluation | `ui/page_lab.py`, `analysis.compare_results/evaluate` |
| FR12 | Six dashboard pages | `ui/page_*.py` |
| FR13 | Analyst review with 4 statuses saved in SQLite | `storage.py`, Security Alerts page |
| FR14 | CSV exports and printable summary | `exporter.py`, Reports page |

## Non-functional

| ID | Requirement | How it is met |
|---|---|---|
| NFR1 | Offline / privacy | no network code; Streamlit telemetry disabled; data stays in memory/local SQLite |
| NFR2 | Robustness | every line is classified; a per-line try/except safety net; validator limits |
| NFR3 | Explainability | text explanation, factor table and evidence lines for every alert |
| NFR4 | Determinism | no randomness; stable alert ids; reproducible scores |
| NFR5 | Performance | O(n) sliding windows; analysis cached per (log, year, config) |
| NFR6 | Maintainability | modular `src/` (no UI imports), type hints, docstrings, 49 tests |
| NFR7 | Usability | dark SOC theme, consistent navigation, KPI cards, filters |
| NFR8 | Security | parameterised SQL, HTML escaping, CSV-injection protection, size limits |

# 6. System Architecture and Workflow

```
 Upload/.log ─► Validator ─► Parser ─► [AuthEvent list]
                                         │
                         ┌───────────────┼──────────────────────┐
                         ▼               ▼                      ▼
                 Rules R1,R2,R4     Innovation IN1,IN2     Rule 3 grouping
                         └──────► Risk scoring ◄────────┘
                                        │
             ┌──────────────┬───────────┼───────────────┬───────────────┐
             ▼              ▼           ▼               ▼               ▼
         Overview       Alerts +     Detection Lab   Investigation   Reports/Export
                        Reviews ─► SQLite
```

See `docs/architecture.md` for the layer description, database schema and security design.

```mermaid
flowchart LR
    U[Upload .log/.txt or sample] --> V[validator.py]
    V -->|ok| P[parser.py]
    V -->|rejected| E[Error message]
    P --> M[Malformed / ignored report]
    P --> EV[AuthEvent list]
    EV --> R[Rules R1 R2 R4]
    EV --> I[Innovation IN1 IN2]
    EV --> G[Rule 3 grouping]
    R --> S[risk_scoring.py]
    I --> S
    S --> UI[Dashboard pages]
    G --> UI
    UI --> DB[(SQLite reviews)]
    UI --> X[CSV / HTML / Markdown exports]
    UI --> LAB[Detection Lab: baseline vs adjusted + labels]
```

# 7. Input Data Description and Data Dictionary

The input is a Linux SSH authentication log. The project ships a deterministic synthetic dataset
(`data/sample_auth.log`, generated by `scripts/generate_sample_log.py`) with 87 lines: 77 authentication
events, 7 ignored non-authentication lines and 6 malformed lines. It covers all ten required scenario types.
The ground truth is in `data/evaluation_labels.csv` (21 labels). Only RFC 5737/RFC 3849 documentation IP
addresses and fictional usernames are used. Full field definitions and the scenario table are in
`docs/data_dictionary.md`.

# 8. Development Environment, Tools and Libraries

| Item | Version used for the recorded test run |
|---|---|
| OS | Windows 11 Pro |
| Python | 3.12.10 |
| Streamlit | 1.68.0 |
| Pandas | 3.1.2 |
| Plotly | 7.2.0 |
| Pytest | 9.2.0 |
| Standard library | `re`, `ipaddress`, `sqlite3`, `hashlib`, `csv`, `html`, `dataclasses`, `datetime` |

`requirements.txt` sets minimum versions (`streamlit>=1.32`, `pandas>=2.0`, `plotly>=5.18`, `pytest>=7.4`).
The UI uses the `width="stretch"` arguments of recent Streamlit releases, so a current Streamlit version is recommended.

# 9. Application Design, Modules, Functions and Database

| Module | Key functions / classes | Responsibility |
|---|---|---|
| `models.py` | `AuthEvent`, `Alert`, `RiskFactor` | shared data model |
| `config.py` | `DetectionConfig`, `RiskWeights`, `validate()` | all thresholds and weights |
| `validator.py` | `validate_upload()` | type/size/binary/encoding checks |
| `parser.py` | `parse_lines()`, `parse_text()`, `parse_file()`, `ParseResult` | parsing, assumptions, malformed reporting |
| `detector.py` | `find_episodes()`, `detect_repeated_failures()`, `detect_success_after_failures()`, `group_events()`, `find_invalid_user_attempts()`, `detect_invalid_users()` | mandatory rules |
| `innovation_engine.py` | `detect_password_spraying()`, `detect_distributed_bruteforce()` | innovation rules |
| `risk_scoring.py` | `score_alert()`, `find_related_successes()`, `severity_for()` | explainable scoring |
| `analysis.py` | `run_analysis()`, `compute_kpis()`, `ip_profile()`, `user_profile()`, `compare_results()`, `evaluate()` | orchestration and lab |
| `storage.py` | `ReviewStore.save_review/get_reviews/get_history/record_run` | SQLite persistence |
| `exporter.py` | `alerts_csv()`, `events_csv()`, `investigation_summary_html/markdown()` | exports |
| `ui/*.py` | one `render()` per page; `state.py`, `theme.py`, `charts.py` | presentation only |

Database: three tables (`alert_reviews`, `review_history`, `analysis_runs`). See `docs/architecture.md`.

# 10. Implementation, Code Excerpts, Algorithms and Detection Rules

The complete rule definitions are in `docs/detection_logic.md`. Key excerpts follow.

**Sliding-window episode detection (shared by R1, R4, IN1, IN2)** – `src/detector.py`

```python
for right, ev in enumerate(events):
    if distinct_key:
        counts[distinct_key(ev)] += 1
    while ev.timestamp - events[left].timestamp > window:
        ...  # remove events[left] from the counter
        left += 1
    size = right - left + 1
    distinct = len(counts) if distinct_key else 0
    if size >= min_count and (not distinct_key or distinct >= min_distinct):
        if current is not None and left <= current[1]:
            current = (current[0], right, current[2], ...)   # extend episode
        else:
            ...  # close the previous episode, open a new one triggered at `right`
```

**Rule 2 – success after failures** – `src/detector.py`

```python
for ev in group:                        # one (ip, user), time ordered
    if ev.is_counted_failure:
        pending.append(ev); continue
    prior = [f for f in pending if ev.timestamp - f.timestamp <= window]
    pending = []                        # a success resets the sequence
    if len(prior) >= config.min_failures_before_success:
        alerts.append(Alert(rule_id="R2", evidence=prior + [ev], ...))
```

**Password spraying = the same window with a distinct-username condition** – `src/innovation_engine.py`

```python
episodes = find_episodes(group, window, config.spray_min_failures,
                         distinct_key=lambda e: e.username,
                         min_distinct=config.spray_min_usernames)
```

**Explainable risk score** – `src/risk_scoring.py`

```python
factors = [
    RiskFactor("Failed attempts", _scaled(w.failed_attempts, failures, w.failed_attempts_cap), ...),
    RiskFactor("Attempt frequency", _scaled(w.frequency, rate, w.frequency_cap_per_minute), ...),
    RiskFactor("Distinct usernames", _scaled(w.distinct_usernames, n_users - 1, w.usernames_cap - 1), ...),
    RiskFactor("Distinct source IPs", _scaled(w.distinct_ips, n_ips - 1, w.ips_cap - 1), ...),
    RiskFactor("Success after failures", w.success_after_failures if successes else 0.0, ...),
    RiskFactor("Rules triggered", _scaled(w.rules_triggered, len(rules) - 1, w.rules_cap - 1), ...),
]
raw = sum(f.points for f in factors)
if successes and raw < w.escalation_floor:      # Rule 2 escalation, shown as its own factor
    factors.append(RiskFactor("Escalation floor", w.escalation_floor - raw, 0.0, ...))
```

## Why the innovation improves the original project

| Attack in the sample | Rules 1–4 only | With the innovation engine |
|---|---|---|
| S06 spraying (6 users × 1 attempt) | R1 silent; only the low-severity R4 fires because 3 users happen to be invalid | **IN1** names the pattern, lists all usernames, Medium 33 |
| S07 distributed (5 IPs × 3 attempts on admin) | **nothing** – every IP stays under the R1 threshold | **IN2** groups all 15 attempts, Medium 39 |
| S05 multi-stage with success | separate R1, R2 and R4 alerts, none of them Critical, and the spraying phase is not named | correlated: "rules triggered" + "success after failures" → IN1 **Critical 81**, the top item in the queue |
| Tuning | fixed thresholds, no measurement | Lab shows recall 0.90 → 1.00 (window 120 min) or FP 2 → 0 (Quiet preset) |

# 11. Installation, Configuration and User Guide

Installation and launch commands for Windows are in `README.md` (sections 7–8). In short:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

**Configuration.** Defaults live in `src/config.py`. At runtime, change them in the Detection Lab and press
*Apply adjusted configuration to all pages*. The upload limit and theme are in `.streamlit/config.toml`.

**User guide.**
1. *Executive Overview*: KPIs, charts and recent alerts for the loaded log.
2. *Log Analysis*: upload or load the sample, set the syslog year, search/filter records, inspect original
   lines, view event groups (Rule 3), invalid users (Rule 4), malformed and ignored lines.
3. *Security Alerts*: filter alerts and open one to see its explanation, risk factors, evidence lines and
   timeline. Save a review status and note.
4. *Detection Lab*: choose a preset or move sliders → *Run adjusted analysis* → compare.
5. *IP & Username Investigation*: pick an IP or a username to see counts, timeline, related alerts and events.
6. *Reports & Export*: download CSV, HTML (print to PDF) and Markdown files.

# 12. Application Screenshots and Explanation

The screenshots below were captured from the running application (Streamlit 1.68, built-in sample
dataset, year 2026, baseline configuration unless stated). They were taken with headless Microsoft Edge
at 1440 px width, using the app's deep links (`?page=…`, `?preset=…`, `?alert=…`, `?ip=…`), so anyone can
reproduce them. Files are in `docs/screenshots/`.

### 12.1 Executive Overview

![Executive Overview](screenshots/01_executive_overview.png)

All six KPI cards are calculated from the parsed log: 77 events, 9 successful and 61 failed attempts,
10 suspicious IPs, 11 alerts and 1 Critical. The charts show activity bursts over the day, the most attacked
IPs coloured by their worst alert severity, the most targeted usernames (purple = non-existent accounts),
and how many alerts each rule produced. The recent-alerts table lists the newest detections with their scores.

### 12.2 Log Analysis

![Log Analysis](screenshots/02_log_analysis.png)

The import panel shows the validation result and the parsing statistics: 87 lines, 77 events from 74 lines,
7 ignored and 6 malformed lines. The parsing assumptions (year, time zone, de-duplication, repeat expansion)
are listed openly. The tabs give filtered access to records, Rule 3 groups, Rule 4 invalid users, and the
malformed and ignored lines.

### 12.3 Security Alerts – investigating the Critical alert

![Security Alerts](screenshots/03_security_alerts.png)

Alert `IN1-C37B52EC` (password spraying from 203.0.113.77) scores 81/100 Critical. The explanation, the
risk-score composition chart and the factor table show exactly where the points come from: 16 + 10 + 15 + 0
+ 30 + 10. The evidence table and timeline show the original log lines, including the later successful
login for `deploy`. The analyst review form at the bottom saves its decision to SQLite.

### 12.4 Detection Lab – "Sensitive" preset

![Detection Lab sensitive](screenshots/04_detection_lab_sensitive.png)

Widening the Rule 1 window from 10 to 120 minutes adds one detection (198.51.100.99 / backup, scenario S09).
In the controlled evaluation, missed detections fall from 1 to 0 and recall rises from 0.90 to 1.00, while
the two false positives remain.

### 12.5 Detection Lab – "Quiet" preset

![Detection Lab quiet](screenshots/07_detection_lab_quiet.png)

Raising the thresholds (max failures 5, failures before success 6) removes the two benign-admin false
positives (S10): precision becomes 1.00 and alerts drop from 11 to 9. S09 is still missed. This shows the
false-positive vs. missed-detection trade-off.

### 12.6 IP Investigation – 203.0.113.77

![Investigation](screenshots/05_investigation.png)

The pivot on the highest-risk IP shows 13 attempts, 12 failures and 1 success over 4.4 minutes against
5 usernames (2 non-existent). The timeline shows the attack stages (spraying → focused guessing on `deploy`
→ success), and four related alerts are listed.

### 12.7 Reports & Export

![Reports](screenshots/06_reports_export.png)

The export page provides the CSV, HTML and Markdown downloads, a report preview, and the run history stored
in SQLite. Example exports from the baseline run are in `docs/sample_reports/`.

### 12.8 Printable investigation summary

![Printable report](screenshots/08_printable_report.png)

The HTML summary (`docs/sample_reports/investigation_summary.html`) is self-contained and print-friendly
(Print → Save as PDF). It includes the disclaimer, KPIs, alert overview, assumptions, risk reasons and
original evidence.

# 13. Testing Plan, Test Cases, Expected and Actual Results

**Plan.** Unit tests for each module use small hand-built log lines (`tests/conftest.py` helpers). Integration
tests run the whole pipeline on the labelled sample dataset. Persistence is tested with a temporary SQLite
file. The UI was checked by hand in the running application (Section 13.3).

**How to run:** `python -m pytest -v`

## 13.1 Required test cases – expected vs actual

Actual results come from the recorded run in `docs/test_run_output.txt`
(Windows 11, Python 3.12.10, pytest 9.2.0: **49 passed, 0 failed**).

| # | Requirement | Test(s) | Expected | Actual |
|---|---|---|---|---|
| 1 | A single failed login does not trigger the threshold | `test_detector::test_single_failed_login_does_not_trigger`, `test_threshold_boundary_is_exclusive` | no R1 alert; 4 → none, 5 → one | PASSED |
| 2 | Repeated failures within the window trigger an alert | `test_repeated_failures_within_window_trigger_alert` | 1 alert, 8 failures, detected at the 5th failure | PASSED |
| 3 | Failures outside the window are evaluated separately | `test_failures_outside_window_are_evaluated_separately` | 3+3 an hour apart → none; 5+5 → 2 alerts | PASSED |
| 4 | Success after repeated failures → higher priority | `test_success_after_repeated_failures_is_detected`, `test_success_after_failures_raises_score_and_severity` | R2 alert; score ≥ 50, severity High/Critical, R1 score rises | PASSED |
| 5 | Different IPs are grouped separately | `test_different_ips_are_grouped_separately` | 3+3 from two IPs → none; 5+5 → two alerts | PASSED |
| 6 | Invalid usernames are identified | `test_invalid_usernames_are_identified`, `test_invalid_user_notice_is_not_double_counted` | ftp, oracle found; R4 alert; notice counted once | PASSED |
| 7 | Malformed lines reported without crashing | `test_malformed_lines_are_reported_without_crashing`, `test_sample_dataset_has_expected_counts` | 6 malformed + 1 valid; sample: 6 malformed, 7 ignored | PASSED |
| 8 | Password spraying is detected | `test_password_spraying_is_detected` (+ 2 negative tests) | IN1 with 5 usernames, max 1 attempt per user | PASSED |
| 9 | Distributed brute force is detected | `test_distributed_bruteforce_is_detected` (+ 1 negative test) | IN2 with 3 IPs, 6 failures, correct first/last time | PASSED |
| 10 | Original evidence lines are preserved | `test_original_evidence_lines_are_preserved`, `test_alert_evidence_contains_original_lines` | raw_line equals input; alert evidence equals input lines | PASSED |
| 11 | Changing thresholds changes results predictably | `test_changing_threshold_changes_results_predictably`, `test_spraying_window_is_respected`, `test_lab_tuning_changes_evaluation_predictably` | counts [1,1,0,0] for max 3/5/6/10; wider window catches S09 | PASSED |
| 12 | Risk scores reflect the triggered rules | `test_risk_factors_reflect_triggered_rules`, `test_score_equals_sum_of_listed_factors_and_is_bounded`, `test_weights_change_scores`, `test_multi_stage_attack_in_sample_is_critical` | only relevant factors > 0; score = sum of factors; weights move scores | PASSED |
| 13 | CSV export contains the correct records | `test_events_csv_contains_the_correct_records`, `test_alerts_csv_matches_displayed_alerts`, `test_csv_injection_is_neutralised` | row-by-row equality with parsed events and displayed alerts | PASSED |
| 14 | Review decisions persist after restart | `test_review_decisions_persist_after_restart` | new store + re-analysis → same alert id, same status/note | PASSED |

Further tests (also passing): IPv6 and IPv4-mapped parsing, ISO timestamp UTC conversion, `message repeated`
expansion, year rollover, all message variants, validator (extension, empty, size, binary, encoding,
non-sshd warning), event grouping, deterministic scores, severity bands, report disclaimer content,
review status allow-list, and every baseline label in `evaluation_labels.csv`.

During development one test failed first (`test_spraying_window_is_respected`). The test spaced attempts
10 minutes apart, so four of them still fitted in the 30-minute window and the detector was right to alert.
The test data was corrected to 15-minute spacing. No detector code was changed for this.

## 13.2 Controlled scenario evaluation (baseline)

From `evaluate()` on the sample dataset with default settings:

| Outcome | Count | Labels |
|---|---|---|
| True positives | 9 | S03 R1, S04 R4, S05 R1/R2/IN1/R4, S06 IN1/R4, S07 IN2 |
| False positives | 2 | S10 R1, S10 R2 (benign admin lock-out) |
| Missed detections | 1 | S09 R1 (low-and-slow, 90 minutes between bursts) |
| True negatives | 9 | S01, S02, S03 R2, S04 IN1, S06 R1, S07 R1, S08 |

Precision 0.82 · Recall 0.90 · F1 0.86 · false-positive rate 0.18 · unlabelled alerts 0.

## 13.3 Manual UI verification

Done by the developer in the running app (Streamlit 1.68, browser): all six pages rendered without
exceptions. A review was saved and its history displayed. The *Sensitive* preset changed alerts from 11 to 12
with one New detection. A small uploaded log (8 events, 1 garbage line) was parsed, reported 1 malformed line,
and produced R1 and R2 alerts. The screenshots in Section 12 come from the same running application.

# 14. Results, False Positives, Missed Detections and Limitations

**Results.** The baseline found every malicious behaviour except the deliberately slow S09. The innovation
rules caught S06 and S07, which Rule 1 alone cannot see. Correlation ranked the multi-stage attack (S05)
as the only Critical alert.

**False positives.** S10 (a real administrator mistyping their password five times, then logging in)
triggers R1 and R2. This is realistic: logs alone cannot tell a forgetful admin from a successful guess.
The *Quiet* preset (max failures 5, failures before success 6) removes both FPs without losing any
labelled attack (precision 1.00, recall 0.90). The *Too quiet* preset (10/10) also misses S05 R1/R2
(recall 0.70). This shows the alert-fatigue vs. missed-attack trade-off. In practice, an allow-list for
known admin source IPs (suggested by DET0463) would be a better fix than raising thresholds globally.

**Missed detections.** S09 spreads 6 failures across two bursts 90 minutes apart. A 10-minute window
cannot see it, while a 120-minute window can (recall 1.00), at the cost of more alerts on busy servers.

**Measured preset comparison** (labelled scenarios):

| Preset | Alerts | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| Baseline | 11 | 9 | 2 | 1 | 0.82 | 0.90 |
| Sensitive – catch low-and-slow | 12 | 10 | 2 | 0 | 0.83 | 1.00 |
| Quiet – fewer false positives | 9 | 9 | 0 | 1 | 1.00 | 0.90 |
| Too quiet – misses attacks | 7 | 7 | 0 | 3 | 1.00 | 0.70 |
| Aggressive spraying hunt | 12 | 9 | 3 | 1 | 0.75 | 0.90 |

**Limitations.**
- The synthetic dataset is small and was written by the developers, so the metrics show behaviour, not
  real-world accuracy. Tuning on it can overfit.
- Real logs have no ground truth. Alerts must be reviewed by an analyst.
- NAT/shared IPs and IPv6 privacy addresses can merge or split attackers.
- Syslog year and time zone are assumptions. Logs from several hosts in different time zones are not aligned.
- `pam_unix` failure lines are ignored to avoid double counting. Logs that contain only PAM lines would be under-counted.
- A score is a ranking aid, not a probability. Weights reflect design judgement.

# 15. Individual Contribution Statement

> Template – each member completes their own row truthfully. Only list work the person actually did.
> Every member should be ready to explain at least one module live.

| Member | Suggested responsibility | Modules / files | Specific contributions (fill in) | Can explain |
|---|---|---|---|---|
| `[Student 1]` | Architecture, integration, dashboard | `app.py`, `ui/` | `[ ]` | `[ ]` |
| `[Student 2]` | Log parsing, validation, data handling | `src/parser.py`, `src/validator.py`, `src/models.py`, `data/` | `[ ]` | `[ ]` |
| `[Student 3]` | Core detection rules and analysis | `src/detector.py`, `src/analysis.py` | `[ ]` | `[ ]` |
| `[Student 4]` | Innovation engine and risk scoring | `src/innovation_engine.py`, `src/risk_scoring.py`, `src/config.py` | `[ ]` | `[ ]` |
| `[Student 5]` | Testing, exporting, storage, documentation | `tests/`, `src/exporter.py`, `src/storage.py`, `docs/` | `[ ]` | `[ ]` |

Declaration: *"We confirm that this table accurately describes each member's contribution."*
Signatures: `[ ]`  Date: `[ ]`

# 16. Conclusion, Future Improvements and References

**Conclusion.** The project delivers a working, tested, offline SOC tool that meets all four mandatory
rules and adds a multi-pattern detection engine. On the labelled scenarios it detects attacks that a
per-account rule cannot see, ranks them with transparent scores, and lets analysts measure and tune the
trade-off between false positives and missed detections. All behaviour is verified by 49 automated tests.

**Future improvements.**
- Allow-lists for known admin IPs/jump hosts, and per-user baselines (typical login hours and sources).
- Parsing of auditd `USER_AUTH`/`USER_LOGIN` records (DET0463 analytic AN1276) and journald export format.
- Offline GeoIP/ASN enrichment from a local database file.
- Credential-stuffing detection (T1110.004) using username/password-pair reuse patterns where logs allow.
- Multi-analyst support with authentication, and SIEM export (CEF/JSON).
- A larger, independently written labelled dataset to reduce evaluation bias.

**References.**
1. MITRE ATT&CK, *T1110 Brute Force*. https://attack.mitre.org/techniques/T1110/
2. MITRE ATT&CK, *DET0551 Password Guessing via Multi-Source Authentication Failure Correlation*. https://attack.mitre.org/detectionstrategies/DET0551/
3. MITRE ATT&CK, *DET0463 Brute Force Authentication Failures with Multi-Platform Log Correlation*. https://attack.mitre.org/detectionstrategies/DET0463/
4. MITRE ATT&CK, *T1110.003 Password Spraying*. https://attack.mitre.org/techniques/T1110/003/
5. MITRE ATT&CK, *T1078 Valid Accounts*. https://attack.mitre.org/techniques/T1078/
6. IETF RFC 5737, *IPv4 Address Blocks Reserved for Documentation*. https://www.rfc-editor.org/rfc/rfc5737
7. IETF RFC 3849, *IPv6 Address Prefix Reserved for Documentation*. https://www.rfc-editor.org/rfc/rfc3849
8. IETF RFC 5424, *The Syslog Protocol*. https://www.rfc-editor.org/rfc/rfc5424
9. OpenSSH `sshd(8)` and `sshd_config(5)` manual pages. https://man.openbsd.org/sshd
10. Streamlit documentation. https://docs.streamlit.io · Pandas documentation. https://pandas.pydata.org/docs/ · Plotly Python documentation. https://plotly.com/python/
