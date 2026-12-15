# SSH Authentication Log Brute-Force Detector

**Project 6 · CyberOps · University of East London – European Universities in Egypt**

An offline, defensive Security Operations Center (SOC) tool. It reads Linux SSH authentication logs
(`/var/log/auth.log`, `/var/log/secure`), extracts authentication events, detects brute-force patterns,
scores every alert with an explainable risk score, and lets an analyst investigate, review and export
the results.

![Executive Overview](docs/screenshots/01_executive_overview.png)

| Security Alerts | Detection Lab |
|---|---|
| ![Alerts](docs/screenshots/03_security_alerts.png) | ![Lab](docs/screenshots/04_detection_lab_sensitive.png) |

> Alerts are indicators for investigation, not proof of compromise. The tool never connects to a
> network, never attempts an SSH login, never blocks an IP and never executes uploaded content.

---

## 1. Objectives

- Import local SSH logs safely (validation, size/format checks, malformed-line reporting).
- Parse timestamp, source IP (IPv4/IPv6), username, result, method, hostname, original line and line number.
- Detect repeated failures, success after failures, and invalid usernames, and group events chronologically.
- Detect patterns that single-pair rules miss: **password spraying** and **distributed brute force**.
- Explain every alert: evidence lines, a plain-language explanation and a transparent 0–100 risk score.
- Let analysts tune thresholds in a **Detection Lab** and measure the effect on labelled test scenarios.
- Store analyst review decisions in SQLite and export CSV and printable reports.

## 2. Features

| Area | What it does |
|---|---|
| Log import | Upload `.log` / `.txt` (≤ 10 MB) or load the built-in synthetic dataset. Shows lines read, auth events, parsed lines, ignored lines and malformed lines |
| Parser | Syslog and ISO 8601 headers; `Failed …`, `Accepted …`, `Invalid user …`, `message repeated N times`; IPv4, IPv6 and IPv4-mapped; selectable year for year-less syslog timestamps with New Year rollover |
| Rule 1 | Repeated failed authentication per (IP, username) within a time window |
| Rule 2 | Successful login after repeated failures (escalated) |
| Rule 3 | Chronological event grouping per (IP, username) |
| Rule 4 | Invalid (non-existent) username detection |
| Innovation 1 | Password spraying: one IP, many usernames |
| Innovation 2 | Distributed brute force: many IPs, one username |
| Innovation 3 | Explainable risk scoring with configurable weights and Low/Medium/High/Critical severity |
| Innovation 4 | **Detection Lab**: baseline vs adjusted comparison, charts, and TP/FP/FN metrics on labelled scenarios |
| Investigation | Per-IP and per-username pivots with timelines |
| Reviews | New → Under Investigation → Confirmed Suspicious / Benign–False Positive, saved in SQLite with history |
| Export | Alerts CSV, parsed records CSV, malformed lines CSV, simulation CSV, printable HTML and Markdown summaries |

## 3. Innovation: Intelligent Multi-Pattern Attack Detection Engine

Rule 1 counts failures for **one IP against one account**. Attackers avoid it by:

- **Spraying** a few passwords across many accounts from one IP (MITRE ATT&CK **T1110.003**), and
- **Distributing** guesses against one account across many IPs (MITRE ATT&CK **T1110**).

The engine (`src/innovation_engine.py`) uses an O(n) sliding window with a *distinct-value* condition
to find both patterns. It is based on the detection ideas in MITRE ATT&CK detection strategies
**DET0551** (password guessing via multi-source authentication-failure correlation) and **DET0463**
(brute-force authentication failures with multi-platform log correlation). The implementation is our own.
`src/risk_scoring.py` then combines six documented factors into a deterministic 0–100 score, and the
Detection Lab measures how threshold changes affect true positives, false positives and missed detections.
On the bundled dataset the spray and distributed scenarios are caught **only** by the innovation rules.
The per-account rule misses them.

## 4. Technology stack

Python 3.11+ · Streamlit · Pandas · Plotly · SQLite (`sqlite3` standard library) · `re` · `ipaddress` · Pytest

## 5. Project structure

```
ssh-bruteforce-detector/
├── app.py                     Streamlit entry point (navigation only)
├── requirements.txt
├── .streamlit/config.toml     dark SOC theme, 10 MB upload limit, no telemetry
├── src/                       backend (no Streamlit imports)
│   ├── models.py              AuthEvent, Alert, RiskFactor
│   ├── config.py              DetectionConfig, RiskWeights (all thresholds and weights)
│   ├── parser.py              log parsing engine
│   ├── validator.py           upload validation
│   ├── detector.py            Rules 1–4 + shared sliding-window algorithm
│   ├── innovation_engine.py   password spraying, distributed brute force
│   ├── risk_scoring.py        explainable risk score
│   ├── analysis.py            orchestration, KPIs, investigation, Lab comparison and evaluation
│   ├── storage.py             SQLite analyst reviews and run history
│   ├── exporter.py            CSV / Markdown / HTML exports
│   └── utils.py               paths, rule names, MITRE mapping, helpers
├── ui/                        one module per dashboard page + theme, charts, session state
├── data/
│   ├── sample_auth.log        synthetic labelled dataset (87 lines, 77 auth events)
│   └── evaluation_labels.csv  expected outcome of each scenario
├── scripts/generate_sample_log.py   regenerates sample_auth.log deterministically
├── tests/                     49 pytest tests
├── scripts/generate_sample_reports.py  writes example exports to docs/sample_reports/
├── docs/                      architecture, data dictionary, detection logic, technical report, test output,
│                              screenshots/ (real captures) and sample_reports/ (real exports)
└── database/                  SQLite file is created here at runtime (soc_reviews.db)
```

## 6. Prerequisites

- Windows 10/11, macOS or Linux
- Python **3.11 or newer** (tested with Python 3.12.10). Check with `python --version` or `py --version`.

## 7. Installation (Windows, PowerShell)

Open PowerShell in the `ssh-bruteforce-detector` folder.

```powershell
py -3.12 -m venv .venv
```

```powershell
.\.venv\Scripts\Activate.ps1
```

If activation is blocked by the execution policy, run this once for the current window and try again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

```powershell
python -m pip install --upgrade pip
```

```powershell
pip install -r requirements.txt
```

macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`

> Tip: if `venv` creation fails inside a very deep folder (Windows `MAX_PATH`), move the project to a
> shorter path such as `C:\projects\ssh-bruteforce-detector`.

## 8. Launch the application

```powershell
streamlit run app.py
```

Your browser opens at <http://localhost:8501>. The built-in synthetic dataset loads automatically.

Deep links (useful in a presentation):

| Link | Opens |
|---|---|
| `http://localhost:8501/?page=alerts&alert=IN1-C37B52EC` | the Critical alert of the sample dataset |
| `http://localhost:8501/?page=lab&preset=sensitive` | Detection Lab with the *Sensitive* preset already run (`quiet`, `too`, `aggressive` also work) |
| `http://localhost:8501/?page=investigation&ip=203.0.113.77` | IP investigation |

`page` can be `overview`, `logs`, `alerts`, `lab`, `investigation` or `reports`.

To regenerate the synthetic log or the example exports in `docs/sample_reports/`:

```powershell
python scripts\generate_sample_log.py
```

```powershell
python scripts\generate_sample_reports.py
```

## 9. Uploading authentication logs

1. Open **Log Analysis**.
2. Drag a `.log` or `.txt` file (≤ 10 MB) into the upload box. Only synthetic or instructor-approved logs may be used.
3. If the log uses classic syslog timestamps (`Mar 10 09:00:05`), set **Year for syslog timestamps**.
4. Review the import statistics and the *Parsing assumptions*, *Malformed lines* and *Ignored lines* tabs.
5. Use **Load built-in sample dataset** to return to the demo data.

## 10. Running the tests

```powershell
python -m pytest -v
```

The latest recorded run is in [docs/test_run_output.txt](docs/test_run_output.txt): 49 passed.

## 11. Exporting reports

Open **Reports & Export**:

- *Alerts (CSV)*: every alert with score, severity, reasons, evidence line numbers and review status.
- *Parsed records (CSV)*: every authentication event with its original line.
- *Printable summary (HTML)*: open it in a browser, then **Print → Save as PDF**.
- *Summary (Markdown)*, *Malformed lines (CSV)*, *Simulation comparison (CSV)* and *Controlled evaluation (CSV)*.

All exports use the active configuration, so they match what the dashboard shows.

## 12. Demonstration script (5 minutes)

1. **Executive Overview**: 77 events, 11 alerts, 1 Critical (multi-stage attack from `203.0.113.77`).
2. **Security Alerts**: open the Critical spraying alert and show the explanation, risk factors and evidence lines. Save a review.
3. **Detection Lab**: pick a preset, then **Run adjusted analysis**. Results on the labelled scenarios:

   | Preset | Alerts | TP | FP | FN | Precision | Recall |
   |---|---|---|---|---|---|---|
   | Baseline | 11 | 9 | 2 | 1 | 0.82 | 0.90 |
   | Sensitive – catch low-and-slow (window 120 min) | 12 | 10 | 2 | 0 | 0.83 | 1.00 |
   | Quiet – fewer false positives | 9 | 9 | 0 | 1 | 1.00 | 0.90 |
   | Too quiet – misses attacks | 7 | 7 | 0 | 3 | 1.00 | 0.70 |
   | Aggressive spraying hunt | 12 | 9 | 3 | 1 | 0.75 | 0.90 |

   (Measured with `run_analysis` + `evaluate` on `data/sample_auth.log`. Tuning on a small synthetic set can overfit.)
4. **IP & Username Investigation**: pivot on `admin` to show 5 distributed IPs.
5. **Reports & Export**: download the printable summary.

## 13. Known limitations

- Supports OpenSSH messages written by `sshd` / `sshd-session` in syslog or ISO 8601 format. It does not read journald binary files, auditd or Windows logs.
- `pam_unix(sshd:auth)` failure lines are ignored on purpose, to avoid double-counting the matching `Failed password` lines.
- Year-less syslog timestamps rely on the chosen year. Rollover is inferred only from Dec→Jan-style month changes.
- `message repeated N times` lines are expanded using the timestamp of that line.
- Thresholds are generic defaults. Real environments need tuning (jump hosts, monitoring systems, NAT).
- The evaluation metrics apply only to the labelled synthetic scenarios. They are not accuracy figures for real traffic.
- Risk scores are deterministic indicators, not probabilities of compromise.
- Single-user local tool: no authentication, no multi-analyst locking.

## 14. Ethics and safety

Synthetic data only (RFC 5737 / RFC 3849 documentation IP ranges, fictional usernames). No network access,
no scanning, no SSH attempts, no IP blocking, no external services. Uploaded content is decoded as text and
never executed. SQLite stores only review metadata and run summaries, never raw log lines.
