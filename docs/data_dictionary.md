# Data Dictionary

## 1. Input: SSH authentication log

One record per line. Two header formats are accepted:

| Format | Example |
|---|---|
| Traditional syslog (no year) | `Mar 10 09:00:05 srv-lab01 sshd[2101]: Failed password for admin from 192.0.2.10 port 50120 ssh2` |
| ISO 8601 / RFC 3339 | `2026-03-10T09:00:05.123+00:00 srv-lab01 sshd[2101]: Accepted publickey for alice from 2001:db8::5 port 22 ssh2` |

Recognised authentication messages (process name must contain `sshd`):

| Message | event_type | result |
|---|---|---|
| `Failed <method> for [invalid user ]<user> from <ip> port <n> [ssh2]` | failed_auth | Failure |
| `Accepted <method> for <user> from <ip> port <n> [ssh2][: key info]` | accepted_auth | Success |
| `Invalid user <user> from <ip>[ port <n>]` | invalid_user | Failure |
| `message repeated <N> times: [ <one of the above> ]` | expanded into N events | |

Line classification:

| Bucket | Meaning | Examples |
|---|---|---|
| events | authentication result extracted | the messages above |
| ignored | well-formed but not an authentication result | CRON, sudo, `session opened`, `Received disconnect`, `Connection closed`, `pam_unix(sshd:auth)` |
| malformed | untrusted or unsupported | no valid header, unknown month, impossible date, invalid IP/port, truncated `Failed …`/`Accepted …` line |

## 2. Parsed authentication record (`AuthEvent`, events CSV)

| Field | Type | Description | Unknown value |
|---|---|---|---|
| line_number | int | 1-based line in the original file | always present |
| timestamp | datetime | event time (year assumption for syslog, UTC for ISO with offset) | always present |
| hostname | str | host field of the header | always present |
| process | str | `sshd`, `sshd-session` … | always present |
| pid | int | process id | empty |
| event_type | str | failed_auth / accepted_auth / invalid_user | always present |
| result | str | Success / Failure | always present |
| username | str | username as logged | empty string (shown as "(empty username)") |
| source_ip | str | canonical IPv4/IPv6 (IPv4-mapped IPv6 → IPv4) | always present (else malformed) |
| port | int | source port | empty |
| method | str | password, publickey, keyboard-interactive/pam … | `unknown` |
| invalid_user | bool | sshd said the account does not exist | False |
| counts_as_attempt | bool | False for an `Invalid user` notice duplicated by a `Failed … invalid user` line (same IP, user, port) | True |
| repeat_index | int | copy number for `message repeated N times` | 0 |
| raw_line | str | original, unmodified log line (evidence) | always present |

## 3. Alert (alerts CSV)

| Field | Description |
|---|---|
| alert_id | deterministic id `<RULE>-<8 hex>` (SHA-1 of rule, entities and evidence lines) |
| rule_id / alert_type | R1, R2, R4, IN1, IN2 and their names |
| severity / risk_score | Low / Medium / High / Critical and 0–100 |
| source_ips / usernames | entities involved (comma separated) |
| detected_at | time of the event at which the threshold was first met |
| first_seen / last_seen | time span of the evidence |
| related_events | number of evidence events |
| failed_attempts | counted failures in the evidence |
| successful_logins_after | successes from the same source after the failures (correlation window) |
| rules_for_same_source | rule types fired for any shared source IP |
| mitre_attack | ATT&CK technique/detection-strategy context |
| review_status | from SQLite (New if never reviewed) |
| risk_reasons | factor-by-factor explanation of the score |
| explanation | plain-language reason |
| evidence_lines | original line numbers supporting the alert |

## 4. Evaluation labels (`data/evaluation_labels.csv`)

| Column | Description |
|---|---|
| scenario_id | S01–S10 (see the scenario table below) |
| scenario | short description |
| rule_id | R1, R2, R4, IN1, IN2, or ANY (= any alert) |
| source_ip / username | entity the label refers to (empty = any) |
| is_malicious | ground truth used for TP/FP/FN/TN (1 = should be flagged) |
| baseline_expected | what the default configuration is expected to output (1 = alert). Verified by `test_sample_dataset_matches_every_baseline_label` |
| notes | why |

## 5. Synthetic scenarios in `data/sample_auth.log`

All IPs are documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). All names are fictional.
87 lines → 77 authentication events (74 lines + `message repeated` expansion), 7 ignored, 6 malformed.

| ID | Scenario | Source | Expected (baseline) |
|---|---|---|---|
| S01 | Normal successful logins (public key, password, IPv6) | 192.0.2.21, 198.51.100.7, 2001:db8:10::5 | no alert |
| S02 | One mistyped password, then success | 198.51.100.7 (bob) | no alert |
| S03 | 12 failures against root in ~3 min (includes `message repeated 3 times`) | 203.0.113.50 | R1 |
| S04 | Two non-existent users | 198.51.100.23 | R4 |
| S05 | Multi-stage: spray 5 users → 8 failures on deploy → **success** | 203.0.113.77 | R1, R2, R4, IN1 (Critical) |
| S06 | Password spraying: 6 users, 1 attempt each | 192.0.2.10 | IN1, R4 (R1 silent) |
| S07 | 5 IPs × 3 failures against admin in 13 min | 5 IPs incl. IPv6 | IN2 (R1 silent) |
| S08 | dave: 2 failures then success | 192.0.2.40 | no alert |
| S09 | 6 failures on backup, two bursts 90 min apart | 198.51.100.99 | **missed** at baseline (FN); found with a 120-min window |
| S10 | Legitimate admin mistypes 5 times then logs in | 192.0.2.60 | R1 + R2 (**false positives**) |
| S11 | Malformed lines: bad IP, truncated, unknown month, non-syslog, binary-like | – | 6 malformed lines |
