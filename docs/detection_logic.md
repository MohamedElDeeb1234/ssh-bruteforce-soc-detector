# Detection Logic

All thresholds come from `src/config.py` (`DetectionConfig`, `RiskWeights`). Defaults are shown in brackets.
Only **counted failures** are used: an `Invalid user` notice that duplicates a `Failed … invalid user` line
(same IP, username and port) is kept as evidence but not counted twice.

## Shared algorithm: sliding-window episodes (`detector.find_episodes`)

Input: events for one group, sorted by time. For each event *r*, the window is the set of events *l..r*
with `t[r] − t[l] ≤ window`. Two pointers move forward, and a `Counter` tracks distinct values (usernames
or IPs) as events enter and leave the window. Run time is O(n).

- **Condition**: `count ≥ min_count` and (optionally) `distinct ≥ min_distinct`.
- **Episode merging**: windows that satisfy the condition and overlap are merged into one episode. A long
  attack therefore produces one alert, and two bursts further apart than the window produce two alerts.
- **Trigger**: the first event at which the condition held. This becomes `detected_at`.

```
for right, ev in enumerate(events):
    add ev to counter
    while ev.time - events[left].time > window: remove events[left]; left += 1
    if (right-left+1) >= min_count and distinct >= min_distinct:
        if current episode overlaps [left, right]: extend it
        else: close the current episode, open a new one (trigger = right)
```

## Rule 1 – Repeated failed authentication (`detect_repeated_failures`)

- Group: (source IP, username).
- Condition: failures in the window **exceed** `max_failed_attempts` [4], i.e. ≥ 5 within `time_window_minutes` [10].
- Output: one alert per episode, with all failures as evidence. MITRE T1110.001 / DET0551.

## Rule 2 – Successful login after repeated failures (`detect_success_after_failures`)

- Group: (source IP, username), with failures and successes in time order.
- For each success: count the failures since the previous success that fall within
  `correlation_window_minutes` [30] before it. If there are at least `min_failures_before_success` [3], raise an alert.
- Escalation: the scorer gives +`success_after_failures` points [30] and raises the score to at least
  `escalation_floor` [50] (High).
- The explanation states that this calls for investigation and is not proof of compromise.

## Rule 3 – Authentication event grouping (`group_events`)

- Group by (source IP, username). Start a new group when two consecutive events are more than
  `time_window_minutes` apart.
- Each group shows its first/last time, failure and success counts, and a compact sequence (`F F F S`).
  The UI can open any group to show its original lines in time order. No alerts are produced.

## Rule 4 – Invalid user detection

- `find_invalid_user_attempts`: every event where sshd reported a non-existent account (listed on the Log Analysis page).
- `detect_invalid_users`: per source IP, at least `invalid_user_min_attempts` [2] counted invalid-user attempts
  within `invalid_user_window_minutes` [60] → alert. The paired `Invalid user` notices are attached as evidence.

## Innovation 1 – Password spraying (`detect_password_spraying`)

- Group: source IP. Distinct key: username.
- Condition: at least `spray_min_failures` [4] failures **and** at least `spray_min_usernames` [4] distinct usernames
  within `spray_window_minutes` [30].
- Explanation includes the usernames, the attempts per username (a low number means spraying), and how many
  of the usernames do not exist. MITRE T1110.003 / DET0463 (analytic AN1277 concept: maximum targeted
  accounts per source IP).

## Innovation 2 – Distributed brute force (`detect_distributed_bruteforce`)

- Group: username. Distinct key: source IP.
- Condition: at least `distributed_min_failures` [4] failures **and** at least `distributed_min_ips` [3] distinct
  IPs within `distributed_window_minutes` [30].
- Displays the targeted username, number of distinct IPs, total failures, first/last time, failures per IP and
  the original lines. Labelled "possible distributed attack pattern". MITRE T1110 / DET0551 (failures against
  an account "from one or more remote IPs").

## Innovation 3 – Explainable risk scoring (`risk_scoring.score_alert`)

| Factor | Points (defaults) |
|---|---|
| Failed attempts | 20 × min(failures, 15) / 15 |
| Attempt frequency | 10 × min(failures per minute, 3) / 3; duration = max(last − first, 1 min) |
| Distinct usernames | 15 × min(users − 1, 4) / 4 |
| Distinct source IPs | 15 × min(ips − 1, 4) / 4 |
| Success after failures | 30 if a success from the alert's IP(s) occurred between the first failure and last failure + correlation window (R1/R2/IN2: same username; R4/IN1: any username) |
| Rules triggered | 10 × min(rule types − 1, 3) / 3, where rule types = distinct rules among alerts sharing a source IP |
| Escalation floor | if success-after-failures applies and the sum is < 50, add the difference (shown as its own factor) |

Score = round(clamp(sum, 0, 100)). Severity: Low < 25 ≤ Medium < 50 ≤ High < 75 ≤ Critical.
The score is deterministic and reproducible. It is a **risk indicator, not a probability of compromise**.

Worked example (sample data, alert IN1 from 203.0.113.77, score 81 Critical):

| Factor | Value | Points |
|---|---|---|
| Failed attempts | 12 | 16.0 |
| Frequency | 3.17/min (capped at 3) | 10.0 |
| Distinct usernames | 5 | 15.0 |
| Distinct IPs | 1 | 0.0 |
| Success after failures | Accepted password for deploy at 09:04:30 | 30.0 |
| Rules triggered | R1, R2, R4, IN1 | 10.0 |
| **Total** | | **81** |

## Innovation 4 – Detection Lab (`analysis.compare_results`, `analysis.evaluate`)

- The **baseline** is `DetectionConfig()`. The **adjusted** config comes from the sliders (or a preset).
- **Loaded log comparison**: alerts are matched between configurations by entity key (R1/R2: IP|user;
  R4/IN1: IP; IN2: user). Each key is marked New, Removed, Escalated, De-escalated, Score changed or Unchanged.
- **Controlled evaluation**: both configs run on `data/sample_auth.log` and are compared with
  `data/evaluation_labels.csv`. TP = malicious & detected, FP = benign & detected, FN = malicious & missed,
  TN = benign & silent. Reported: precision, recall, F1, false-positive rate, and alerts that match no label.
- These metrics describe controlled synthetic scenarios only. Real logs have no ground truth.

## References

- MITRE ATT&CK T1110 Brute Force – https://attack.mitre.org/techniques/T1110/
- MITRE ATT&CK DET0551 Password Guessing via Multi-Source Authentication Failure Correlation – https://attack.mitre.org/detectionstrategies/DET0551/
- MITRE ATT&CK DET0463 Brute Force Authentication Failures with Multi-Platform Log Correlation – https://attack.mitre.org/detectionstrategies/DET0463/
