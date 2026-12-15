# SSH Brute-Force Investigation Summary

- Generated: 2026-12-15 20:59:53 (offline, local analysis)
- Source: sample_auth.log (built-in synthetic dataset)
- Lines read: 87 | Authentication events: 77 | Ignored lines: 7 | Malformed lines: 6

> Alerts and risk scores are deterministic indicators that need analyst review. They do not prove that any account was compromised.

## Key figures

| Metric | Value |
|---|---|
| Authentication events | 77 |
| Successful logins | 9 |
| Failed logins (counted attempts) | 61 |
| Suspicious source IPs | 10 |
| Alerts | 11 (Critical 1, High 5, Medium 3, Low 2) |

## Parsing assumptions

- Syslog timestamps contain no year; year 2026 was assumed (change it in the Log Analysis page if the log is from another year).
- Times are used exactly as written (host local time); ISO timestamps with an offset were converted to UTC.
- 'Invalid user' notices that share IP, username and port with a 'Failed ... for invalid user' line were kept as evidence but not counted twice as attempts.
- 'message repeated N times' lines were expanded into N events with the timestamp of that line.

## Alerts

### IN1-C37B52EC - Possible Password Spraying (Critical, 81/100)

- Review status: New
- Source IP(s): 203.0.113.77
- Username(s): admin, deploy, oracle, postgres, root
- Activity: 2026-03-10 09:00:05 to 2026-03-10 09:03:52; detected at 2026-03-10 09:01:02
- Related events: 12; MITRE ATT&CK: T1110.003 Password Spraying (DET0463)

203.0.113.77 failed to authenticate against 5 different usernames (admin, deploy, oracle, postgres, root) with 12 failures between 2026-03-10 09:00:05 and 2026-03-10 09:03:52. One window contained 5 distinct usernames (threshold 4) within 30 minutes. At most 8 attempt(s) per username suggests a password-spraying pattern that avoids per-account thresholds. 2 of the usernames do not exist on the server.

Risk factors:
- Failed attempts (+16.0): 12 failed attempt(s) (full weight at 15)
- Attempt frequency (+10.0): 3.17 failures/minute over 3.8 min (full weight at 3/min)
- Distinct usernames (+15.0): 5 username(s) targeted (full weight at 5)
- Success after failures (+30.0): 1 successful login(s) followed the failures (first: deploy at 09:04:30)
- Rules triggered (+10.0): 4 rule type(s) fired for the same source: IN1, R1, R2, R4

Evidence (original log lines):

```
    8: Mar 10 09:00:05 srv-lab01 sshd[4042]: Failed password for root from 203.0.113.77 port 40078 ssh2
    9: Mar 10 09:00:21 srv-lab01 sshd[4049]: Failed password for admin from 203.0.113.77 port 40091 ssh2
   11: Mar 10 09:00:40 srv-lab01 sshd[4056]: Failed password for invalid user oracle from 203.0.113.77 port 40104 ssh2
   13: Mar 10 09:01:02 srv-lab01 sshd[4063]: Failed password for invalid user postgres from 203.0.113.77 port 40117 ssh2
   14: Mar 10 09:01:30 srv-lab01 sshd[4070]: Failed password for deploy from 203.0.113.77 port 40130 ssh2
   15: Mar 10 09:02:00 srv-lab01 sshd[4077]: Failed password for deploy from 203.0.113.77 port 40143 ssh2
   16: Mar 10 09:02:15 srv-lab01 sshd[4084]: Failed password for deploy from 203.0.113.77 port 40156 ssh2
   17: Mar 10 09:02:31 srv-lab01 sshd[4091]: Failed password for deploy from 203.0.113.77 port 40169 ssh2
   18: Mar 10 09:02:48 srv-lab01 sshd[4098]: message repeated 2 times: [ Failed password for deploy from 203.0.113.77 port 40182 ssh2]
   18: Mar 10 09:02:48 srv-lab01 sshd[4098]: message repeated 2 times: [ Failed password for deploy from 203.0.113.77 port 40182 ssh2]
   19: Mar 10 09:03:30 srv-lab01 sshd[4105]: Failed password for deploy from 203.0.113.77 port 40195 ssh2
   20: Mar 10 09:03:52 srv-lab01 sshd[4112]: Failed password for deploy from 203.0.113.77 port 40208 ssh2
   21: Mar 10 09:04:30 srv-lab01 sshd[4119]: Accepted password for deploy from 203.0.113.77 port 40221 ssh2   <- related success
```

### R1-98914EF6 - Repeated Failed Authentication (High, 61/100)

- Review status: New
- Source IP(s): 203.0.113.77
- Username(s): deploy
- Activity: 2026-03-10 09:01:30 to 2026-03-10 09:03:52; detected at 2026-03-10 09:02:48
- Related events: 8; MITRE ATT&CK: T1110.001 Password Guessing (DET0551)

8 failed authentication attempts from 203.0.113.77 against 'deploy' between 2026-03-10 09:01:30 and 2026-03-10 09:03:52. Up to 8 failures fell inside one 10-minute window, exceeding the tolerated maximum of 4.

Risk factors:
- Failed attempts (+10.7): 8 failed attempt(s) (full weight at 15)
- Attempt frequency (+10.0): 3.38 failures/minute over 2.4 min (full weight at 3/min)
- Success after failures (+30.0): 1 successful login(s) followed the failures (first: deploy at 09:04:30)
- Rules triggered (+10.0): 4 rule type(s) fired for the same source: IN1, R1, R2, R4

Evidence (original log lines):

```
   14: Mar 10 09:01:30 srv-lab01 sshd[4070]: Failed password for deploy from 203.0.113.77 port 40130 ssh2
   15: Mar 10 09:02:00 srv-lab01 sshd[4077]: Failed password for deploy from 203.0.113.77 port 40143 ssh2
   16: Mar 10 09:02:15 srv-lab01 sshd[4084]: Failed password for deploy from 203.0.113.77 port 40156 ssh2
   17: Mar 10 09:02:31 srv-lab01 sshd[4091]: Failed password for deploy from 203.0.113.77 port 40169 ssh2
   18: Mar 10 09:02:48 srv-lab01 sshd[4098]: message repeated 2 times: [ Failed password for deploy from 203.0.113.77 port 40182 ssh2]
   18: Mar 10 09:02:48 srv-lab01 sshd[4098]: message repeated 2 times: [ Failed password for deploy from 203.0.113.77 port 40182 ssh2]
   19: Mar 10 09:03:30 srv-lab01 sshd[4105]: Failed password for deploy from 203.0.113.77 port 40195 ssh2
   20: Mar 10 09:03:52 srv-lab01 sshd[4112]: Failed password for deploy from 203.0.113.77 port 40208 ssh2
   21: Mar 10 09:04:30 srv-lab01 sshd[4119]: Accepted password for deploy from 203.0.113.77 port 40221 ssh2   <- related success
```

### R2-9599B048 - Successful Login After Repeated Failures (High, 60/100)

- Review status: New
- Source IP(s): 203.0.113.77
- Username(s): deploy
- Activity: 2026-03-10 09:01:30 to 2026-03-10 09:04:30; detected at 2026-03-10 09:04:30
- Related events: 9; MITRE ATT&CK: T1110 Brute Force (DET0463) -> possible T1078 Valid Accounts

Successful password login for 'deploy' from 203.0.113.77 at 2026-03-10 09:04:30 followed 8 failed attempts within 30 minutes. Escalated: the account may have been accessed with a guessed password. This is a reason to investigate, not proof of compromise.

Risk factors:
- Failed attempts (+10.7): 8 failed attempt(s) (full weight at 15)
- Attempt frequency (+8.9): 2.67 failures/minute over 3.0 min (full weight at 3/min)
- Success after failures (+30.0): 1 successful login(s) followed the failures (first: deploy at 09:04:30)
- Rules triggered (+10.0): 4 rule type(s) fired for the same source: IN1, R1, R2, R4

Evidence (original log lines):

```
   14: Mar 10 09:01:30 srv-lab01 sshd[4070]: Failed password for deploy from 203.0.113.77 port 40130 ssh2
   15: Mar 10 09:02:00 srv-lab01 sshd[4077]: Failed password for deploy from 203.0.113.77 port 40143 ssh2
   16: Mar 10 09:02:15 srv-lab01 sshd[4084]: Failed password for deploy from 203.0.113.77 port 40156 ssh2
   17: Mar 10 09:02:31 srv-lab01 sshd[4091]: Failed password for deploy from 203.0.113.77 port 40169 ssh2
   18: Mar 10 09:02:48 srv-lab01 sshd[4098]: message repeated 2 times: [ Failed password for deploy from 203.0.113.77 port 40182 ssh2]
   18: Mar 10 09:02:48 srv-lab01 sshd[4098]: message repeated 2 times: [ Failed password for deploy from 203.0.113.77 port 40182 ssh2]
   19: Mar 10 09:03:30 srv-lab01 sshd[4105]: Failed password for deploy from 203.0.113.77 port 40195 ssh2
   20: Mar 10 09:03:52 srv-lab01 sshd[4112]: Failed password for deploy from 203.0.113.77 port 40208 ssh2
   21: Mar 10 09:04:30 srv-lab01 sshd[4119]: Accepted password for deploy from 203.0.113.77 port 40221 ssh2
```

### R4-2617EA0D - Invalid Username Attempts (High, 53/100)

- Review status: New
- Source IP(s): 203.0.113.77
- Username(s): oracle, postgres
- Activity: 2026-03-10 09:00:40 to 2026-03-10 09:01:02; detected at 2026-03-10 09:01:02
- Related events: 4; MITRE ATT&CK: T1110 Brute Force (DET0463) - attempts against non-existent accounts

203.0.113.77 made 2 attempt(s) against 2 username(s) that do not exist on the server (oracle, postgres) within 60 minutes. Guessing non-existent accounts is typical of automated username enumeration or dictionary attacks.

Risk factors:
- Failed attempts (+2.7): 2 failed attempt(s) (full weight at 15)
- Attempt frequency (+6.7): 2.00 failures/minute over 1.0 min (full weight at 3/min)
- Distinct usernames (+3.8): 2 username(s) targeted (full weight at 5)
- Success after failures (+30.0): 1 successful login(s) followed the failures (first: deploy at 09:04:30)
- Rules triggered (+10.0): 4 rule type(s) fired for the same source: IN1, R1, R2, R4

Evidence (original log lines):

```
   10: Mar 10 09:00:40 srv-lab01 sshd[4056]: Invalid user oracle from 203.0.113.77 port 40104
   11: Mar 10 09:00:40 srv-lab01 sshd[4056]: Failed password for invalid user oracle from 203.0.113.77 port 40104 ssh2
   12: Mar 10 09:01:02 srv-lab01 sshd[4063]: Invalid user postgres from 203.0.113.77 port 40117
   13: Mar 10 09:01:02 srv-lab01 sshd[4063]: Failed password for invalid user postgres from 203.0.113.77 port 40117 ssh2
   21: Mar 10 09:04:30 srv-lab01 sshd[4119]: Accepted password for deploy from 203.0.113.77 port 40221 ssh2   <- related success
```

### R1-AF3A90A3 - Repeated Failed Authentication (High, 50/100)

- Review status: New
- Source IP(s): 192.0.2.60
- Username(s): erin
- Activity: 2026-03-10 18:00:05 to 2026-03-10 18:01:50; detected at 2026-03-10 18:01:50
- Related events: 5; MITRE ATT&CK: T1110.001 Password Guessing (DET0551)

5 failed authentication attempts from 192.0.2.60 against 'erin' between 2026-03-10 18:00:05 and 2026-03-10 18:01:50. Up to 5 failures fell inside one 10-minute window, exceeding the tolerated maximum of 4.

Risk factors:
- Failed attempts (+6.7): 5 failed attempt(s) (full weight at 15)
- Attempt frequency (+9.5): 2.86 failures/minute over 1.8 min (full weight at 3/min)
- Success after failures (+30.0): 1 successful login(s) followed the failures (first: erin at 18:03:02)
- Rules triggered (+3.3): 2 rule type(s) fired for the same source: R1, R2
- Escalation floor (+0.5): Success after failures raises the score to at least 50

Evidence (original log lines):

```
   74: Mar 10 18:00:05 srv-lab01 sshd[4448]: Failed password for erin from 192.0.2.60 port 40806 ssh2
   75: Mar 10 18:00:30 srv-lab01 sshd[4455]: Failed password for erin from 192.0.2.60 port 40819 ssh2
   76: Mar 10 18:00:58 srv-lab01 sshd[4462]: Failed password for erin from 192.0.2.60 port 40832 ssh2
   77: Mar 10 18:01:25 srv-lab01 sshd[4469]: Failed password for erin from 192.0.2.60 port 40845 ssh2
   78: Mar 10 18:01:50 srv-lab01 sshd[4476]: Failed password for erin from 192.0.2.60 port 40858 ssh2
   79: Mar 10 18:03:02 srv-lab01 sshd[4483]: Accepted password for erin from 192.0.2.60 port 40871 ssh2   <- related success
```

### R2-F26A5AFF - Successful Login After Repeated Failures (High, 50/100)

- Review status: New
- Source IP(s): 192.0.2.60
- Username(s): erin
- Activity: 2026-03-10 18:00:05 to 2026-03-10 18:03:02; detected at 2026-03-10 18:03:02
- Related events: 6; MITRE ATT&CK: T1110 Brute Force (DET0463) -> possible T1078 Valid Accounts

Successful password login for 'erin' from 192.0.2.60 at 2026-03-10 18:03:02 followed 5 failed attempts within 30 minutes. Escalated: the account may have been accessed with a guessed password. This is a reason to investigate, not proof of compromise.

Risk factors:
- Failed attempts (+6.7): 5 failed attempt(s) (full weight at 15)
- Attempt frequency (+5.6): 1.69 failures/minute over 3.0 min (full weight at 3/min)
- Success after failures (+30.0): 1 successful login(s) followed the failures (first: erin at 18:03:02)
- Rules triggered (+3.3): 2 rule type(s) fired for the same source: R1, R2
- Escalation floor (+4.4): Success after failures raises the score to at least 50

Evidence (original log lines):

```
   74: Mar 10 18:00:05 srv-lab01 sshd[4448]: Failed password for erin from 192.0.2.60 port 40806 ssh2
   75: Mar 10 18:00:30 srv-lab01 sshd[4455]: Failed password for erin from 192.0.2.60 port 40819 ssh2
   76: Mar 10 18:00:58 srv-lab01 sshd[4462]: Failed password for erin from 192.0.2.60 port 40832 ssh2
   77: Mar 10 18:01:25 srv-lab01 sshd[4469]: Failed password for erin from 192.0.2.60 port 40845 ssh2
   78: Mar 10 18:01:50 srv-lab01 sshd[4476]: Failed password for erin from 192.0.2.60 port 40858 ssh2
   79: Mar 10 18:03:02 srv-lab01 sshd[4483]: Accepted password for erin from 192.0.2.60 port 40871 ssh2
```

### IN2-F520E727 - Possible Distributed Brute Force (Medium, 39/100)

- Review status: New
- Source IP(s): 192.0.2.30, 198.51.100.15, 198.51.100.61, 2001:db8:bad::20, 203.0.113.20
- Username(s): admin
- Activity: 2026-03-10 14:00:00 to 2026-03-10 14:12:44; detected at 2026-03-10 14:00:33
- Related events: 15; MITRE ATT&CK: T1110 Brute Force (DET0463) - multi-source correlation

Username 'admin' received 15 failed attempts from 5 distinct source IPs (192.0.2.30, 198.51.100.15, 198.51.100.61, 2001:db8:bad::20, 203.0.113.20) between 2026-03-10 14:00:00 and 2026-03-10 14:12:44 (12.7 minutes). Each IP made at most 3 attempt(s), so per-IP rules may not fire. This is a possible distributed attack pattern, not proof of compromise.

Risk factors:
- Failed attempts (+20.0): 15 failed attempt(s) (full weight at 15)
- Attempt frequency (+3.9): 1.18 failures/minute over 12.7 min (full weight at 3/min)
- Distinct source IPs (+15.0): 5 source IP(s) involved (full weight at 5)

Evidence (original log lines):

```
   48: Mar 10 14:00:00 srv-lab01 sshd[4273]: Failed password for admin from 198.51.100.15 port 40481 ssh2
   49: Mar 10 14:00:11 srv-lab01 sshd[4280]: Failed password for admin from 203.0.113.20 port 40494 ssh2
   50: Mar 10 14:00:22 srv-lab01 sshd[4287]: Failed password for admin from 192.0.2.30 port 40507 ssh2
   51: Mar 10 14:00:33 srv-lab01 sshd[4294]: Failed password for admin from 2001:db8:bad::20 port 40520 ssh2
   52: Mar 10 14:00:44 srv-lab01 sshd[4301]: Failed password for admin from 198.51.100.61 port 40533 ssh2
   53: Mar 10 14:06:00 srv-lab01 sshd[4308]: Failed password for admin from 198.51.100.15 port 40546 ssh2
   54: Mar 10 14:06:11 srv-lab01 sshd[4315]: Failed password for admin from 203.0.113.20 port 40559 ssh2
   55: Mar 10 14:06:22 srv-lab01 sshd[4322]: Failed password for admin from 192.0.2.30 port 40572 ssh2
   56: Mar 10 14:06:33 srv-lab01 sshd[4329]: Failed password for admin from 2001:db8:bad::20 port 40585 ssh2
   57: Mar 10 14:06:44 srv-lab01 sshd[4336]: Failed password for admin from 198.51.100.61 port 40598 ssh2
   58: Mar 10 14:12:00 srv-lab01 sshd[4343]: Failed password for admin from 198.51.100.15 port 40611 ssh2
   59: Mar 10 14:12:11 srv-lab01 sshd[4350]: Failed password for admin from 203.0.113.20 port 40624 ssh2
   60: Mar 10 14:12:22 srv-lab01 sshd[4357]: Failed password for admin from 192.0.2.30 port 40637 ssh2
   61: Mar 10 14:12:33 srv-lab01 sshd[4364]: Failed password for admin from 2001:db8:bad::20 port 40650 ssh2
   62: Mar 10 14:12:44 srv-lab01 sshd[4371]: Failed password for admin from 198.51.100.61 port 40663 ssh2
```

### IN1-16C88350 - Possible Password Spraying (Medium, 33/100)

- Review status: New
- Source IP(s): 192.0.2.10
- Username(s): admin, developer, guest, root, student, test
- Activity: 2026-03-10 13:00:02 to 2026-03-10 13:03:05; detected at 2026-03-10 13:01:50
- Related events: 6; MITRE ATT&CK: T1110.003 Password Spraying (DET0463)

192.0.2.10 failed to authenticate against 6 different usernames (admin, developer, guest, root, student, test) with 6 failures between 2026-03-10 13:00:02 and 2026-03-10 13:03:05. One window contained 6 distinct usernames (threshold 4) within 30 minutes. At most 1 attempt(s) per username suggests a password-spraying pattern that avoids per-account thresholds. 3 of the usernames do not exist on the server.

Risk factors:
- Failed attempts (+8.0): 6 failed attempt(s) (full weight at 15)
- Attempt frequency (+6.6): 1.97 failures/minute over 3.0 min (full weight at 3/min)
- Distinct usernames (+15.0): 6 username(s) targeted (full weight at 5)
- Rules triggered (+3.3): 2 rule type(s) fired for the same source: IN1, R4

Evidence (original log lines):

```
   39: Mar 10 13:00:02 srv-lab01 sshd[4231]: Failed password for admin from 192.0.2.10 port 40403 ssh2
   40: Mar 10 13:00:40 srv-lab01 sshd[4238]: Failed password for root from 192.0.2.10 port 40416 ssh2
   42: Mar 10 13:01:15 srv-lab01 sshd[4245]: Failed password for invalid user guest from 192.0.2.10 port 40429 ssh2
   44: Mar 10 13:01:50 srv-lab01 sshd[4252]: Failed password for invalid user student from 192.0.2.10 port 40442 ssh2
   45: Mar 10 13:02:30 srv-lab01 sshd[4259]: Failed password for developer from 192.0.2.10 port 40455 ssh2
   47: Mar 10 13:03:05 srv-lab01 sshd[4266]: Failed password for invalid user test from 192.0.2.10 port 40468 ssh2
```

### R1-FAA05C72 - Repeated Failed Authentication (Medium, 26/100)

- Review status: New
- Source IP(s): 203.0.113.50
- Username(s): root
- Activity: 2026-03-10 10:20:01 to 2026-03-10 10:23:10; detected at 2026-03-10 10:21:05
- Related events: 12; MITRE ATT&CK: T1110.001 Password Guessing (DET0551)

12 failed authentication attempts from 203.0.113.50 against 'root' between 2026-03-10 10:20:01 and 2026-03-10 10:23:10. Up to 12 failures fell inside one 10-minute window, exceeding the tolerated maximum of 4.

Risk factors:
- Failed attempts (+16.0): 12 failed attempt(s) (full weight at 15)
- Attempt frequency (+10.0): 3.81 failures/minute over 3.1 min (full weight at 3/min)

Evidence (original log lines):

```
   23: Mar 10 10:20:01 srv-lab01 sshd[4133]: Failed password for root from 203.0.113.50 port 40234 ssh2
   24: Mar 10 10:20:14 srv-lab01 sshd[4140]: Failed password for root from 203.0.113.50 port 40247 ssh2
   25: Mar 10 10:20:30 srv-lab01 sshd[4147]: Failed password for root from 203.0.113.50 port 40260 ssh2
   26: Mar 10 10:20:47 srv-lab01 sshd[4154]: Failed password for root from 203.0.113.50 port 40273 ssh2
   27: Mar 10 10:21:05 srv-lab01 sshd[4161]: Failed password for root from 203.0.113.50 port 40286 ssh2
   28: Mar 10 10:21:22 srv-lab01 sshd[4168]: Failed password for root from 203.0.113.50 port 40299 ssh2
   29: Mar 10 10:21:40 srv-lab01 sshd[4175]: Failed password for root from 203.0.113.50 port 40312 ssh2
   30: Mar 10 10:22:03 srv-lab01 sshd[4182]: Failed password for root from 203.0.113.50 port 40325 ssh2
   31: Mar 10 10:22:30 srv-lab01 sshd[4189]: Failed password for root from 203.0.113.50 port 40338 ssh2
   32: Mar 10 10:23:10 srv-lab01 sshd[4196]: message repeated 3 times: [ Failed password for root from 203.0.113.50 port 40351 ssh2]
   32: Mar 10 10:23:10 srv-lab01 sshd[4196]: message repeated 3 times: [ Failed password for root from 203.0.113.50 port 40351 ssh2]
   32: Mar 10 10:23:10 srv-lab01 sshd[4196]: message repeated 3 times: [ Failed password for root from 203.0.113.50 port 40351 ssh2]
```

### R4-C6B70719 - Invalid Username Attempts (Low, 20/100)

- Review status: New
- Source IP(s): 192.0.2.10
- Username(s): guest, student, test
- Activity: 2026-03-10 13:01:15 to 2026-03-10 13:03:05; detected at 2026-03-10 13:01:50
- Related events: 6; MITRE ATT&CK: T1110 Brute Force (DET0463) - attempts against non-existent accounts

192.0.2.10 made 3 attempt(s) against 3 username(s) that do not exist on the server (guest, student, test) within 60 minutes. Guessing non-existent accounts is typical of automated username enumeration or dictionary attacks.

Risk factors:
- Failed attempts (+4.0): 3 failed attempt(s) (full weight at 15)
- Attempt frequency (+5.5): 1.64 failures/minute over 1.8 min (full weight at 3/min)
- Distinct usernames (+7.5): 3 username(s) targeted (full weight at 5)
- Rules triggered (+3.3): 2 rule type(s) fired for the same source: IN1, R4

Evidence (original log lines):

```
   41: Mar 10 13:01:15 srv-lab01 sshd[4245]: Invalid user guest from 192.0.2.10 port 40429
   42: Mar 10 13:01:15 srv-lab01 sshd[4245]: Failed password for invalid user guest from 192.0.2.10 port 40429 ssh2
   43: Mar 10 13:01:50 srv-lab01 sshd[4252]: Invalid user student from 192.0.2.10 port 40442
   44: Mar 10 13:01:50 srv-lab01 sshd[4252]: Failed password for invalid user student from 192.0.2.10 port 40442 ssh2
   46: Mar 10 13:03:05 srv-lab01 sshd[4266]: Invalid user test from 192.0.2.10 port 40468
   47: Mar 10 13:03:05 srv-lab01 sshd[4266]: Failed password for invalid user test from 192.0.2.10 port 40468 ssh2
```

### R4-A1B87F0A - Invalid Username Attempts (Low, 8/100)

- Review status: New
- Source IP(s): 198.51.100.23
- Username(s): ftpuser, test
- Activity: 2026-03-10 11:30:12 to 2026-03-10 11:34:40; detected at 2026-03-10 11:34:40
- Related events: 4; MITRE ATT&CK: T1110 Brute Force (DET0463) - attempts against non-existent accounts

198.51.100.23 made 2 attempt(s) against 2 username(s) that do not exist on the server (ftpuser, test) within 60 minutes. Guessing non-existent accounts is typical of automated username enumeration or dictionary attacks.

Risk factors:
- Failed attempts (+2.7): 2 failed attempt(s) (full weight at 15)
- Attempt frequency (+1.5): 0.45 failures/minute over 4.5 min (full weight at 3/min)
- Distinct usernames (+3.8): 2 username(s) targeted (full weight at 5)

Evidence (original log lines):

```
   34: Mar 10 11:30:12 srv-lab01 sshd[4210]: Invalid user test from 198.51.100.23 port 40377
   35: Mar 10 11:30:12 srv-lab01 sshd[4210]: Failed password for invalid user test from 198.51.100.23 port 40377 ssh2
   36: Mar 10 11:34:40 srv-lab01 sshd[4217]: Invalid user ftpuser from 198.51.100.23 port 40390
   37: Mar 10 11:34:40 srv-lab01 sshd[4217]: Failed password for invalid user ftpuser from 198.51.100.23 port 40390 ssh2
```

## Configuration used

```json
{"correlation_window_minutes": 30, "distributed_min_failures": 4, "distributed_min_ips": 3, "distributed_window_minutes": 30, "invalid_user_min_attempts": 2, "invalid_user_window_minutes": 60, "max_failed_attempts": 4, "min_failures_before_success": 3, "spray_min_failures": 4, "spray_min_usernames": 4, "spray_window_minutes": 30, "time_window_minutes": 10, "weights": {"critical_from": 75, "distinct_ips": 15.0, "distinct_usernames": 15.0, "escalation_floor": 50, "failed_attempts": 20.0, "failed_attempts_cap": 15, "frequency": 10.0, "frequency_cap_per_minute": 3.0, "high_from": 50, "ips_cap": 5, "medium_from": 25, "rules_cap": 4, "rules_triggered": 10.0, "success_after_failures": 30.0, "usernames_cap": 5}}
```
