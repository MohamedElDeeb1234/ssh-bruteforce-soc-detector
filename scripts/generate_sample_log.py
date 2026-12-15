"""Generate data/sample_auth.log - the labelled synthetic SSH dataset.

Run:  python scripts/generate_sample_log.py

The output is deterministic (no randomness) so that evaluation_labels.csv and
the automated tests always describe exactly the same file. All addresses are
documentation-only ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24 and RFC 3849: 2001:db8::/32). All names are fictional.

Scenario map (see data/evaluation_labels.csv):
  S01 normal successful logins          S06 password spraying
  S02 occasional failed password        S07 distributed brute force on 'admin'
  S03 repeated failures (brute force)   S08 normal activity that must not alert
  S04 invalid-username attempts         S09 low-and-slow failures outside window
  S05 multi-stage attack + success      S10 benign admin lock-out (false positive)
  S11 malformed / unsupported lines     (plus ignored non-auth noise)
"""

from __future__ import annotations

from pathlib import Path

HOST = "srv-lab01"
OUT = Path(__file__).resolve().parent.parent / "data" / "sample_auth.log"

lines: list[str] = []
_pid = [4000]
_port = [40000]


def pid() -> int:
    _pid[0] += 7
    return _pid[0]


def port() -> int:
    _port[0] += 13
    return _port[0]


def sshd(day: int, time: str, msg: str, p: int | None = None) -> None:
    lines.append(f"Mar {day:2d} {time} {HOST} sshd[{p or pid()}]: {msg}")


def other(day: int, time: str, proc: str, msg: str) -> None:
    lines.append(f"Mar {day:2d} {time} {HOST} {proc}: {msg}")


def failed(day, time, user, ip, method="password", invalid=False, prt=None):
    who = f"invalid user {user}" if invalid else user
    sshd(day, time, f"Failed {method} for {who} from {ip} port {prt or port()} ssh2")


def invalid_pair(day, time, user, ip):
    """OpenSSH writes two lines for one attempt on a non-existent user."""
    p, prt = pid(), port()
    sshd(day, time, f"Invalid user {user} from {ip} port {prt}", p)
    sshd(day, time, f"Failed password for invalid user {user} from {ip} port {prt} ssh2", p)


def accepted(day, time, user, ip, method="password"):
    tail = ": ED25519 SHA256:Xk3exampleFingerprintOnlyForTesting0000000" if method == "publickey" else ""
    sshd(day, time, f"Accepted {method} for {user} from {ip} port {port()} ssh2{tail}")


# ---- S01 normal logins ------------------------------------------------------
other(10, "07:55:01", "CRON[3101]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
accepted(10, "07:58:12", "alice", "192.0.2.21", "publickey")
other(10, "07:58:12", "sshd[4100]", "pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)")
accepted(10, "08:05:40", "bob", "198.51.100.7")
accepted(10, "08:11:02", "carol", "2001:db8:10::5")

# ---- S02 occasional failed password (typo) ---------------------------------
failed(10, "08:15:20", "bob", "198.51.100.7")
accepted(10, "08:15:31", "bob", "198.51.100.7")

# ---- S05 multi-stage attack: spray -> focused guessing -> success -----------
ip5 = "203.0.113.77"
failed(10, "09:00:05", "root", ip5)
failed(10, "09:00:21", "admin", ip5)
invalid_pair(10, "09:00:40", "oracle", ip5)
invalid_pair(10, "09:01:02", "postgres", ip5)
failed(10, "09:01:30", "deploy", ip5)
for t in ("09:02:00", "09:02:15", "09:02:31"):
    failed(10, t, "deploy", ip5)
sshd(10, "09:02:48", f"message repeated 2 times: [ Failed password for deploy from {ip5} port {port()} ssh2]")
for t in ("09:03:30", "09:03:52"):
    failed(10, t, "deploy", ip5)
accepted(10, "09:04:30", "deploy", ip5)
sshd(10, "09:04:30", "pam_unix(sshd:session): session opened for user deploy(uid=1005) by (uid=0)")

# ---- S03 repeated failures against root (brute force) ----------------------
ip3 = "203.0.113.50"
for t in ("10:20:01", "10:20:14", "10:20:30", "10:20:47", "10:21:05", "10:21:22", "10:21:40", "10:22:03", "10:22:30"):
    failed(10, t, "root", ip3)
sshd(10, "10:23:10", f"message repeated 3 times: [ Failed password for root from {ip3} port {port()} ssh2]")
sshd(10, "10:23:30", f"Disconnecting authenticating user root {ip3} port {port()}: Too many authentication failures [preauth]")

# ---- S04 invalid usernames --------------------------------------------------
invalid_pair(10, "11:30:12", "test", "198.51.100.23")
invalid_pair(10, "11:34:40", "ftpuser", "198.51.100.23")
sshd(10, "11:34:41", "Connection closed by invalid user ftpuser 198.51.100.23 port 41999 [preauth]")

# ---- S06 password spraying from 192.0.2.10 ----------------------------------
ip6 = "192.0.2.10"
failed(10, "13:00:02", "admin", ip6)
failed(10, "13:00:40", "root", ip6)
invalid_pair(10, "13:01:15", "guest", ip6)
invalid_pair(10, "13:01:50", "student", ip6)
failed(10, "13:02:30", "developer", ip6)
invalid_pair(10, "13:03:05", "test", ip6)

# ---- S07 distributed brute force against 'admin' ----------------------------
dist_ips = ["198.51.100.15", "203.0.113.20", "192.0.2.30", "2001:db8:bad::20", "198.51.100.61"]
minute = 0
for rnd in range(3):
    for i, ip in enumerate(dist_ips):
        failed(10, f"14:{minute:02d}:{(i * 11) % 60:02d}", "admin", ip)
    minute += 6

# ---- S08 normal activity that must not alert --------------------------------
failed(10, "15:10:05", "dave", "192.0.2.40")
failed(10, "15:10:20", "dave", "192.0.2.40")
accepted(10, "15:10:41", "dave", "192.0.2.40")
accepted(10, "15:30:00", "alice", "192.0.2.21", "publickey")
other(10, "15:45:00", "sudo", "    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")

# ---- S09 low-and-slow failures outside the 10-minute window -----------------
for t in ("16:00:00", "16:02:00", "16:04:00", "17:30:00", "17:32:00", "17:34:00"):
    failed(10, t, "backup", "198.51.100.99")

# ---- S10 benign admin lock-out (expected false positive) --------------------
for t in ("18:00:05", "18:00:30", "18:00:58", "18:01:25", "18:01:50"):
    failed(10, t, "erin", "192.0.2.60")
accepted(10, "18:03:02", "erin", "192.0.2.60")

# ---- S11 malformed / unsupported lines --------------------------------------
lines.append("Mar 10 19:00:00 srv-lab01 sshd[5000]: Failed password for root from 999.10.10.10 port 22 ssh2")
lines.append("Mar 10 19:00:05 srv-lab01 sshd[5001]: Failed password for admin from 192.0.2.")
lines.append("Foo 32 25:61:00 srv-lab01 sshd[5002]: Accepted password for bob from 198.51.100.7 port 50000 ssh2")
lines.append("this line is not a syslog record at all")
lines.append("Mar 10 19:00:20 srv-lab01 sshd[5003]: Accepted password for")
lines.append("<<binary garbage ¿¿¿>>")

# ---- next-day activity (ignored noise + one normal login) -------------------
sshd(11, "00:05:10", "Received disconnect from 198.51.100.7 port 51200:11: disconnected by user")
accepted(11, "00:06:00", "carol", "2001:db8:10::5")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {len(lines)} lines to {OUT}")
