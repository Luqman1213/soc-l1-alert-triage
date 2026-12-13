# SOC L1 Alert Triage Lab

A small Security Operations Center workflow for a **Level 1 analyst**: it reads Windows Security,
Sysmon and Linux auth logs, runs detection rules mapped to **MITRE ATT&CK**, filters known
false positives, prioritises alerts by severity and asset criticality, groups them into incidents
in a ticket system (SQLite) and writes a shift report with escalation decisions.

The same detections are also written as **Microsoft Sentinel (KQL)** and **Splunk (SPL)** queries,
and there are short **L1 playbooks** for the most common alert types.

```
logs (Windows/Sysmon JSON, Linux auth.log)
   -> parse & normalise -> detection rules (MITRE) -> allowlist / enrichment
   -> priority P1–P4 + SLA -> incidents in ticket DB -> shift report / escalation to L2
```

## Quick start

```bash
python samples/generate.py          # one simulated day: normal activity, false positives, two attacks
python -m triage samples/day1       # exit code 1 if a P1 incident exists
pytest -q
```

Output on the sample day:

```
102 events -> 17 alerts (2 suppressed) -> 5 incidents
  P1  INC-20261210-002  ws-023       LSASS memory dump (+4 related alerts)
  P1  INC-20261210-004  srv-web01    Brute force followed by successful logon (+4 related alerts)
  P2  INC-20261210-003  fs01         Logons to many hosts from one source
  P3  INC-20261210-001  srv-linux01  Brute force attempt (+1 related alerts)
  P3  INC-20261210-005  srv-linux01  Privileged logon outside office hours (+1 related alerts)
```

`reports/shift_report.md` contains a timeline per incident (host, user, source IP internal/external,
MITRE technique, evidence) and the next step. `reports/tickets.db` holds incidents, alerts and
suppressed alerts.

## Simulated scenario

| Time | What happens | Expected result |
|---|---|---|
| 02:00 | Backup service account logs on to 3 servers | suppressed (allowlist) |
| 06:00 | Authorised Nessus scan fails logons for 6 users | suppressed (allowlist, change number) |
| 03:10 / 04:02 | SSH brute force and spraying from the internet on `srv-linux01` | P3, no success |
| 09:12 | Phishing: Word -> encoded PowerShell -> certutil download -> `whoami` -> LSASS dump | P1 |
| 09:40 | Stolen account logs on to `fs01`, `dc01`, `srv-web01` | P2, lateral movement |
| 22:31 | RDP brute force from 185.220.101.7, success, new admin account, security log cleared | P1 |
| all day | normal logons, single mistyped passwords | no alert |

## Detection rules

| Rule | Data | MITRE ATT&CK | Severity |
|---|---|---|---|
| Brute force (+ success) | 4625/4624, sshd | T1110.001 | medium / high |
| Password spraying | 4625, sshd | T1110.003 | medium |
| Encoded PowerShell, download cradle | Sysmon 1, 4688 | T1059.001 | high |
| Certutil download | Sysmon 1 | T1105 | medium |
| LSASS memory dump | Sysmon 1 | T1003.001 | critical |
| Shadow copy deletion | Sysmon 1 | T1490 | critical |
| Office spawns shell | Sysmon 1 | T1566.001 | high |
| Lateral movement (logon to many hosts) | 4624 type 3/10 | T1021 | high |
| Account added to privileged group | 4728/4732/4756 | T1098 | high |
| New account | 4720, useradd | T1136 | low |
| Security log cleared | 1102 | T1070.001 | high |
| Privileged logon outside office hours | 4624, sshd | T1078 | medium |

Thresholds, admin accounts, critical assets and the allowlist are in `config/soc.json`.

## Prioritisation

`priority = severity + asset criticality (+1 for external source on credential attacks)`

| Priority | SLA | Action |
|---|---|---|
| P1 | 15 min | escalate to L2, call customer |
| P2 | 60 min | escalate to L2, inform customer |
| P3 | 4 h | L1 investigates, closes or monitors |
| P4 | 24 h | review, tune rule |

## Repository

```
triage/            parser, detection rules, enrichment, priority, ticketing, report, CLI
detections/        sentinel/*.kql and splunk/*.spl versions of the rules
playbooks/         L1 runbooks: brute force, malicious process, privileged change
config/soc.json    thresholds, assets, allowlist
samples/           log generator for a reproducible test day
tests/             pytest (parsers, rules, false positives, end-to-end)
```

Python 3.10+, standard library only. CI runs the tests and the sample triage on every push.
