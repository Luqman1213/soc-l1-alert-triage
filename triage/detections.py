"""Detection rules. Each rule returns Alerts with a MITRE ATT&CK mapping.

Rules mirror the KQL (Microsoft Sentinel) and SPL (Splunk) queries in /detections.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parsers import Event


@dataclass
class Alert:
    rule: str
    title: str
    severity: str           # low | medium | high | critical
    mitre: str              # technique id
    tactic: str
    ts: datetime
    host: str
    user: str = ""
    src_ip: str = ""
    evidence: list[str] = field(default_factory=list)
    suppressed: bool = False
    suppress_reason: str = ""


RULES = {}


def rule(fn):
    RULES[fn.__name__] = fn
    return fn


def _window(events, key, start_ids, window, threshold):
    """Sliding-window count of events grouped by key."""
    buckets = defaultdict(list)
    for e in events:
        if e.event_id in start_ids:
            buckets[key(e)].append(e)
    hits = []
    for k, evs in buckets.items():
        j = 0
        for i in range(len(evs)):
            while evs[i].ts - evs[j].ts > window:
                j += 1
            if i - j + 1 >= threshold:
                end = i + 1           # extend to the whole burst for complete evidence
                while end < len(evs) and evs[end].ts - evs[end - 1].ts <= window:
                    end += 1
                hits.append((k, evs[j:end]))
                break
    return hits


@rule
def brute_force(events, cfg):
    """>= N failed logons from one source to one account, success afterwards raises severity."""
    t = cfg["brute_force"]
    fails = {"4625", "ssh-fail"}
    hits = _window(events, lambda e: (e.src_ip, e.user, e.host), fails,
                   timedelta(minutes=t["window_min"]), t["threshold"])
    out = []
    for (ip, user, host), evs in hits:
        last = evs[-1].ts
        success = next((e for e in events if e.event_id in ("4624", "ssh-ok") and e.src_ip == ip
                        and e.user == user and last <= e.ts <= last + timedelta(minutes=30)), None)
        out.append(Alert(
            "brute_force",
            "Brute force followed by successful logon" if success else "Brute force attempt",
            "high" if success else "medium", "T1110.001", "Credential Access",
            evs[0].ts, host, user, ip,
            [f"{len(evs)} failed logons in {t['window_min']} min"] +
            ([f"successful logon at {success.ts:%H:%M:%S}"] if success else [])))
    return out


@rule
def password_spray(events, cfg):
    """One source failing against many different accounts."""
    t = cfg["password_spray"]
    by_ip = defaultdict(list)
    for e in events:
        if e.event_id in ("4625", "ssh-fail") and e.src_ip:
            by_ip[e.src_ip].append(e)
    out = []
    for ip, evs in by_ip.items():
        for i, first in enumerate(evs):
            users = {e.user for e in evs[i:] if e.ts - first.ts <= timedelta(minutes=t["window_min"])}
            if len(users) >= t["distinct_users"]:
                out.append(Alert("password_spray", "Password spraying from single source", "medium",
                                 "T1110.003", "Credential Access", first.ts, first.host, "", ip,
                                 [f"{len(users)} distinct accounts targeted"]))
                break
    return out


@rule
def audit_log_cleared(events, cfg):
    return [Alert("audit_log_cleared", "Security audit log cleared", "high", "T1070.001",
                  "Defense Evasion", e.ts, e.host, e.user, evidence=["EventID 1102"])
            for e in events if e.event_id == "1102"]


@rule
def admin_group_add(events, cfg):
    privileged = {g.lower() for g in cfg["privileged_groups"]}
    return [Alert("admin_group_add", f"Account added to privileged group {e.extra.get('GroupName')}",
                  "high", "T1098", "Persistence", e.ts, e.host, e.extra.get("MemberName", "").lower(),
                  evidence=[f"EventID {e.event_id}, by {e.user}"])
            for e in events if e.event_id in ("4728", "4732", "4756")
            and e.extra.get("GroupName", "").lower() in privileged]


@rule
def new_account(events, cfg):
    return [Alert("new_account", "New local/domain account created", "low", "T1136", "Persistence",
                  e.ts, e.host, e.user, evidence=[f"EventID {e.event_id}"])
            for e in events if e.event_id in ("4720", "useradd")]


_SUSPICIOUS_CMD = [
    (re.compile(r"powershell.*\s-(e|enc|encodedcommand)\s", re.I), "Encoded PowerShell command", "T1059.001", "high"),
    (re.compile(r"(iex|invoke-expression).*(downloadstring|iwr|invoke-webrequest)", re.I), "PowerShell download cradle", "T1059.001", "high"),
    (re.compile(r"certutil.*-urlcache.*-f", re.I), "Certutil used to download file", "T1105", "medium"),
    (re.compile(r"vssadmin.*delete\s+shadows", re.I), "Shadow copies deleted (ransomware indicator)", "T1490", "critical"),
    (re.compile(r"rundll32.*javascript:", re.I), "Rundll32 script execution", "T1218.011", "high"),
    (re.compile(r"(procdump|comsvcs\.dll.*minidump).*lsass", re.I), "LSASS memory dump", "T1003.001", "critical"),
    (re.compile(r"whoami\s*/all|net\s+group\s+\"?domain admins", re.I), "Discovery commands", "T1087", "low"),
]
_OFFICE = re.compile(r"\\(winword|excel|outlook|powerpnt)\.exe$", re.I)
_SHELLS = re.compile(r"\\(cmd|powershell|wscript|cscript|mshta)\.exe$", re.I)


@rule
def suspicious_process(events, cfg):
    out = []
    for e in events:
        if e.event_id not in ("sysmon-1", "4688", "sudo"):
            continue
        for rx, title, tech, sev in _SUSPICIOUS_CMD:
            if rx.search(e.command_line):
                out.append(Alert("suspicious_process", title, sev, tech, "Execution", e.ts, e.host,
                                 e.user, evidence=[e.command_line[:200]]))
                break
        if _OFFICE.search(e.parent) and _SHELLS.search(e.process):
            out.append(Alert("office_child_shell", "Office application spawned a shell", "high",
                             "T1566.001", "Initial Access", e.ts, e.host, e.user,
                             evidence=[f"{e.parent} -> {e.process}"]))
    return out


@rule
def lateral_movement(events, cfg):
    """Network logons (type 3/10) from one source to many hosts in a short time."""
    t = cfg["lateral_movement"]
    by_src = defaultdict(list)
    for e in events:
        if e.event_id == "4624" and e.extra.get("LogonType") in ("3", "10") and e.src_ip:
            by_src[(e.src_ip, e.user)].append(e)
    out = []
    for (ip, user), evs in by_src.items():
        for i, first in enumerate(evs):
            hosts = {e.host for e in evs[i:] if e.ts - first.ts <= timedelta(minutes=t["window_min"])}
            if len(hosts) >= t["distinct_hosts"]:
                out.append(Alert("lateral_movement", "Logons to many hosts from one source", "high",
                                 "T1021", "Lateral Movement", first.ts, first.host, user, ip,
                                 [f"{len(hosts)} hosts: {', '.join(sorted(hosts))}"]))
                break
    return out


@rule
def offhours_privileged_logon(events, cfg):
    t = cfg["office_hours"]
    admins = {a.lower() for a in cfg["admin_accounts"]}
    return [Alert("offhours_privileged_logon", "Privileged logon outside office hours", "medium",
                  "T1078", "Initial Access", e.ts, e.host, e.user, e.src_ip, [f"logon at {e.ts:%a %H:%M}"])
            for e in events if e.event_id in ("4624", "ssh-ok") and e.user in admins
            and (e.ts.hour < t["start"] or e.ts.hour >= t["end"] or e.ts.weekday() >= 5)]


def run_all(events: list[Event], cfg: dict) -> list[Alert]:
    alerts = []
    for name, fn in RULES.items():
        if cfg.get("disabled_rules") and name in cfg["disabled_rules"]:
            continue
        alerts += fn(events, cfg)
    return sorted(alerts, key=lambda a: a.ts)
