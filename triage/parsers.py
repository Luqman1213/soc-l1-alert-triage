"""Normalise raw log sources into one event schema.

Supported inputs:
  * Windows Security / Sysmon events as JSON lines (winlogbeat / EVTX export style)
  * Linux auth.log (sshd, sudo, useradd)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass
class Event:
    ts: datetime
    source: str            # windows | sysmon | linux
    event_id: str          # e.g. "4625", "sysmon-1", "ssh-fail"
    host: str
    user: str = ""
    src_ip: str = ""
    process: str = ""
    command_line: str = ""
    parent: str = ""
    extra: dict = field(default_factory=dict)


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)


def parse_windows_json(path: Path) -> list[Event]:
    events = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}:{n}: invalid JSON") from exc
        channel = r.get("Channel", "Security")
        is_sysmon = "Sysmon" in channel
        eid = str(r["EventID"])
        d = r.get("EventData", {})
        events.append(Event(
            ts=_ts(r["TimeCreated"]),
            source="sysmon" if is_sysmon else "windows",
            event_id=f"sysmon-{eid}" if is_sysmon else eid,
            host=r.get("Computer", "").lower(),
            user=(d.get("TargetUserName") or d.get("User") or d.get("SubjectUserName") or "").lower(),
            src_ip=d.get("IpAddress", "") if d.get("IpAddress") not in ("-", None) else "",
            process=d.get("Image") or d.get("NewProcessName") or "",
            command_line=d.get("CommandLine", ""),
            parent=d.get("ParentImage") or d.get("ParentProcessName") or "",
            extra={k: v for k, v in d.items()
                   if k in ("LogonType", "TargetDomainName", "MemberName", "GroupName",
                            "TargetSid", "DestinationIp", "DestinationPort", "Status")},
        ))
    return events


_SYSLOG = re.compile(r"^(?P<ts>\S+) (?P<host>\S+) (?P<prog>[\w\-]+)(?:\[\d+\])?: (?P<msg>.*)$")
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")
_USERADD = re.compile(r"new user: name=(?P<user>[^,]+)")


def parse_auth_log(path: Path) -> list[Event]:
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _SYSLOG.match(line)
        if not m:
            continue
        ts, host, prog, msg = _ts(m["ts"]), m["host"].lower(), m["prog"], m["msg"]
        if prog == "sshd" and (f := _SSH_FAIL.search(msg)):
            events.append(Event(ts, "linux", "ssh-fail", host, f["user"].lower(), f["ip"]))
        elif prog == "sshd" and (f := _SSH_OK.search(msg)):
            events.append(Event(ts, "linux", "ssh-ok", host, f["user"].lower(), f["ip"]))
        elif prog == "sudo" and (f := _SUDO.match(msg)):
            events.append(Event(ts, "linux", "sudo", host, f["user"].lower(), command_line=f["cmd"].strip()))
        elif prog == "useradd" and (f := _USERADD.search(msg)):
            events.append(Event(ts, "linux", "useradd", host, f["user"].lower()))
    return events


def load_dir(folder: Path) -> list[Event]:
    events: list[Event] = []
    for p in sorted(folder.iterdir()):
        if p.suffix == ".jsonl":
            events += parse_windows_json(p)
        elif p.suffix == ".log":
            events += parse_auth_log(p)
    return sorted(events, key=lambda e: e.ts)
