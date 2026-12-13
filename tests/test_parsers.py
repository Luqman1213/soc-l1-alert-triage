import json

import pytest

from triage.parsers import load_dir, parse_auth_log, parse_windows_json


def test_windows_and_sysmon(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in [
        {"TimeCreated": "2026-12-10T10:00:00Z", "EventID": 4625, "Computer": "DC01",
         "EventData": {"TargetUserName": "Bob", "IpAddress": "1.2.3.4", "LogonType": "3"}},
        {"TimeCreated": "2026-12-10T10:01:00Z", "Channel": "Microsoft-Windows-Sysmon/Operational",
         "EventID": 1, "Computer": "WS1", "EventData": {"Image": "a.exe", "CommandLine": "a -x"}},
    ]))
    a, b = parse_windows_json(p)
    assert (a.event_id, a.host, a.user, a.src_ip, a.extra["LogonType"]) == ("4625", "dc01", "bob", "1.2.3.4", "3")
    assert (b.source, b.event_id, b.command_line) == ("sysmon", "sysmon-1", "a -x")


def test_dash_ip_is_empty(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text(json.dumps({"TimeCreated": "2026-12-10T10:00:00Z", "EventID": 4624, "Computer": "a",
                             "EventData": {"IpAddress": "-"}}))
    assert parse_windows_json(p)[0].src_ip == ""


def test_invalid_json_reports_line(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text("{not json}\n")
    with pytest.raises(ValueError, match="bad.jsonl:1"):
        parse_windows_json(p)


def test_auth_log(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "2026-12-10T03:10:00 srv sshd[1]: Failed password for invalid user oracle from 9.9.9.9 port 1 ssh2\n"
        "2026-12-10T03:11:00 srv sshd[1]: Accepted publickey for deploy from 10.0.0.1 port 2 ssh2\n"
        "2026-12-10T03:12:00 srv sudo[1]:   deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n"
        "2026-12-10T03:13:00 srv useradd[1]: new user: name=support, UID=1005\n"
        "garbage line\n")
    ev = parse_auth_log(p)
    assert [e.event_id for e in ev] == ["ssh-fail", "ssh-ok", "sudo", "useradd"]
    assert ev[0].user == "oracle" and ev[0].src_ip == "9.9.9.9"
    assert ev[2].command_line == "/bin/ls" and ev[3].user == "support"


def test_load_dir_sorted(sample_dir):
    ev = load_dir(sample_dir)
    assert len(ev) > 90
    assert all(a.ts <= b.ts for a, b in zip(ev, ev[1:]))
