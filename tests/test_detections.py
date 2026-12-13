from datetime import datetime, timedelta

from triage.detections import brute_force, password_spray, run_all, suspicious_process
from triage.enrich import apply_allowlist, ip_scope
from triage.parsers import Event, load_dir

T0 = datetime(2026, 12, 10, 12, 0)


def fails(n, ip="8.8.8.8", user="bob", step=30):
    return [Event(T0 + timedelta(seconds=i * step), "windows", "4625", "srv", user, ip) for i in range(n)]


def test_brute_force_threshold(cfg):
    assert brute_force(fails(4), cfg) == []
    (a,) = brute_force(fails(8), cfg)
    assert a.severity == "medium" and a.mitre == "T1110.001"
    assert a.evidence[0].startswith("8 failed")


def test_brute_force_outside_window_no_alert(cfg):
    assert brute_force(fails(6, step=300), cfg) == []


def test_brute_force_success_is_high(cfg):
    ev = fails(6) + [Event(T0 + timedelta(minutes=5), "windows", "4624", "srv", "bob", "8.8.8.8")]
    (a,) = brute_force(ev, cfg)
    assert a.severity == "high" and "successful logon" in a.evidence[1]


def test_password_spray(cfg):
    ev = [f for i in range(6) for f in fails(1, user=f"u{i}")]
    (a,) = password_spray(ev, cfg)
    assert a.mitre == "T1110.003"


def test_encoded_powershell_and_office_parent(cfg):
    e = Event(T0, "sysmon", "sysmon-1", "ws1", "bob", process=r"C:\x\powershell.exe",
              parent=r"C:\Office\WINWORD.EXE", command_line="powershell -nop -enc AAAA")
    rules = {a.rule for a in suspicious_process([e], cfg)}
    assert rules == {"suspicious_process", "office_child_shell"}


def test_benign_process_no_alert(cfg):
    e = Event(T0, "sysmon", "sysmon-1", "ws1", "bob", process=r"C:\x\powershell.exe",
              parent=r"C:\Windows\explorer.exe", command_line="powershell Get-ChildItem")
    assert suspicious_process([e], cfg) == []


def test_ip_scope():
    assert ip_scope("10.0.0.1") == "internal"
    assert ip_scope("185.220.101.7") == "external"
    assert ip_scope("") == "n/a" and ip_scope("x") == "invalid"


def test_allowlist_suppresses_scanner_and_backup(cfg, sample_dir):
    alerts = apply_allowlist(run_all(load_dir(sample_dir), cfg), cfg)
    sup = {(a.rule, a.src_ip) for a in alerts if a.suppressed}
    assert sup == {("password_spray", "10.0.5.20"), ("lateral_movement", "10.0.1.5")}


def test_single_typo_does_not_alert(cfg, sample_dir):
    alerts = run_all(load_dir(sample_dir), cfg)
    assert not any(a.rule == "brute_force" and a.src_ip == "" for a in alerts)
