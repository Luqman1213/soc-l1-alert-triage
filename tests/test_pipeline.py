import sqlite3

from triage.__main__ import main


def test_end_to_end(sample_dir, tmp_path):
    rc = main([str(sample_dir), "--out", str(tmp_path)])
    assert rc == 1                                   # P1 present -> non-zero for alerting
    con = sqlite3.connect(tmp_path / "tickets.db")
    rows = dict(con.execute("SELECT host, priority FROM incident").fetchall())
    assert rows["srv-web01"] == "P1"                 # RDP brute force + new admin + log cleared
    assert rows["ws-023"] == "P1"                    # phishing -> LSASS dump
    mitre = {r[0] for r in con.execute("SELECT mitre FROM alert")}
    assert {"T1110.001", "T1098", "T1070.001", "T1003.001", "T1566.001", "T1021"} <= mitre
    assert con.execute("SELECT COUNT(*) FROM suppressed").fetchone()[0] == 2
    assert con.execute("SELECT COUNT(*) FROM incident WHERE status='escalated'").fetchone()[0] >= 2
    report = (tmp_path / "shift_report.md").read_text()
    assert "Escalate to L2" in report and "185.220.101.7 (external)" in report
