"""Group alerts into incidents and store them in a SQLite ticket system."""
from __future__ import annotations

import sqlite3
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from .detections import Alert
from .enrich import asset_criticality, ip_scope
from .prioritize import SLA_MIN, escalate, priority

SCHEMA = """
CREATE TABLE IF NOT EXISTS incident (
  id TEXT PRIMARY KEY, created TEXT, priority TEXT, sla_minutes INTEGER, status TEXT,
  host TEXT, asset_criticality TEXT, title TEXT, mitre TEXT, action TEXT
);
CREATE TABLE IF NOT EXISTS alert (
  incident_id TEXT, ts TEXT, rule TEXT, title TEXT, severity TEXT, mitre TEXT, tactic TEXT,
  host TEXT, user TEXT, src_ip TEXT, ip_scope TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS suppressed (ts TEXT, rule TEXT, host TEXT, src_ip TEXT, reason TEXT);
"""

PRIO_ORDER = ["P1", "P2", "P3", "P4"]


def group(alerts: list[Alert], window_min: int = 60) -> list[list[Alert]]:
    """Alerts on the same host within the window form one incident (kill-chain view)."""
    by_host = defaultdict(list)
    for a in alerts:
        by_host[a.host].append(a)
    incidents = []
    for host_alerts in by_host.values():
        cur = [host_alerts[0]]
        for a in host_alerts[1:]:
            if a.ts - cur[-1].ts <= timedelta(minutes=window_min):
                cur.append(a)
            else:
                incidents.append(cur)
                cur = [a]
        incidents.append(cur)
    return sorted(incidents, key=lambda g: g[0].ts)


def store(alerts: list[Alert], cfg: dict, db: Path) -> list[dict]:
    db.unlink(missing_ok=True)
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    active = [a for a in alerts if not a.suppressed]
    for a in alerts:
        if a.suppressed:
            con.execute("INSERT INTO suppressed VALUES (?,?,?,?,?)",
                        (a.ts.isoformat(), a.rule, a.host, a.src_ip, a.suppress_reason))
    out = []
    for n, grp in enumerate(group(active), 1):
        prios = [priority(a, cfg) for a in grp]
        prio = min(prios, key=PRIO_ORDER.index)
        lead = grp[prios.index(prio)]
        inc = {
            "id": f"INC-{grp[0].ts:%Y%m%d}-{n:03d}", "created": grp[0].ts.isoformat(),
            "priority": prio, "sla_minutes": SLA_MIN[prio],
            "status": "escalated" if prio in ("P1", "P2") else "open",
            "host": lead.host, "asset_criticality": asset_criticality(lead.host, cfg),
            "title": lead.title if len(grp) == 1 else f"{lead.title} (+{len(grp) - 1} related alerts)",
            "mitre": ", ".join(sorted({a.mitre for a in grp})), "action": escalate(prio),
            "alerts": grp,
        }
        con.execute("INSERT INTO incident VALUES (?,?,?,?,?,?,?,?,?,?)",
                    tuple(v for k, v in inc.items() if k != "alerts"))
        for a in grp:
            con.execute("INSERT INTO alert VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (inc["id"], a.ts.isoformat(), a.rule, a.title, a.severity, a.mitre, a.tactic,
                         a.host, a.user, a.src_ip, ip_scope(a.src_ip), " | ".join(a.evidence)))
        out.append(inc)
    con.commit()
    con.close()
    return sorted(out, key=lambda i: (PRIO_ORDER.index(i["priority"]), i["created"]))
