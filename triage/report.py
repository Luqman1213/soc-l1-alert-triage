"""Markdown shift report and per-incident notes for handover / customer communication."""
from __future__ import annotations

from collections import Counter

from .enrich import ip_scope


def shift_report(incidents: list[dict], suppressed: int, n_events: int) -> str:
    c = Counter(i["priority"] for i in incidents)
    lines = [
        "# SOC L1 shift report", "",
        f"Events analysed: {n_events}  ",
        f"Incidents: {len(incidents)} (P1: {c['P1']}, P2: {c['P2']}, P3: {c['P3']}, P4: {c['P4']})  ",
        f"Alerts suppressed as known false positives: {suppressed}", "",
        "| Incident | Prio | SLA | Host | Title | MITRE | Action |",
        "|---|---|---|---|---|---|---|",
    ]
    for i in incidents:
        lines.append(f"| {i['id']} | {i['priority']} | {i['sla_minutes']} min | {i['host']} | "
                     f"{i['title']} | {i['mitre']} | {i['action']} |")
    for i in incidents:
        lines += ["", f"## {i['id']} – {i['title']}",
                  f"Priority {i['priority']} · host `{i['host']}` (asset: {i['asset_criticality']}) · "
                  f"status {i['status']}", "", "Timeline:"]
        for a in i["alerts"]:
            who = f" user `{a.user}`" if a.user else ""
            src = f" from {a.src_ip} ({ip_scope(a.src_ip)})" if a.src_ip else ""
            lines.append(f"- {a.ts:%Y-%m-%d %H:%M:%S} **{a.title}** [{a.mitre}, {a.tactic}]{who}{src}"
                         f" – {'; '.join(a.evidence)}")
        lines += ["", f"Next step: {i['action']}. Playbook: see `playbooks/`."]
    return "\n".join(lines) + "\n"
