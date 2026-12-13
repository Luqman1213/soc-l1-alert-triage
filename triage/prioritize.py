"""Priority = severity x asset criticality (+1 step for external source). SLA per priority."""
from __future__ import annotations

from .detections import Alert
from .enrich import asset_criticality, ip_scope

SEV = {"low": 1, "medium": 2, "high": 3, "critical": 5}   # critical techniques (LSASS dump, shadow copy deletion) are always P1
ASSET = {"normal": 0, "high": 1, "critical": 1}
SLA_MIN = {"P1": 15, "P2": 60, "P3": 240, "P4": 1440}


def priority(alert: Alert, cfg: dict) -> str:
    score = SEV[alert.severity] + ASSET[asset_criticality(alert.host, cfg)]
    if ip_scope(alert.src_ip) == "external" and alert.rule in ("brute_force", "password_spray"):
        score += 1
    if score >= 5:
        return "P1"
    if score == 4:
        return "P2"
    if score == 3 or score == 2:
        return "P3"
    return "P4"


def escalate(prio: str) -> str:
    return "Escalate to L2 and inform customer" if prio in ("P1", "P2") else "L1 handles, close or monitor"
