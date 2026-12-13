"""Enrichment and false-positive handling: allowlists, IP context, asset criticality."""
from __future__ import annotations

import ipaddress

from .detections import Alert


def ip_scope(ip: str) -> str:
    if not ip:
        return "n/a"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    return "internal" if addr.is_private or addr.is_loopback else "external"


def apply_allowlist(alerts: list[Alert], cfg: dict) -> list[Alert]:
    al = cfg.get("allowlist", {})
    for a in alerts:
        for entry in al.get("entries", []):
            if entry["rule"] not in (a.rule, "*"):
                continue
            if "src_ip" in entry and entry["src_ip"] != a.src_ip:
                continue
            if "host" in entry and entry["host"] != a.host:
                continue
            if "user" in entry and entry["user"] != a.user:
                continue
            a.suppressed, a.suppress_reason = True, entry["reason"]
            break
    return alerts


def asset_criticality(host: str, cfg: dict) -> str:
    for level in ("critical", "high"):
        if host in cfg["assets"].get(level, []):
            return level
    return "normal"
