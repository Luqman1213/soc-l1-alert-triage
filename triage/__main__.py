"""CLI: python -m triage <log-folder> [--config config/soc.json] [--out reports]"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .detections import run_all
from .enrich import apply_allowlist
from .parsers import load_dir
from .report import shift_report
from .tickets import store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SOC L1 alert triage")
    ap.add_argument("logs", type=Path)
    ap.add_argument("--config", type=Path, default=Path("config/soc.json"))
    ap.add_argument("--out", type=Path, default=Path("reports"))
    args = ap.parse_args(argv)

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    events = load_dir(args.logs)
    alerts = apply_allowlist(run_all(events, cfg), cfg)
    args.out.mkdir(parents=True, exist_ok=True)
    incidents = store(alerts, cfg, args.out / "tickets.db")
    suppressed = sum(a.suppressed for a in alerts)
    (args.out / "shift_report.md").write_text(shift_report(incidents, suppressed, len(events)), encoding="utf-8")

    print(f"{len(events)} events -> {len(alerts)} alerts ({suppressed} suppressed) -> {len(incidents)} incidents")
    for i in incidents:
        print(f"  {i['priority']}  {i['id']}  {i['host']:<12} {i['title']}")
    return 1 if any(i["priority"] == "P1" for i in incidents) else 0


if __name__ == "__main__":
    raise SystemExit(main())
