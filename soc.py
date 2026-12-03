"""OT SOC: one command from a Modbus capture to closed cases.

  detect  ->  alert queue (highest priority first)  ->  agents + safety gates + human  ->  case

  uv run python soc.py --pcap "data/raw/Modbus Dataset/attack/compromised-scada/substation-wide-capture/substation-1.pcap" --start-utc 2023-03-15T15:00:00Z
  uv run python soc.py --windows data/processed/substation-1_windows.csv --start-utc 2023-03-15T15:00:00Z --list
  uv run python soc.py --windows data/processed/substation-1_windows.csv --alert-id D002-5-153240 --live

By default the top alert is handled in stub mode (no LLM tokens). --live uses the real agents.
"""
import argparse
from pathlib import Path

import pandas as pd

from detection.detect import PROCESSED, detect, priority


def main():
    ap = argparse.ArgumentParser(description="OT SOC multi-agent assistant")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", type=Path, help="a Modbus capture: extract + features + detect")
    src.add_argument("--windows", type=Path, help="existing *_windows.csv (skips extraction)")
    ap.add_argument("--start-utc", help="only traffic from this time, e.g. 2023-03-15T15:00:00Z")
    ap.add_argument("--list", action="store_true", help="show the alert queue and stop")
    ap.add_argument("--alert-id", help="handle this alert (default: the top of the queue)")
    ap.add_argument("--max-alerts", type=int, default=1, help="how many top alerts to handle")
    ap.add_argument("--live", action="store_true", help="real LLM agents (uses tokens)")
    ap.add_argument("--remote-safety", action="store_true", help="Safety Reviewer over A2A")
    ap.add_argument("--yes", action="store_true", help="approve everything that passes safety (demo)")
    args = ap.parse_args()

    # 1) detection
    if args.pcap:
        from detection.extract import extract, find_tshark
        from detection.features import build
        windows_csv = build(extract(args.pcap, find_tshark()))
    else:
        windows_csv = args.windows
    windows = pd.read_csv(windows_csv)
    if args.start_utc:
        windows = windows[windows["window"] >= pd.Timestamp(args.start_utc).timestamp()]
    stem = Path(windows_csv).name.replace("_windows.csv", "")
    alerts_file = PROCESSED / f"alerts_{stem}.json"
    alerts = detect(windows, alerts_file, show=0)

    # 2) the alert queue, highest priority first
    queue = sorted(alerts, key=priority, reverse=True)
    print(f"\nALERT QUEUE ({len(queue)} alerts, highest priority first)")
    print(f"  {'alert':16} {'target':12} {'start (UTC)':24} {'win':>3} {'detector':11} {'score':>5}  rules fired")
    for a in queue[:15]:
        print(f"  {a['alert_id']:16} {a['server']:12} {a['start_utc']:24} {len(a['windows']):>3} "
              f"{a['detector']:11} {a['ml_score']:>5.2f}  {', '.join(a['rules_fired'])}")
    if len(queue) > 15:
        print(f"  ... {len(queue) - 15} more in {alerts_file.name}")
    if args.list or not queue:
        return

    # 3) agents, safety gates, human, case
    from agents.orchestrator import run_pipeline
    chosen = [args.alert_id] if args.alert_id else [a["alert_id"] for a in queue[:args.max_alerts]]
    for alert_id in chosen:
        print(f"\n{'=' * 70}\nHANDLING {alert_id}\n{'=' * 70}")
        run_pipeline(alert_id, live=args.live, auto_yes=args.yes,
                     remote_safety=args.remote_safety, alerts_file=str(alerts_file))


if __name__ == "__main__":
    main()