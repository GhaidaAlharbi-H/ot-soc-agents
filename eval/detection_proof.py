"""E.1 Detection proof: do our alerts match the attacks recorded in the ground-truth logs?

The attack tool logged every attack message (time, target relay, attack name,
transaction ID). Messages of the same attack type against the same relay, less
than 30 s apart, form one ATTACK RUN (the same rule the detector uses to merge
windows into one alert). Then:

  alert -> true positive   if it overlaps an attack run on the same relay
  run   -> detected        if at least one alert overlaps it
  precision = true-positive alerts / all alerts     (how much analyst time is real)
  recall    = detected runs / all runs              (how many attacks we would miss)
  delay     = first alert start - run start         (10 s resolution: the window size)
  TID match = the alert's Modbus transaction IDs overlap the run's (extra evidence)

Only the TEST period is scored (from --start-utc, default 15:00 UTC). The model
never saw these hours during training (time split in A.4), so the result is fair.

  uv run python -m eval.detection_proof
  uv run python -m eval.detection_proof --start-utc 2023-03-15T15:00:00Z --alerts data/processed/alerts_substation-1.json
"""
import argparse
import json
from pathlib import Path

import pandas as pd

from detection.features import WINDOW_S

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data" / "processed"
OUT = ROOT / "eval" / "detection_proof.json"
GAP_S = 30          # same as detect.MERGE_GAP_S
TOL_S = WINDOW_S    # an alert is built from 10 s slots, so allow one slot of rounding


def epoch(s: str) -> float:
    return pd.Timestamp(s.replace(" UTC", ""), tz="UTC").timestamp()


def hms(t: float) -> str:
    return pd.Timestamp(t, unit="s", tz="UTC").strftime("%H:%M:%S")


def tid_range(values):
    v = pd.to_numeric(pd.Series(values), errors="coerce").dropna()
    return (int(v.min()), int(v.max())) if len(v) else (None, None)


def attack_runs(logs: pd.DataFrame, servers, t0: float, t1: float) -> list:
    """Group log messages into runs: same relay + same attack type + gaps <= GAP_S."""
    l = logs[logs["TargetIP"].isin(servers) & (logs["t"] >= t0) & (logs["t"] < t1)].sort_values("t")
    runs = []
    for (server, kind), g in l.groupby(["TargetIP", "attack_type"]):
        t = g["t"].to_numpy()
        first = 0
        for i in range(1, len(t) + 1):
            if i == len(t) or t[i] - t[i - 1] > GAP_S:
                seg = g.iloc[first:i]
                lo, hi = tid_range(seg["TransactionID"]) if "TransactionID" in seg else (None, None)
                runs.append({"server": server, "attack_type": kind,
                             "attack_name": seg["Attack"].mode().iloc[0],
                             "start": float(t[first]), "end": float(t[i - 1]),
                             "messages": int(len(seg)), "tid_min": lo, "tid_max": hi})
                first = i
    runs.sort(key=lambda r: r["start"])
    for n, r in enumerate(runs, 1):
        r["run_id"] = f"R{n:02d}"
    return runs


def overlaps(a, r) -> bool:
    return a["server"] == r["server"] and a["t0"] <= r["end"] + TOL_S and r["start"] <= a["t1"] + TOL_S


def tid_match(a, r):
    if a.get("tid_min") is None or r["tid_min"] is None:
        return None
    return a["tid_min"] <= r["tid_max"] and r["tid_min"] <= a["tid_max"]


def evaluate(alerts: list, runs: list) -> dict:
    for a in alerts:
        a["t0"], a["t1"] = epoch(a["start_utc"]), epoch(a["end_utc"])

    alert_rows = []
    for a in alerts:
        hits = [r for r in runs if overlaps(a, r)]
        if hits:
            main = max(hits, key=lambda r: r["messages"])
            alert_rows.append({"alert_id": a["alert_id"], "server": a["server"], "start": a["start_utc"][11:19],
                               "detector": a["detector"], "result": "true positive",
                               "true_attack": main["attack_type"], "runs": [r["run_id"] for r in hits],
                               "tid_match": tid_match(a, main)})
        else:
            near = min(runs, key=lambda r: min(abs(r["start"] - a["t0"]), abs(r["end"] - a["t1"])), default=None)
            gap = None if near is None else int(min(abs(near["start"] - a["t0"]), abs(near["end"] - a["t1"])))
            alert_rows.append({"alert_id": a["alert_id"], "server": a["server"], "start": a["start_utc"][11:19],
                               "detector": a["detector"], "result": "false positive", "true_attack": "normal",
                               "runs": [], "tid_match": None,
                               "nearest_run": None if near is None else
                               f'{near["run_id"]} {near["attack_type"]} on {near["server"]}, {gap} s away'})

    run_rows = []
    for r in runs:
        hits = [a for a in alerts if overlaps(a, r)]
        delay = max(0, int(min(a["t0"] for a in hits) - r["start"])) if hits else None
        run_rows.append({**{k: r[k] for k in ["run_id", "server", "attack_type", "attack_name", "messages",
                                               "tid_min", "tid_max"]},
                         "start": hms(r["start"]), "end": hms(r["end"]), "detected": bool(hits),
                         "alerts": [a["alert_id"] for a in hits], "delay_s": delay})

    tp = sum(x["result"] == "true positive" for x in alert_rows)
    found = sum(x["detected"] for x in run_rows)
    by_type = []
    for kind, g in pd.DataFrame(run_rows).groupby("attack_type") if run_rows else []:
        d = g[g["detected"]]
        by_type.append({"attack_type": kind, "runs": int(len(g)), "detected": int(len(d)),
                        "recall": round(len(d) / len(g), 2),
                        "median_delay_s": None if d.empty else int(d["delay_s"].median())})
    return {
        "summary": {"alerts": len(alerts), "true_positive_alerts": tp, "false_positive_alerts": len(alerts) - tp,
                    "precision": round(tp / len(alerts), 3) if alerts else None,
                    "attack_runs": len(runs), "detected_runs": found,
                    "recall": round(found / len(runs), 3) if runs else None},
        "by_attack_type": by_type, "alerts": alert_rows, "runs": run_rows}


def show(table, cols):
    if not table:
        print("  (none)\n")
        return
    print(pd.DataFrame(table)[cols].to_string(index=False), "\n")


if __name__ == "__main__":
    from detection.labels import load_logs
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", type=Path, default=PROCESSED / "alerts_substation-1.json")
    ap.add_argument("--windows", type=Path, default=PROCESSED / "substation-1_windows.csv")
    ap.add_argument("--start-utc", default="2023-03-15T15:00:00Z", help="start of the test period")
    args = ap.parse_args()

    alerts = json.loads(args.alerts.read_text(encoding="utf-8"))
    windows = pd.read_csv(args.windows)
    t0 = pd.Timestamp(args.start_utc).timestamp()
    windows = windows[windows["window"] >= t0]
    t1 = windows["window"].max() + WINDOW_S
    servers = set(windows["server"])
    logs = load_logs()
    runs = attack_runs(logs, servers, t0, t1)
    print(f"test period {hms(t0)} -> {hms(t1)} UTC, relays in capture: {', '.join(sorted(servers))}")
    print(f"ground truth: {len(runs)} attack runs; detector: {len(alerts)} alerts\n")

    res = evaluate(alerts, runs)
    s = res["summary"]
    print("DETECTION PROOF (incident level)")
    print(f"  precision {s['precision']:.0%}  ({s['true_positive_alerts']} of {s['alerts']} alerts are real attacks)")
    print(f"  recall    {s['recall']:.0%}  ({s['detected_runs']} of {s['attack_runs']} attack runs raised an alert)\n")
    print("BY ATTACK TYPE")
    show(res["by_attack_type"], ["attack_type", "runs", "detected", "recall", "median_delay_s"])
    print("ALERTS")
    show(res["alerts"], ["alert_id", "start", "detector", "result", "true_attack", "runs", "tid_match"])
    missed = [r for r in res["runs"] if not r["detected"]]
    print("MISSED ATTACK RUNS")
    show(missed, ["run_id", "server", "start", "end", "attack_type", "messages"])
    fps = [a for a in res["alerts"] if a["result"] == "false positive"]
    if fps:
        print("FALSE POSITIVES (nearest logged attack)")
        show(fps, ["alert_id", "start", "detector", "nearest_run"])
    OUT.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"saved {OUT.relative_to(ROOT)}")
