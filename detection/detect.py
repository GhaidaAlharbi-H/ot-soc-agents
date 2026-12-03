"""A.5 Detect: windows -> alerts for the agents.

A window is flagged when the ML model OR the baseline rules flag it (recall
first: in OT a missed attack costs more than a false alarm, and Triage exists to
dismiss false alarms). Flagged windows of the same HMI->relay pair that are close
in time are merged into ONE alert, as a SOC correlates repeated events into one
case instead of paging the analyst forty times.

The alert text holds only what was measured, next to normal values. It never
contains the attack type from the logs: that is ground truth for evaluation,
and the agents must work it out themselves.

  uv run python -m detection.detect --pcap "path/to/capture.pcap"
  uv run python -m detection.detect --windows data/processed/substation-1_windows.csv --start-utc 2023-03-15T15:00:00Z
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd

from detection.features import WINDOW_S
from detection.labels import looks_abnormal

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "models" / "detector.joblib"
PROCESSED = ROOT / "data" / "processed"
MERGE_GAP_S = 30            # flagged windows less than 30 s apart = the same incident
THRESHOLD = 0.5

# medians of the benign capture (A.2), used to show "normal" next to each number
NORMAL = {"req_frames": 10, "writes": 0, "exceptions": 0, "max_qty": 1,
          "distinct_addrs": 3, "multi_frame_pkts": 0, "len_mismatch_pkts": 0, "undecoded_pkts": 0}

RULES = {  # name: test on one window (same thresholds as looks_abnormal)
    "request burst": lambda w: w["req_frames"] > 15,
    "write burst": lambda w: w["writes"] > 2,
    "exception replies": lambda w: w["exceptions"] > 0,
    "large read": lambda w: w["max_qty"] > 1,
    "stacked frames": lambda w: w["multi_frame_pkts"] > 0,
    "length mismatch": lambda w: w["len_mismatch_pkts"] > 0,
    "undecoded frames": lambda w: w["undecoded_pkts"] > 0,
}


def score(windows: pd.DataFrame) -> pd.DataFrame:
    bundle = joblib.load(MODEL)
    w = windows.copy()
    w["ml_score"] = bundle["model"].predict_proba(w[bundle["features"]])[:, 1]
    w["ml_flag"] = w["ml_score"] >= THRESHOLD
    w["rules_flag"] = looks_abnormal(w)
    w["flagged"] = w["ml_flag"] | w["rules_flag"]
    return w, bundle["name"]


def incidents(flagged: pd.DataFrame):
    """Group flagged windows per pair; a gap above MERGE_GAP_S starts a new incident."""
    for (client, server), part in flagged.sort_values("window").groupby(["client", "server"]):
        group = [part.iloc[0]]
        for _, row in part.iloc[1:].iterrows():
            if row["window"] - group[-1]["window"] <= MERGE_GAP_S:
                group.append(row)
            else:
                yield client, server, pd.DataFrame(group)
                group = [row]
        yield client, server, pd.DataFrame(group)


def count(k, one, many=None):
    """3 -> '3 packets', 1 -> '1 packet'"""
    return f"{k} {one if k == 1 else (many or one + 's')}"


def utc(epoch) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def make_alert(n, client, server, g, model_name):
    start, end = g["window"].min(), g["window"].max() + WINDOW_S
    tot = {k: int(g[k].sum()) for k in ["req_frames", "writes", "exceptions",
                                        "multi_frame_pkts", "len_mismatch_pkts", "undecoded_pkts"]}
    max_qty, addrs = int(g["max_qty"].max()), int(g["distinct_addrs"].max())
    fired = [name for name, test in RULES.items() if test(g).any()]
    secs = int(end - start)
    per10 = max(secs // WINDOW_S, 1)
    parts = [f"Between {utc(start)} and {utc(end)} ({secs} s), {client} sent "
             f"{count(tot['req_frames'], 'Modbus request')} to {server} "
             f"(normal: about {NORMAL['req_frames'] * per10} in {secs} s)"]
    if tot["writes"]:
        parts.append(f"{count(tot['writes'], 'write request')} (normal: about 0)")
    if tot["exceptions"]:
        parts.append(f"{count(tot['exceptions'], 'exception reply', 'exception replies')} from {server} (normal: 0)")
    if max_qty > 1:
        parts.append(f"a read of {max_qty} items in one request (normal: 1)")
    if addrs > 4:
        parts.append(f"{addrs} different addresses in one 10 s window (normal: about 3)")
    if tot["multi_frame_pkts"]:
        parts.append(f"{count(tot['multi_frame_pkts'], 'packet')} carrying several Modbus frames (normal: 0)")
    if tot["len_mismatch_pkts"]:
        parts.append(f"{count(tot['len_mismatch_pkts'], 'packet')} whose MBAP length field does not match "
                     f"the bytes sent (normal: 0)")
    if tot["undecoded_pkts"]:
        parts.append(f"{count(tot['undecoded_pkts'], 'packet')} that could not be decoded as Modbus (normal: 0)")
    text = "Alert: " + parts[0] + (", with " + "; ".join(parts[1:]) if len(parts) > 1 else "") + "."
    source = "ML + rules" if g["ml_flag"].any() and g["rules_flag"].any() else \
             ("ML only" if g["ml_flag"].any() else "rules only")
    text += f" Detector: {source} ({model_name} score {g['ml_score'].max():.2f}; rules fired: " \
            f"{', '.join(fired) or 'none'})."
    return {
        "alert_id": f"D{n:03d}-{server.split('.')[-1]}-{datetime.fromtimestamp(int(start), timezone.utc):%H%M%S}",
        "client": client, "server": server,
        "start_utc": utc(start), "end_utc": utc(end), "windows": [int(x) for x in g["window"]],
        "ml_score": round(float(g["ml_score"].max()), 3), "rules_fired": fired, "detector": source,
        "tid_min": None if g["tid_min"].isna().all() else int(g["tid_min"].min()),
        "tid_max": None if g["tid_max"].isna().all() else int(g["tid_max"].max()),
        "text": text,
    }


def priority(alert) -> tuple:
    """Queue order: more rules fired, higher ML score, longer incident first."""
    return (len(alert["rules_fired"]), alert["ml_score"], len(alert["windows"]))


def detect(windows: pd.DataFrame, out_path: Path, show: int = 3) -> list:
    scored, model_name = score(windows)
    flagged = scored[scored["flagged"]]
    groups = sorted(incidents(flagged), key=lambda x: x[2]["window"].min()) if len(flagged) else []
    alerts = [make_alert(i + 1, c, s, g, model_name) for i, (c, s, g) in enumerate(groups)]
    out_path.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    print(f"{len(scored)} windows scored -> {len(flagged)} flagged "
          f"(ML {int(scored['ml_flag'].sum())}, rules {int(scored['rules_flag'].sum())}) "
          f"-> {len(alerts)} alerts -> {out_path.relative_to(ROOT)}")
    for a in alerts[:show]:
        print(f"\n[{a['alert_id']}] {a['text']}")
    return alerts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", type=Path, help="run extract + features first, then detect")
    src.add_argument("--windows", type=Path, help="an existing *_windows.csv")
    ap.add_argument("--start-utc", help="only windows from this time, e.g. 2023-03-15T15:00:00Z")
    args = ap.parse_args()

    if args.pcap:
        from detection.extract import extract, find_tshark
        from detection.features import build
        windows_csv = build(extract(args.pcap, find_tshark()))
    else:
        windows_csv = args.windows
    windows = pd.read_csv(windows_csv)
    if args.start_utc:
        t0 = pd.Timestamp(args.start_utc).timestamp()
        windows = windows[windows["window"] >= t0]
    stem = Path(windows_csv).name.replace("_windows.csv", "")
    detect(windows, PROCESSED / f"alerts_{stem}.json")