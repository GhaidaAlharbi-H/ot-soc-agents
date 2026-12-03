"""A.3 Labels: attack logs (ground truth) -> label every window attack / normal.

The attack tool logged every attack message: time, target relay, attack name and
transaction ID. A window is an attack window when the log has an attack message
for that relay inside that 10-second slot. "- Complete" rows only close a run,
so they are dropped. All compromised-SCADA logs are loaded and matched by time,
because a log folder's date does not always equal the dates inside it.
Rows whose timestamp lost its date/hour (e.g. "07:40.5") are skipped and reported.

Before labeling, an ALIGNMENT CHECK tests whether log times and capture times
really line up (both should be UTC): for several hour offsets it measures how
many log messages land in a window that looks abnormal.

  uv run python -m detection.labels
  uv run python -m detection.labels --offset-hours 0
"""
import argparse
from pathlib import Path

import pandas as pd

from detection.features import WINDOW_S

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data" / "processed"
LOG_DIR = ROOT / "data" / "raw" / "Modbus Dataset" / "attack" / "compromised-scada" / "attack logs"
ATTACK_WINDOWS = PROCESSED / "substation-1_windows.csv"
BENIGN_WINDOWS = PROCESSED / "network-wide-normal-32_windows.csv"
OUT = PROCESSED / "labeled_windows.csv"


def attack_type(name: str) -> str:
    """Log text -> the attack_id used in mcp_servers/attack_map.csv."""
    s = name.lower()
    for key, attack_id in [("recon", "recon"), ("flood", "query_flooding"),
                           ("brute force", "brute_force_write"), ("baseline replay", "baseline_replay"),
                           ("replay", "replay"), ("payload", "payload_injection"),
                           ("length", "length_manipulation"), ("stack", "frame_stacking"),
                           ("false data", "false_data_injection"), ("delay", "delay_response")]:
        if key in s:
            return attack_id
    return "other"


def load_logs() -> pd.DataFrame:
    parts = []
    for f in sorted(LOG_DIR.rglob("*.csv")):
        d = pd.read_csv(f, dtype=str)
        d["log_file"] = f"{f.parent.name}/{f.name}"
        parts.append(d)
    logs = pd.concat(parts, ignore_index=True)
    logs = logs[~logs["Attack"].str.contains("complete", case=False, na=False)].copy()
    ts = pd.to_datetime(logs["Timestamp"], format="ISO8601", utc=True, errors="coerce")
    bad = ts.isna()
    if bad.any():   # e.g. "07:40.5": the date and hour were lost (file re-saved by a spreadsheet)
        print("WARNING: timestamps without a date/hour cannot be placed in time; rows skipped:")
        for name, n in logs.loc[bad, "log_file"].value_counts().items():
            sample = logs.loc[bad & (logs["log_file"] == name), "Timestamp"].iloc[0]
            print(f"  {name}: {n} rows (e.g. {sample!r})")
        print()
        logs, ts = logs[~bad].copy(), ts[~bad]
    logs["t"] = (ts - pd.Timestamp(0, tz="UTC")) / pd.Timedelta(seconds=1)   # seconds, any pandas version
    logs["attack_type"] = logs["Attack"].map(attack_type)
    return logs


def looks_abnormal(w: pd.DataFrame) -> pd.Series:
    """A simple baseline test, used ONLY to check alignment (not the detector)."""
    return ((w["writes"] > 2) | (w["exceptions"] > 0) | (w["max_qty"] > 1) |
            (w["multi_frame_pkts"] > 0) | (w["len_mismatch_pkts"] > 0) |
            (w["undecoded_pkts"] > 0) | (w["req_frames"] > 15))


def slots(logs: pd.DataFrame, offset_h: float) -> pd.DataFrame:
    t = logs["t"] + offset_h * 3600
    return pd.DataFrame({"server": logs["TargetIP"].values,
                         "window": (t // WINDOW_S * WINDOW_S).astype("int64").values,
                         "attack_type": logs["attack_type"].values})


def alignment_check(windows: pd.DataFrame, logs: pd.DataFrame, offsets) -> int:
    t0, t1 = windows["window"].min(), windows["window"].max() + WINDOW_S
    abnormal = set(zip(windows.loc[looks_abnormal(windows), "server"],
                       windows.loc[looks_abnormal(windows), "window"]))
    print("ALIGNMENT CHECK (log time + offset vs capture time)")
    print(f"{'offset h':>8} {'log msgs in capture':>20} {'land in abnormal window':>24}")
    rows = []
    best, best_rate = 0, -1.0
    for h in sorted(offsets, key=abs):          # ties go to the smallest offset (0 first)
        s = slots(logs, h)
        s = s[(s["window"] >= t0) & (s["window"] < t1)]
        hits = sum(k in abnormal for k in zip(s["server"], s["window"]))
        rate = hits / len(s) if len(s) else 0.0
        rows.append((h, len(s), hits, rate))
        if rate > best_rate:
            best, best_rate = h, rate
    for h, n, hits, rate in sorted(rows):
        print(f"{h:>8} {n:>20} {hits:>14} ({rate:5.1%})")
    print(f"best offset: {best} h\n")
    return best


def label(windows: pd.DataFrame, logs: pd.DataFrame, offset_h: float) -> pd.DataFrame:
    s = slots(logs, offset_h)
    agg = s.groupby(["server", "window"]).agg(
        attack_events=("attack_type", "size"),
        attack_type=("attack_type", lambda x: x.value_counts().index[0])).reset_index()
    w = windows.merge(agg, on=["server", "window"], how="left")
    w["attack_events"] = w["attack_events"].fillna(0).astype(int)
    w["attack_type"] = w["attack_type"].fillna("normal")
    w["label"] = (w["attack_events"] > 0).astype(int)
    return w


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--offset-hours", type=float, default=None,
                    help="force an offset; default: use the alignment check's best (expected 0)")
    args = ap.parse_args()

    attack = pd.read_csv(ATTACK_WINDOWS)
    benign = pd.read_csv(BENIGN_WINDOWS)
    logs = load_logs()
    print(f"attack logs: {len(logs)} attack messages from {logs['log_file'].nunique()} files\n")

    best = alignment_check(attack, logs, offsets=range(-6, 7))
    offset = best if args.offset_hours is None else args.offset_hours

    attack = label(attack, logs, offset).assign(capture="substation-1")
    benign = benign.assign(attack_events=0, attack_type="normal", label=0, capture="benign")
    allw = pd.concat([benign, attack], ignore_index=True)
    allw.to_csv(OUT, index=False)

    print(f"LABELS (offset {offset} h) -> {OUT.name}")
    print(allw.groupby(["capture", "label"]).size().unstack(fill_value=0).to_string(), "\n")
    print("attack windows by type:")
    print(attack[attack["label"] == 1]["attack_type"].value_counts().to_string(), "\n")

    a = attack.assign(hour=pd.to_datetime(attack["window"], unit="s", utc=True).dt.strftime("%H"))
    print("substation-1 by UTC hour (normal / attack windows) - used to choose the time split:")
    print(a.groupby(["hour", "label"]).size().unstack(fill_value=0).T.to_string(), "\n")

    ab = looks_abnormal(attack)
    print("label sanity check:")
    print(f"  attack windows that look abnormal: {int((ab & (attack['label'] == 1)).sum())}"
          f" / {int((attack['label'] == 1).sum())}")
    print(f"  normal windows that look abnormal: {int((ab & (attack['label'] == 0)).sum())}"
          f" / {int((attack['label'] == 0).sum())}")