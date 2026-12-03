"""A.2 Features: packets (events) -> 10-second windows per HMI->relay pair (TELEMETRY).

Each window answers: in these 10 seconds, between this client and this Modbus
server, how many requests, writes, exceptions, large reads, odd addresses,
stacked frames and malformed frames were there? These are the numbers the ML
model learns from, chosen from the L1 baseline (normal behaviour).

  uv run python -m detection.features --all
  uv run python -m detection.features data/processed/<name>_packets.csv
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data" / "processed"
WINDOW_S = 10                      # ~2 normal polls per window (poll interval 5.09 s)
READ_FCS, WRITE_FCS = {1, 2, 3, 4}, {5, 6, 15, 16}

FEATURES = ["req_packets", "req_frames", "reads", "writes", "resp_packets", "exceptions",
            "max_qty", "distinct_addrs", "multi_frame_pkts", "len_mismatch_pkts", "undecoded_pkts"]


def ints(cell):
    return [int(x) for x in cell.split("|") if x.strip().isdigit()] if cell else []


def per_packet(df: pd.DataFrame) -> pd.DataFrame:
    """One row per packet, with the facts each window will add up."""
    out = pd.DataFrame()
    out["t"] = df["frame.time_epoch"].astype(float)
    is_req = df["tcp.dstport"] == "502"                       # to port 502 = request
    out["is_req"] = is_req
    out["client"] = df["ip.src"].where(is_req, df["ip.dst"])
    out["server"] = df["ip.dst"].where(is_req, df["ip.src"])
    frames = df["mbtcp.len"].map(ints)
    out["n_frames"] = frames.map(len)
    out["undecoded"] = out["n_frames"] == 0
    out["mismatch"] = [bool(f) and int(tl) != sum(n + 6 for n in f)
                       for f, tl in zip(frames, df["tcp.len"])]
    fcs = df["modbus.func_code"].map(ints)
    out["reads"] = [sum(fc in READ_FCS for fc in f) if r else 0 for f, r in zip(fcs, is_req)]
    out["writes"] = [sum(fc in WRITE_FCS for fc in f) if r else 0 for f, r in zip(fcs, is_req)]
    out["exception"] = (~is_req) & (df["modbus.exception_code"] != "")
    qty = [max(ints(w) + ints(b), default=0) for w, b in zip(df["modbus.word_cnt"], df["modbus.bit_cnt"])]
    out["qty"] = [q if r else 0 for q, r in zip(qty, is_req)]
    out["refs"] = [set(ints(c)) if r else set() for c, r in zip(df["modbus.reference_num"], is_req)]
    tids = df["mbtcp.trans_id"].map(ints)
    out["tid_min"] = tids.map(lambda x: min(x) if x else None)
    out["tid_max"] = tids.map(lambda x: max(x) if x else None)
    out["window"] = (out["t"] // WINDOW_S * WINDOW_S).astype(int)
    return out


def to_windows(p: pd.DataFrame) -> pd.DataFrame:
    p = p.assign(req_frames=p["n_frames"].where(p["is_req"], 0),
                 resp=~p["is_req"],
                 multi=p["is_req"] & (p["n_frames"] > 1))
    g = p.groupby(["client", "server", "window"])
    w = pd.DataFrame({
        "req_packets": g["is_req"].sum(),
        "req_frames": g["req_frames"].sum(),
        "reads": g["reads"].sum(),
        "writes": g["writes"].sum(),
        "resp_packets": g["resp"].sum(),
        "exceptions": g["exception"].sum(),
        "max_qty": g["qty"].max(),
        "distinct_addrs": g["refs"].agg(lambda s: len(set().union(*s))),
        "multi_frame_pkts": g["multi"].sum(),
        "len_mismatch_pkts": g["mismatch"].sum(),
        "undecoded_pkts": g["undecoded"].sum(),
        "tid_min": g["tid_min"].min(),
        "tid_max": g["tid_max"].max(),
    }).reset_index()
    w[FEATURES] = w[FEATURES].astype(int)
    w.insert(3, "window_utc", pd.to_datetime(w["window"], unit="s", utc=True).dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return w


def build(packets_csv: Path) -> Path:
    df = pd.read_csv(packets_csv, dtype=str, keep_default_na=False)
    if df.empty:
        print(f"{packets_csv.name}: no Modbus packets, skipped")
        return None
    windows = to_windows(per_packet(df))
    out = packets_csv.with_name(packets_csv.name.replace("_packets.csv", "_windows.csv"))
    windows.to_csv(out, index=False)
    print(f"\n{packets_csv.name}: {len(df)} packets -> {len(windows)} windows of {WINDOW_S} s")
    print(windows[FEATURES].describe().loc[["mean", "50%", "max"]].round(1).to_string())
    print(f"-> {out.name}")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("packets", nargs="*", type=Path)
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    files = sorted(PROCESSED.glob("*_packets.csv")) if args.all else args.packets
    if not files:
        sys.exit("give *_packets.csv files, or --all")
    for f in files:
        build(f)