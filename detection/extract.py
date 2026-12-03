"""A.1 Extract: Modbus/TCP packets -> one CSV row per packet (the raw EVENTS).

Uses tshark, Wireshark's command-line tool. TCP reassembly is turned OFF on
purpose: each packet is kept exactly as it was sent, so a frame whose length
field does not match its bytes stays visible (length manipulation, payload
injection). With reassembly on, tshark would hide those frames.

Each run also writes a manifest: SHA-256 of the capture and of the CSV, the
tshark version and the exact command, so the step is reproducible and the
evidence can be verified later.

  uv run python -m detection.extract --all
  uv run python -m detection.extract "path/to/capture.pcap"
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw" / "Modbus Dataset"
OUT = ROOT / "data" / "processed"

FIELDS = [
    "frame.number", "frame.time_epoch",          # which packet, when (UTC epoch)
    "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
    "tcp.stream", "tcp.len",                     # TCP conversation, payload bytes
    "mbtcp.trans_id", "mbtcp.len", "mbtcp.unit_id",   # MBAP header (one per Modbus frame)
    "modbus.func_code", "modbus.reference_num",  # what was asked, at which address
    "modbus.word_cnt", "modbus.bit_cnt",         # how many registers / coils
    "modbus.exception_code",                     # error reply from the device
]
DISPLAY_FILTER = "tcp.port == 502 && tcp.len > 0"   # Modbus packets that carry data
PREFS = ["-o", "tcp.desegment_tcp_streams:FALSE", "-o", "mbtcp.desegment:FALSE"]


def find_tshark():
    for c in (os.getenv("TSHARK"), shutil.which("tshark"),
              r"C:\Program Files\Wireshark\tshark.exe"):
        if c and Path(c).exists():
            return c
    sys.exit("tshark not found: install Wireshark or set TSHARK to tshark's full path")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc(epoch: str) -> str:
    return datetime.fromtimestamp(float(epoch), timezone.utc).isoformat(timespec="milliseconds")


def summarize(csv_path: Path) -> dict:
    rows, first, last, undecoded, mismatches, exceptions = 0, None, None, 0, 0, 0
    pairs, funcs = Counter(), Counter()
    with csv_path.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            rows += 1
            first = first or r["frame.time_epoch"]
            last = r["frame.time_epoch"]
            pairs[f'{r["ip.src"]} -> {r["ip.dst"]}'] += 1
            if not r["mbtcp.len"]:
                undecoded += 1
                continue
            frames = [int(x) for x in r["mbtcp.len"].split("|")]
            if int(r["tcp.len"]) != sum(n + 6 for n in frames):   # 6 = MBAP bytes before "length"
                mismatches += 1
            funcs.update(r["modbus.func_code"].split("|"))
            exceptions += bool(r["modbus.exception_code"])
    return {
        "packets": rows,
        "first_utc": utc(first) if first else None,
        "last_utc": utc(last) if last else None,
        "top_pairs": dict(pairs.most_common(8)),
        "function_codes": dict(sorted(funcs.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 999)),
        "exception_replies": exceptions,
        "length_mismatch_packets": mismatches,
        "undecoded_packets": undecoded,
    }


def extract(pcap: Path, tshark: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f"{pcap.stem}_packets.csv"
    cmd = [tshark, "-r", str(pcap), "-n", *PREFS, "-Y", DISPLAY_FILTER,
           "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
           "-E", "occurrence=a", "-E", "aggregator=|"]
    for field in FIELDS:
        cmd += ["-e", field]

    print(f"extracting {pcap.name} ...")
    with out.open("w", encoding="utf-8", newline="") as fh:
        result = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        sys.exit(f"tshark failed on {pcap.name}: {result.stderr.strip()[:300]}")

    summary = summarize(out)
    version = subprocess.run([tshark, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    manifest = {
        "source": str(pcap), "source_sha256": sha256(pcap),
        "output": str(out), "output_sha256": sha256(out),
        "tshark": version, "command": subprocess.list2cmdline(cmd),
        "extracted_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **summary,
    }
    out.with_suffix(".manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print(f"  packets: {summary['packets']}   {summary['first_utc']}  ->  {summary['last_utc']}")
    print(f"  function codes: {summary['function_codes']}")
    print(f"  exception replies: {summary['exception_replies']}   "
          f"length mismatches: {summary['length_mismatch_packets']}   "
          f"undecoded: {summary['undecoded_packets']}")
    print(f"  top pairs: {summary['top_pairs']}")
    print(f"  -> {out.name}  (+ manifest)")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps", nargs="*", type=Path)
    ap.add_argument("--all", action="store_true", help="every .pcap under data/raw/Modbus Dataset")
    args = ap.parse_args()
    pcaps = sorted(RAW.rglob("*.pcap")) if args.all else args.pcaps
    if not pcaps:
        sys.exit("give one or more .pcap paths, or --all")
    tshark = find_tshark()
    for p in pcaps:
        extract(p, tshark)