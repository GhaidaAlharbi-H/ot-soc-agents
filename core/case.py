"""Phase B: turn one pipeline run into a closed IR case.

cases/<run_id>/
  case_report.md   what a responder or auditor reads
  case.json        the same content, structured
  custody.log      chain of custody: who handled which evidence, when, with its SHA-256
  run_record.json  the orchestrator's full record (copy)

Evidence integrity: each evidence file is hashed (SHA-256) again now and compared
with the hash recorded when it was first extracted. A mismatch is reported.
"""
import csv
import getpass
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"
PROCESSED = ROOT / "data" / "processed"
ATTACK_MAP = ROOT / "mcp_servers" / "attack_map.csv"
MEASURES = ["req_frames", "writes", "exceptions", "max_qty", "distinct_addrs",
            "multi_frame_pkts", "len_mismatch_pkts", "undecoded_pkts"]


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def step(record, name):
    return next((s for s in record["steps"] if s["step"] == name), None)


# ---- B.1 evidence --------------------------------------------------------------
def evidence_items(record):
    """Capture, packets, windows and alerts files behind a detected alert, plus the run record."""
    items = []
    alerts_file = record.get("alerts_file")
    if alerts_file:
        stem = Path(alerts_file).name.removeprefix("alerts_").removesuffix(".json")
        manifest_path = PROCESSED / f"{stem}_packets.manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        if manifest.get("source"):
            items.append(("capture", Path(manifest["source"]), manifest.get("source_sha256"),
                          manifest.get("extracted_utc")))
        items.append(("packets (events)", PROCESSED / f"{stem}_packets.csv",
                      manifest.get("output_sha256"), manifest.get("extracted_utc")))
        items.append(("windows (telemetry)", PROCESSED / f"{stem}_windows.csv", None, None))
        items.append(("alerts", Path(alerts_file), None, None))
    return items


def verify(items):
    rows = []
    for kind, path, recorded, acquired in items:
        actual = sha256(path) if path.exists() else None
        status = ("missing" if actual is None else
                  "not recorded at acquisition" if recorded is None else
                  "verified" if actual == recorded else "MISMATCH")
        rows.append({"kind": kind, "file": path.name, "sha256": actual,
                     "recorded_sha256": recorded, "integrity": status, "acquired_utc": acquired})
    return rows


# ---- B.2 findings --------------------------------------------------------------
def attack_timeline(record):
    det = record.get("detection")
    if not det:
        return [{"utc": "-", "event": record["alert"]}]
    stem = Path(record["alerts_file"]).name.removeprefix("alerts_").removesuffix(".json")
    windows_csv = PROCESSED / f"{stem}_windows.csv"
    wanted = {int(w) for w in det["windows"]}
    rows = []
    if windows_csv.exists():
        with windows_csv.open(encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["server"] == det["server"] and int(r["window"]) in wanted:
                    odd = [f"{m}={r[m]}" for m in MEASURES
                           if (m == "req_frames" and int(r[m]) > 15) or (m == "max_qty" and int(r[m]) > 1)
                           or (m == "distinct_addrs" and int(r[m]) > 4)
                           or (m not in ("req_frames", "max_qty", "distinct_addrs") and int(r[m]) > 0)]
                    rows.append({"utc": r["window_utc"],
                                 "event": f"{r['client']} -> {r['server']} (10 s window): "
                                          f"{', '.join(odd) or 'no abnormal measurement'}"})
    return sorted(rows, key=lambda x: x["utc"]) or [{"utc": det["start_utc"], "event": record["alert"]}]


def attack_mapping(record):
    inv = step(record, "investigation")
    if not inv:
        return []
    tech = inv["output"]["technique"]
    tactic = ""
    if ATTACK_MAP.exists():
        with ATTACK_MAP.open(encoding="utf-8-sig", newline="") as f:
            tactic = next((r["tactic"] for r in csv.DictReader(f)
                           if r["technique_id"] == tech["technique_id"]), "")
    evidence = "; ".join(x["fact"] for x in inv["output"]["findings"][:4])
    return [{"technique_id": tech["technique_id"], "technique": tech["technique_name"],
             "tactic": tactic, "mapping_confidence": tech["mapping_confidence"],
             "evidence": evidence}]


def iocs(record):
    det, tri = record.get("detection"), step(record, "triage")
    out = []
    if det:
        out += [{"type": "source IP (Modbus client)", "value": det["client"]},
                {"type": "target IP (Modbus server)", "value": det["server"]},
                {"type": "protocol / port", "value": "Modbus/TCP, TCP 502"},
                {"type": "time range (UTC)", "value": f"{det['start_utc']} -> {det['end_utc']}"},
                {"type": "behaviour", "value": ", ".join(det["rules_fired"]) or "ML score only"}]
        if det.get("tid_min") is not None:
            out.append({"type": "Modbus transaction IDs", "value": f"{det['tid_min']}-{det['tid_max']}"})
    elif tri:
        out += [{"type": "source IP", "value": ", ".join(tri["output"]["source_ips"])},
                {"type": "target IP", "value": ", ".join(tri["output"]["target_ips"])}]
    return out


def response_timeline(record):
    rows = []
    for s in record["steps"]:
        o, name = s["output"], s["step"]
        if name == "triage":
            text = f"Triage: {o['verdict']}, severity {o['severity']}"
        elif name == "investigation":
            text = f"Investigation: {o['technique']['technique_id']} ({o['technique']['mapping_confidence']}), hypothesis {o['hypothesis']}"
        elif name == "advice":
            text = f"Response Advisor: {len(o['actions'])} actions recommended"
        elif name == "safety_review":
            blocked = sum(i["status"] == "blocked" for i in o["items"])
            text = f"Safety Reviewer: {blocked} blocked, {len(o['items']) - blocked} passed to the human"
        elif name == "human_decisions":
            counts = {}
            for d in o:
                counts[d["decision"]] = counts.get(d["decision"], 0) + 1
            text = "Human decisions: " + ", ".join(f"{v} {k}" for k, v in counts.items())
        elif name == "final_check":
            text = f"Final check: {len(o['warnings'])} warnings, plan {'confirmed' if o['confirmed'] else 'NOT confirmed'}"
        elif name == "safety_unavailable":
            text = "Safety Reviewer unreachable: FAIL CLOSED, nothing approved"
        elif name == "agent_error":
            text = f"Agent error: FAIL CLOSED, nothing approved ({o['error'][:120]})"
        else:
            text = name
        rows.append({"utc": s["at"][:19] + "Z", "event": text})
    return rows


def decisions(record):
    d = step(record, "human_decisions")
    return d["output"] if d else []


# ---- B.3 report ----------------------------------------------------------------
def table(rows, cols):
    if not rows:
        return "_none_\n"
    out = "| " + " | ".join(cols) + " |\n|" + "---|" * len(cols) + "\n"
    for r in rows:
        out += "| " + " | ".join(str(r.get(c, "")).replace("|", "/") for c in cols) + " |\n"
    return out


def build_case(record: dict, record_path: Path) -> Path:
    case_dir = CASES / record["run_id"]
    case_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(record_path, case_dir / "run_record.json")

    tri, inv, final = step(record, "triage"), step(record, "investigation"), step(record, "final_check")
    unavailable, agent_error = step(record, "safety_unavailable"), step(record, "agent_error")
    outcome = ("FAIL CLOSED (safety review unavailable)" if unavailable else
               "FAIL CLOSED (agent error, nothing approved)" if agent_error else
               "plan confirmed, handed to operator" if final and final["output"]["confirmed"] else
               "plan NOT confirmed")
    evidence = verify(evidence_items(record) + [("run record", case_dir / "run_record.json", None, None)])
    case = {
        "case_id": record["run_id"], "closed_utc": now(), "mode": record["mode"],
        "safety": record.get("safety", "local"), "alert": record["alert"],
        "detection": record.get("detection"),
        "triage": tri["output"] if tri else None,
        "hypothesis": inv["output"]["hypothesis"] if inv else None,
        "outcome": outcome,
        "attack_timeline": attack_timeline(record),
        "attack_mapping": attack_mapping(record),
        "iocs": iocs(record),
        "response_timeline": response_timeline(record),
        "decisions": decisions(record),
        "evidence": evidence,
    }
    (case_dir / "case.json").write_text(json.dumps(case, indent=2), encoding="utf-8")

    actor = getpass.getuser()
    with (case_dir / "custody.log").open("a", encoding="utf-8") as log:
        for e in evidence:
            if e["acquired_utc"]:
                log.write(f"{e['acquired_utc']} | ACQUIRED | detection.extract | {e['file']} | sha256={e['recorded_sha256']}\n")
        for e in evidence:
            action = "HASHED (first record)" if e["integrity"] == "not recorded at acquisition" \
                else f"VERIFIED ({e['integrity']})"
            log.write(f"{case['closed_utc']} | {action} | {actor} | {e['file']} | sha256={e['sha256']}\n")
        log.write(f"{case['closed_utc']} | CASE CLOSED | {actor} | {record['run_id']} | outcome: {outcome}\n")

    det = case["detection"] or {}
    md = [f"# Case {case['case_id']}\n",
          f"_Closed {case['closed_utc']} by {actor} · mode: {case['mode']} · safety: {case['safety']}_\n",
          "## Summary\n",
          table([
              {"field": "Alert", "value": det.get("alert_id", record["alert_id"])},
              {"field": "Source → target", "value": f"{det.get('client', '?')} → {det.get('server', '?')}"},
              {"field": "Detected by", "value": f"{det.get('detector', 'hand-written alert')}"
                                                 f"{' (ML score ' + str(det['ml_score']) + ')' if det else ''}"},
              {"field": "Triage", "value": f"{tri['output']['verdict']}, {tri['output']['severity']}" if tri else "-"},
              {"field": "Hypothesis", "value": case["hypothesis"] or "-"},
              {"field": "Outcome", "value": outcome}], ["field", "value"]),
          f"\n**Alert text:** {record['alert']}\n",
          "\n## Attack timeline (UTC)\n", table(case["attack_timeline"], ["utc", "event"]),
          "\n## MITRE ATT&CK for ICS\n", table(case["attack_mapping"],
                                               ["technique_id", "technique", "tactic", "mapping_confidence", "evidence"]),
          "\n## Indicators of compromise\n", table(case["iocs"], ["type", "value"]),
          "\n## Response timeline (UTC)\n", table(case["response_timeline"], ["utc", "event"]),
          "\n## Decisions\n", table(case["decisions"], ["action", "target_ip", "urgency", "decision", "rule"]),
          "\n## Evidence and integrity\n", table(evidence, ["kind", "file", "integrity", "sha256"]),
          "\n## Evidence tiers\n",
          "- **Events**: raw Modbus packets (packets file above).\n"
          "- **Telemetry**: 10-second window measurements (windows file; attack timeline).\n"
          "- **Evidence**: findings validated by the agents, the safety rules and the human (ATT&CK, decisions).\n",
          "\nChain of custody: `custody.log` in this folder.\n"]
    if record["mode"] == "stub":
        md.append("\n> **Note:** stub mode. Agent outputs are fixed test values, not real analysis.\n")
    (case_dir / "case_report.md").write_text("".join(md), encoding="utf-8")
    return case_dir


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="rebuild a case from a saved run record")
    ap.add_argument("record", type=Path)
    p = ap.parse_args().record
    print(build_case(json.loads(p.read_text(encoding="utf-8")), p))
