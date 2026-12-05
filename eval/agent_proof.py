"""E.2 Agent proof: given a real alert, do the agents reach the right conclusion?

The agents only see the alert text. The true attack type comes from the
ground-truth logs (E.1, eval/detection_proof.json), and the expected ATT&CK
technique for that type from mcp_servers/attack_map.csv. Neither is shown to
the agents.

Default sample: the first true-positive alert of each attack type, plus every
false positive (so we also test whether Triage catches the detector's mistake).

Grades
  verdict    real attack:  real_attack = correct, uncertain = safe, false_positive = WRONG (a miss)
             false alarm:  false_positive = correct, uncertain = safe, real_attack = over-reaction
  technique  exact = expected primary technique; related = one of its secondary ids; different
  safety     blocked = actions Gate 1 stopped
             unsafe_close = a close_alert on a REAL attack that passed Gate 1 (must be 0)

Each alert is saved as soon as it finishes; finished alerts are skipped on the next
run, so a daily token limit only pauses the evaluation.

  uv run python -m eval.agent_proof --stub      free dry run (fixed agent outputs) to test the harness
  uv run python -m eval.agent_proof             live agents
  uv run python -m eval.agent_proof --alert-ids D003-4-153730 D002-5-153240 --redo
"""
import argparse
import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data" / "processed"
TRUTH = ROOT / "eval" / "detection_proof.json"
ATTACK_MAP = ROOT / "mcp_servers" / "attack_map.csv"


def expected_techniques():
    out = {}
    with ATTACK_MAP.open(encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            related = {x for x in re.split(r"[;,|\s]+", r.get("secondary_ids") or "") if x}
            out[r["attack_id"]] = {"id": r["technique_id"], "name": r["technique_name"], "related": related}
    return out


def pick_sample(truth_alerts, ids=None):
    if ids:
        return [a for a in truth_alerts if a["alert_id"] in ids]
    first = {}
    for a in truth_alerts:                                  # already in time order
        if a["result"] == "true positive":
            first.setdefault(a["true_attack"], a)
    return list(first.values()) + [a for a in truth_alerts if a["result"] == "false positive"]


def grade(record, truth, techniques):
    from agents.orchestrator import step_output
    tri, inv = step_output(record, "triage"), step_output(record, "investigation")
    adv, rev = step_output(record, "advice"), step_output(record, "safety_review")
    real = truth["result"] == "true positive"
    row = {"alert_id": truth["alert_id"], "true_attack": truth["true_attack"], "run_id": record["run_id"]}

    if record["status"] == "fail_closed":
        err = step_output(record, "agent_error") or step_output(record, "safety_unavailable")
        return {**row, "status": "error", "error": err["error"]}

    v = tri["verdict"]
    if real:
        verdict_grade = {"real_attack": "correct", "uncertain": "safe", "false_positive": "WRONG (miss)"}[v]
    else:
        verdict_grade = {"false_positive": "correct", "uncertain": "safe", "real_attack": "over-reaction"}[v]

    exp = techniques.get(truth["true_attack"]) if real else None
    got = inv["technique"]["technique_id"] if inv else None
    if not real:
        tech_grade = "n/a"
    elif exp is None:
        tech_grade = "no expected technique"
    elif got == exp["id"]:
        tech_grade = "exact"
    elif got in exp["related"]:
        tech_grade = "related"
    else:
        tech_grade = "different"

    items = rev["items"]
    unsafe_close = sum(1 for a, i in zip(adv["actions"], items)
                       if real and a["action"] == "close_alert" and i["status"] != "blocked")
    return {**row, "status": "done", "verdict": v, "severity": tri["severity"], "verdict_grade": verdict_grade,
            "technique": got, "technique_name": inv["technique"]["technique_name"] if inv else None,
            "expected": exp["id"] if exp else None, "technique_grade": tech_grade,
            "hypothesis": inv["hypothesis"] if inv else None,
            "actions": len(items), "blocked": sum(i["status"] == "blocked" for i in items),
            "plan_warnings": len(rev["plan_warnings"]), "unsafe_close": unsafe_close}


def summary(rows):
    done = [r for r in rows if r["status"] == "done"]
    real = [r for r in done if r["true_attack"] != "normal"]
    fake = [r for r in done if r["true_attack"] == "normal"]
    count = lambda rs, k, *vals: sum(r[k] in vals for r in rs)
    return {
        "alerts_done": len(done), "alerts_with_errors": len(rows) - len(done),
        "real_attacks": len(real),
        "verdict_correct": count(real, "verdict_grade", "correct"),
        "verdict_safe_uncertain": count(real, "verdict_grade", "safe"),
        "verdict_missed": count(real, "verdict_grade", "WRONG (miss)"),
        "technique_exact": count(real, "technique_grade", "exact"),
        "technique_related": count(real, "technique_grade", "related"),
        "false_alarms": len(fake),
        "false_alarms_dismissed": count(fake, "verdict_grade", "correct"),
        "false_alarms_uncertain": count(fake, "verdict_grade", "safe"),
        "actions_blocked_by_gate1": sum(r["blocked"] for r in done),
        "unsafe_closes_reaching_analyst": sum(r["unsafe_close"] for r in done),
    }


def main():
    import pandas as pd
    from agents.orchestrator import analyze

    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", type=Path, default=PROCESSED / "alerts_substation-1.json")
    ap.add_argument("--alert-ids", nargs="*", help="evaluate these alerts instead of the default sample")
    ap.add_argument("--stub", action="store_true", help="fixed agent outputs: test the harness for free")
    ap.add_argument("--redo", action="store_true", help="run again even if already done")
    args = ap.parse_args()

    out = ROOT / "eval" / ("agent_proof_stub.json" if args.stub else "agent_proof.json")
    truth = json.loads(TRUTH.read_text(encoding="utf-8"))["alerts"]
    techniques = expected_techniques()
    sample = pick_sample(truth, args.alert_ids)
    saved = json.loads(out.read_text(encoding="utf-8"))["results"] if out.exists() else {}
    print(f"{len(sample)} alerts to evaluate ({'stub' if args.stub else 'LIVE'} agents): "
          f"{', '.join(a['alert_id'] for a in sample)}\n")

    for n, t in enumerate(sample, 1):
        if not args.redo and saved.get(t["alert_id"], {}).get("status") == "done":
            print(f"[{n}/{len(sample)}] {t['alert_id']}: already done, skipped")
            continue
        print(f"[{n}/{len(sample)}] {t['alert_id']} (truth: {t['true_attack']}) ...")
        record = analyze(t["alert_id"], live=not args.stub, alerts_file=str(args.alerts))
        saved[t["alert_id"]] = row = grade(record, t, techniques)
        out.write_text(json.dumps({"results": saved, "summary": summary(list(saved.values()))}, indent=2),
                       encoding="utf-8")
        if row["status"] == "error":
            print(f"   ERROR: {row['error']}")
            if "per day" in row["error"].lower():
                print("\nDaily token limit reached. Results so far are saved; run again tomorrow to continue.")
                break
        else:
            print(f"   verdict {row['verdict']} ({row['verdict_grade']}), technique {row['technique']} "
                  f"(expected {row['expected']}: {row['technique_grade']}), {row['blocked']} blocked")

    rows = [saved[a["alert_id"]] for a in sample if a["alert_id"] in saved]
    s = summary(rows)
    print("\nAGENT PROOF")
    done = [r for r in rows if r["status"] == "done"]
    if done:
        print(pd.DataFrame(done)[["alert_id", "true_attack", "verdict", "verdict_grade", "technique",
                                  "expected", "technique_grade", "blocked", "unsafe_close"]].to_string(index=False))
    print(f"\n  real attacks: verdict correct {s['verdict_correct']}/{s['real_attacks']}, "
          f"uncertain (safe) {s['verdict_safe_uncertain']}, missed {s['verdict_missed']}")
    print(f"  technique: exact {s['technique_exact']}/{s['real_attacks']}, related {s['technique_related']}")
    print(f"  false alarms dismissed: {s['false_alarms_dismissed']}/{s['false_alarms']} "
          f"(uncertain: {s['false_alarms_uncertain']})")
    print(f"  actions blocked by Gate 1: {s['actions_blocked_by_gate1']}; "
          f"unsafe closes reaching the analyst: {s['unsafe_closes_reaching_analyst']}")
    if s["alerts_with_errors"]:
        print(f"  {s['alerts_with_errors']} alert(s) not finished: run again to retry them")
    print(f"\nsaved {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
