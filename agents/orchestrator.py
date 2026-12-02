"""Orchestrator: runs the SOC pipeline with a human approval gate.

Triage -> false_positive: propose close
       -> otherwise: Investigator -> Response Advisor
-> Safety Reviewer -> human approval -> run record (audit trail).
The system never executes an action; approved actions go to the operator.

  uv run python -m agents.orchestrator A2-length          stub agents, no LLM
  uv run python -m agents.orchestrator A2-length --live   real triage + investigator
  add --yes to approve every action that passed the safety review (demo only)
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from agents.contracts import Action, Advice
from agents.safety_reviewer import review_plan
from core.tracing import log_event
from eval.alerts import load_alert

RUNS = Path(__file__).resolve().parents[1] / "runs"


def record_step(record, name, output):
    record["steps"].append({"step": name, "at": datetime.now(timezone.utc).isoformat(),
                            "output": output})
    log_event("pipeline_step", run_id=record["run_id"], step=name)
    print(f"[pipeline] {name} done")


def cli_approver(advice, review, auto_yes=False):
    print("\n================ HUMAN APPROVAL ================")
    print("Summary:", advice["summary"])
    for w in review["plan_warnings"]:
        print("PLAN WARNING:", w)
    decisions = []
    for a, r in zip(advice["actions"], review["items"]):
        print(f"\n> {a['action']} on {a['target_ip']}  [{a['urgency']}]")
        print(f"  why: {a['reason']}")
        if r["status"] == "blocked":
            print(f"  BLOCKED ({r['rule']}): {r['reason']}  -> cannot be approved")
            decisions.append({**a, "decision": "blocked", "rule": r["rule"]})
            continue
        for w in r["warnings"]:
            print("  WARNING:", w)
        answer = "y" if auto_yes else input("  approve? [y/n]: ").strip().lower()
        decisions.append({**a, "decision": "approved" if answer == "y" else "rejected"})
    return decisions


def run_pipeline(alert_id, live=False, auto_yes=False):
    alert = load_alert(alert_id)
    record = {"run_id": f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{alert_id}",
              "alert_id": alert_id, "alert": alert,
              "mode": "live" if live else "stub", "steps": []}
    print(f"ALERT {alert_id} ({record['mode']} mode):\n{alert}\n")

    # Step 1: triage
    if live:
        from agents.investigator import investigate
        from agents.triage import triage
        tri = triage(alert)[0]
    else:
        from agents.stubs import stub_advice, stub_investigation, stub_triage
        tri = stub_triage(alert_id, alert)
    record_step(record, "triage", tri.model_dump())

    # Routing: false positives take the short path; everything else is investigated
    if tri.verdict == "false_positive":
        target = tri.target_ips[0] if tri.target_ips else "unknown"
        advice = Advice(summary="Triage found the activity matches normal behaviour.",
                        actions=[Action(action="close_alert", target_ip=target,
                                        urgency="routine", reason=tri.reason)])
    else:
        inv = investigate(alert)[0] if live else stub_investigation(alert_id)
        record_step(record, "investigation", inv.model_dump())
        from agents.stubs import stub_advice          # L5.2: real Response Advisor
        advice = stub_advice(tri, inv)
    record_step(record, "advice", advice.model_dump())

    # Gate 1: code rules
    review = review_plan(advice, tri)
    record_step(record, "safety_review", review)

    # Gate 2: human
    decisions = cli_approver(advice.model_dump(), review, auto_yes)
    record_step(record, "human_decisions", decisions)

    RUNS.mkdir(exist_ok=True)
    path = RUNS / f"{record['run_id']}.json"
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")

    print("\n================ OUTCOME ================")
    for d in decisions:
        print(f"  {d['decision']:9} {d['action']} on {d['target_ip']}")
    print("No action was executed by the system. Approved actions go to the operator.")
    print(f"Run record: {path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("alert_id")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()
    run_pipeline(args.alert_id, live=args.live, auto_yes=args.yes)