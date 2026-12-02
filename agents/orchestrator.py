"""Orchestrator: runs the SOC pipeline with a human approval gate.

Triage -> false_positive: propose close
       -> otherwise: Investigator -> Response Advisor
-> Gate 1: Safety Reviewer (AI plan) -> Gate 2: human -> Gate 3: final check (human's plan)
-> run record (audit trail). The system never executes an action.

  uv run python -m agents.orchestrator A2-length          stub agents, no LLM
  uv run python -m agents.orchestrator A2-length --live   all real agents
  add --yes to approve every action that passed the safety review (demo only)
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from agents.contracts import Action, Advice
from agents.safety_reviewer import review_decisions, review_plan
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


def final_check(decisions, triage, auto_yes=False):
    warnings = review_decisions(decisions, triage)
    if not warnings:
        return {"warnings": [], "confirmed": True}
    print("\n================ FINAL CHECK ================")
    for w in warnings:
        print("WARNING:", w)
    confirmed = auto_yes or input("Confirm this final plan anyway? [y/n]: ").strip().lower() == "y"
    return {"warnings": warnings, "confirmed": confirmed}


def run_pipeline(alert_id, live=False, auto_yes=False):
    alert = load_alert(alert_id)
    record = {"run_id": f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{alert_id}",
              "alert_id": alert_id, "alert": alert,
              "mode": "live" if live else "stub", "steps": []}
    print(f"ALERT {alert_id} ({record['mode']} mode):\n{alert}\n")

    # Pick real agents or stubs: same contracts, so the flow below is identical
    if live:
        from agents.investigator import investigate
        from agents.response_advisor import advise
        from agents.triage import triage
        run_triage = lambda: triage(alert)[0]
        run_investigation = lambda: investigate(alert)[0]
        run_advice = lambda tri, inv: advise(alert, tri, inv)
    else:
        from agents.stubs import stub_advice, stub_investigation, stub_triage
        run_triage = lambda: stub_triage(alert_id, alert)
        run_investigation = lambda: stub_investigation(alert_id)
        run_advice = stub_advice

    # Step 1: triage
    tri = run_triage()
    record_step(record, "triage", tri.model_dump())

    # Routing: false positives take the short path; everything else is investigated
    if tri.verdict == "false_positive":
        target = tri.target_ips[0] if tri.target_ips else "unknown"
        advice = Advice(summary="Triage found the activity matches normal behaviour.",
                        actions=[Action(action="close_alert", target_ip=target,
                                        urgency="routine", reason=tri.reason)])
    else:
        inv = run_investigation()
        record_step(record, "investigation", inv.model_dump())
        advice = run_advice(tri, inv)
    record_step(record, "advice", advice.model_dump())

    # Gate 1: code rules on the AI's plan
    review = review_plan(advice, tri)
    record_step(record, "safety_review", review)

    # Gate 2: human decides each action
    decisions = cli_approver(advice.model_dump(), review, auto_yes)
    record_step(record, "human_decisions", decisions)

    # Gate 3: code rules on the human's final plan
    final = final_check(decisions, tri, auto_yes)
    record_step(record, "final_check", final)

    RUNS.mkdir(exist_ok=True)
    path = RUNS / f"{record['run_id']}.json"
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")

    print("\n================ OUTCOME ================")
    for d in decisions:
        print(f"  {d['decision']:9} {d['action']} on {d['target_ip']}")
    if final["confirmed"]:
        print("Final plan confirmed. Approved actions go to the operator.")
    else:
        print("Final plan NOT confirmed. Nothing goes to the operator; revise the decisions.")
    print("No action was executed by the system.")
    print(f"Run record: {path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("alert_id")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()
    run_pipeline(args.alert_id, live=args.live, auto_yes=args.yes)