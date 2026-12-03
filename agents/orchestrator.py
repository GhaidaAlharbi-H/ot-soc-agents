"""Orchestrator: runs the SOC pipeline with a human approval gate.

Triage -> false_positive: propose close
       -> otherwise: Investigator -> Response Advisor
-> Gate 1: Safety Reviewer (AI plan) -> Gate 2: human -> Gate 3: final check (human's plan)
-> run record (audit trail). The system never executes an action.

  uv run python -m agents.orchestrator A2-length                   stub agents, no LLM
  uv run python -m agents.orchestrator A2-length --live            all real agents
  uv run python -m agents.orchestrator A2-length --remote-safety   Safety Reviewer over A2A
  uv run python -m agents.orchestrator D002-5-153240 --alerts data/processed/alerts_substation-1.json
                                                                   a DETECTED alert (Phase A)
  add --yes to approve every action that passed the safety review (demo only)
Every run ends by closing a case in cases/<run_id>/ (Phase B).
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from agents.contracts import Action, Advice
from core.a2a_safety import SafetyUnavailable
from core.case import build_case
from core.tracing import log_event
from eval.alerts import load_alert

RUNS = Path(__file__).resolve().parents[1] / "runs"


def record_step(record, name, output):
    record["steps"].append({"step": name, "at": datetime.now(timezone.utc).isoformat(),
                            "output": output})
    log_event("pipeline_step", run_id=record["run_id"], step=name)
    print(f"[pipeline] {name} done")


def save_record(record):
    RUNS.mkdir(exist_ok=True)
    path = RUNS / f"{record['run_id']}.json"
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return path


def pick_safety(remote):
    """Local rules (same process) or the independent A2A Safety Reviewer."""
    if remote:
        from core.a2a_safety import remote_review_decisions, remote_review_plan
        return remote_review_plan, remote_review_decisions
    from agents.safety_reviewer import review_decisions, review_plan
    return review_plan, review_decisions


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


def final_check(decisions, triage, review_decisions, auto_yes=False):
    warnings = review_decisions(decisions, triage)
    if not warnings:
        return {"warnings": [], "confirmed": True}
    print("\n================ FINAL CHECK ================")
    for w in warnings:
        print("WARNING:", w)
    confirmed = auto_yes or input("Confirm this final plan anyway? [y/n]: ").strip().lower() == "y"
    return {"warnings": warnings, "confirmed": confirmed}


def load_detected(alert_id, alerts_file):
    alerts = json.loads(Path(alerts_file).read_text(encoding="utf-8"))
    found = next((a for a in alerts if a["alert_id"] == alert_id), None)
    if found is None:
        raise SystemExit(f"alert {alert_id} not in {alerts_file}; ids: {[a['alert_id'] for a in alerts][:10]} ...")
    return found


def run_pipeline(alert_id, live=False, auto_yes=False, remote_safety=False, alerts_file=None):
    detection = load_detected(alert_id, alerts_file) if alerts_file else None
    alert = detection["text"] if detection else load_alert(alert_id)
    record = {"run_id": f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{alert_id}",
              "alert_id": alert_id, "alert": alert,
              "mode": "live" if live else "stub",
              "safety": "remote-a2a" if remote_safety else "local", "steps": []}
    if detection:
        record["detection"] = {k: v for k, v in detection.items() if k != "text"}
        record["alerts_file"] = str(Path(alerts_file))
    print(f"ALERT {alert_id} ({record['mode']} mode, {record['safety']} safety):\n{alert}\n")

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
    review_plan, review_decisions = pick_safety(remote_safety)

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

    try:
        # Gate 1: code rules on the AI's plan
        review = review_plan(advice, tri)
        record_step(record, "safety_review", review)

        # Gate 2: human decides each action
        decisions = cli_approver(advice.model_dump(), review, auto_yes)
        record_step(record, "human_decisions", decisions)

        # Gate 3: code rules on the human's final plan
        final = final_check(decisions, tri, review_decisions, auto_yes)
        record_step(record, "final_check", final)
    except SafetyUnavailable as e:
        # Fail closed: without a safety review, nothing can be approved
        record_step(record, "safety_unavailable", {"error": str(e)})
        path = save_record(record)
        print("\n================ STOPPED: FAIL CLOSED ================")
        print(f"Safety review unavailable: {e}")
        print("Nothing was approved and nothing goes to the operator.")
        print(f"Run record: {path}")
        print(f"Case closed: {build_case(record, path)}")
        return

    path = save_record(record)
    print("\n================ OUTCOME ================")
    for d in decisions:
        print(f"  {d['decision']:9} {d['action']} on {d['target_ip']}")
    if final["confirmed"]:
        print("Final plan confirmed. Approved actions go to the operator.")
    else:
        print("Final plan NOT confirmed. Nothing goes to the operator; revise the decisions.")
    print("No action was executed by the system.")
    print(f"Run record: {path}")
    print(f"Case closed: {build_case(record, path)}  (case_report.md, custody.log)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("alert_id")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--remote-safety", action="store_true",
                    help="use the Safety Reviewer A2A service (start it first)")
    ap.add_argument("--alerts", help="alerts file from detection.detect (for D... alert ids)")
    args = ap.parse_args()
    run_pipeline(args.alert_id, live=args.live, auto_yes=args.yes,
                 remote_safety=args.remote_safety, alerts_file=args.alerts)