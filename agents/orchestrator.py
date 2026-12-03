"""Orchestrator: runs the SOC pipeline with a human approval gate.

The pipeline is split in two, so the human step can come from anywhere
(terminal, Streamlit buttons, or later from another person):

  analyze()  Triage -> (false positive: propose close | Investigator -> Advisor)
             -> Gate 1: Safety Reviewer.  Saved with status "awaiting_human".
  decide()   the human's choices -> Gate 3: final check -> case closed.
             Blocked actions stay blocked whatever the caller sends.

The system never executes an action; approved actions go to the operator.

  uv run python -m agents.orchestrator A2-length                   stub agents, no LLM
  uv run python -m agents.orchestrator A2-length --live            all real agents
  uv run python -m agents.orchestrator A2-length --remote-safety   Safety Reviewer over A2A
  uv run python -m agents.orchestrator D002-5-153240 --alerts data/processed/alerts_substation-1.json
  add --yes to approve every action that passed the safety review (demo only)
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from pydantic import ValidationError

from agents.contracts import Action, Advice
from core.a2a_safety import SafetyUnavailable
from core.case import build_case
from core.tracing import log_event
from eval.alerts import load_alert

RUNS = Path(__file__).resolve().parents[1] / "runs"


# ---- record helpers -------------------------------------------------------------
def record_step(record, name, output, on_step=None):
    record["steps"].append({"step": name, "at": datetime.now(timezone.utc).isoformat(),
                            "output": output})
    log_event("pipeline_step", run_id=record["run_id"], step=name)
    print(f"[pipeline] {name} done")
    if on_step:
        on_step(name, output)


def step_output(record, name):
    return next((s["output"] for s in record["steps"] if s["step"] == name), None)


def save_record(record):
    RUNS.mkdir(exist_ok=True)
    path = RUNS / f"{record['run_id']}.json"
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return path


def close_case(record):
    record["case_dir"] = str(build_case(record, save_record(record)))
    save_record(record)
    return record


def pick_safety(remote):
    """Local rules (same process) or the independent A2A Safety Reviewer."""
    if remote:
        from core.a2a_safety import remote_review_decisions, remote_review_plan
        return remote_review_plan, remote_review_decisions
    from agents.safety_reviewer import review_decisions, review_plan
    return review_plan, review_decisions


def load_detected(alert_id, alerts_file):
    alerts = json.loads(Path(alerts_file).read_text(encoding="utf-8"))
    found = next((a for a in alerts if a["alert_id"] == alert_id), None)
    if found is None:
        raise SystemExit(f"alert {alert_id} not in {alerts_file}; ids: {[a['alert_id'] for a in alerts][:10]} ...")
    return found


# ---- agent calls: retry bad model output once, otherwise fail closed ------------------
class AgentFailed(Exception):
    pass


def bad_output(e) -> bool:
    """The model returned JSON that does not fit the contract (Groq rejects it with a 400
    'Failed to validate JSON', or Pydantic rejects it). A second try usually works."""
    return isinstance(e, ValidationError) or "failed to validate json" in str(e).lower()


def run_agent(name, fn, attempts=2):
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except Exception as e:
            if bad_output(e) and attempt < attempts:
                print(f"[pipeline] {name}: output did not match the contract, retrying ({attempt}/{attempts})")
                log_event("agent_retry", agent=name, error=str(e)[:300])
                continue
            raise AgentFailed(f"{name}: {type(e).__name__}: {str(e)[:300]}") from e


# ---- part 1: the agents and Gate 1 -----------------------------------------------
def analyze(alert_id, live=False, remote_safety=False, alerts_file=None, on_step=None):
    detection = load_detected(alert_id, alerts_file) if alerts_file else None
    alert = detection["text"] if detection else load_alert(alert_id)
    record = {"run_id": f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{alert_id}",
              "alert_id": alert_id, "alert": alert, "mode": "live" if live else "stub",
              "safety": "remote-a2a" if remote_safety else "local", "status": "running", "steps": []}
    if detection:
        record["detection"] = {k: v for k, v in detection.items() if k != "text"}
        record["alerts_file"] = str(Path(alerts_file))
    print(f"ALERT {alert_id} ({record['mode']} mode, {record['safety']} safety):\n{alert}\n")

    # real agents or stubs: same contracts, so the flow below is identical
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

    try:
        tri = run_agent("triage", run_triage)
        record_step(record, "triage", tri.model_dump(), on_step)

        # routing: false positives take the short path; everything else is investigated
        if tri.verdict == "false_positive":
            target = tri.target_ips[0] if tri.target_ips else "unknown"
            advice = Advice(summary="Triage found the activity matches normal behaviour.",
                            actions=[Action(action="close_alert", target_ip=target,
                                            urgency="routine", reason=tri.reason)])
        else:
            inv = run_agent("investigator", run_investigation)
            record_step(record, "investigation", inv.model_dump(), on_step)
            advice = run_agent("response_advisor", lambda: run_advice(tri, inv))
        record_step(record, "advice", advice.model_dump(), on_step)
    except AgentFailed as e:                      # an agent failed: stop, approve nothing
        record_step(record, "agent_error", {"error": str(e)}, on_step)
        record["status"] = "fail_closed"
        return close_case(record)

    review_plan, _ = pick_safety(remote_safety)
    try:
        record_step(record, "safety_review", review_plan(advice, tri), on_step)   # Gate 1
    except SafetyUnavailable as e:
        record_step(record, "safety_unavailable", {"error": str(e)}, on_step)
        record["status"] = "fail_closed"
        return close_case(record)
    record["status"] = "awaiting_human"
    save_record(record)
    return record


# ---- part 2: the human's choices, Gate 3, case ---------------------------------------
def decide(record, choices, confirm=None):
    """choices: {action index: "approved" | "rejected"}. Returns the closed record, or
    {"status": "needs_confirmation", "warnings": [...]} when Gate 3 has warnings and
    confirm is None (nothing is saved in that case)."""
    if record.get("status") != "awaiting_human":
        raise ValueError(f"record is {record.get('status')}, not awaiting a decision")
    advice, review = step_output(record, "advice"), step_output(record, "safety_review")
    triage = SimpleNamespace(verdict=step_output(record, "triage")["verdict"])

    decisions = []
    for i, (a, r) in enumerate(zip(advice["actions"], review["items"])):
        if r["status"] == "blocked":                     # the engine enforces blocks, not the UI
            decisions.append({**a, "decision": "blocked", "rule": r["rule"]})
        else:
            decisions.append({**a, "decision": "approved" if choices.get(i) == "approved" else "rejected"})

    _, review_decisions = pick_safety(record["safety"] == "remote-a2a")
    try:
        warnings = review_decisions(decisions, triage)                         # Gate 3
    except SafetyUnavailable as e:
        record_step(record, "safety_unavailable", {"error": str(e)})
        record["status"] = "fail_closed"
        return close_case(record)
    if warnings and confirm is None:
        return {"status": "needs_confirmation", "warnings": warnings}

    record_step(record, "human_decisions", decisions)
    record_step(record, "final_check", {"warnings": warnings,
                                        "confirmed": (not warnings) or bool(confirm)})
    record["status"] = "closed"
    return close_case(record)


# ---- terminal front end ------------------------------------------------------------
def cli_choices(record, auto_yes=False):
    advice, review = step_output(record, "advice"), step_output(record, "safety_review")
    print("\n================ HUMAN APPROVAL ================")
    print("Summary:", advice["summary"])
    for w in review["plan_warnings"]:
        print("PLAN WARNING:", w)
    choices = {}
    for i, (a, r) in enumerate(zip(advice["actions"], review["items"])):
        print(f"\n> {a['action']} on {a['target_ip']}  [{a['urgency']}]")
        print(f"  why: {a['reason']}")
        if r["status"] == "blocked":
            print(f"  BLOCKED ({r['rule']}): {r['reason']}  -> cannot be approved")
            continue
        for w in r["warnings"]:
            print("  WARNING:", w)
        answer = "y" if auto_yes else input("  approve? [y/n]: ").strip().lower()
        choices[i] = "approved" if answer == "y" else "rejected"
    return choices


def run_pipeline(alert_id, live=False, auto_yes=False, remote_safety=False, alerts_file=None):
    record = analyze(alert_id, live, remote_safety, alerts_file)
    if record["status"] == "awaiting_human":
        choices = cli_choices(record, auto_yes)
        result = decide(record, choices)
        if result.get("status") == "needs_confirmation":
            print("\n================ FINAL CHECK ================")
            for w in result["warnings"]:
                print("WARNING:", w)
            ok = auto_yes or input("Confirm this final plan anyway? [y/n]: ").strip().lower() == "y"
            record = decide(record, choices, confirm=ok)
    print("\n================ OUTCOME ================")
    if record["status"] == "fail_closed":
        why = step_output(record, "agent_error") or step_output(record, "safety_unavailable")
        print(f"STOPPED: FAIL CLOSED. {why['error']}. Nothing was approved.")
    else:
        for d in step_output(record, "human_decisions"):
            print(f"  {d['decision']:9} {d['action']} on {d['target_ip']}")
        final = step_output(record, "final_check")
        print("Final plan confirmed. Approved actions go to the operator." if final["confirmed"]
              else "Final plan NOT confirmed. Nothing goes to the operator; revise the decisions.")
    print("No action was executed by the system.")
    print(f"Case closed: {record['case_dir']}  (case_report.md, custody.log)")
    return record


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
