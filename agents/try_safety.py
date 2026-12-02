"""L5.1 check: the Safety Reviewer on a hand-made plan. No LLM."""
from types import SimpleNamespace

from agents.contracts import Action, Advice
from agents.safety_reviewer import review_plan

plan = Advice(summary="hand-made test plan", actions=[
    Action(action="preserve_evidence", target_ip="185.175.0.4", urgency="immediate", reason="keep evidence"),
    Action(action="isolate_host",      target_ip="185.175.0.4", urgency="immediate", reason="cut the relay off"),
    Action(action="local_control",     target_ip="185.175.0.4", urgency="soon",      reason="switch to local control"),
    Action(action="monitor",           target_ip="10.9.9.9",    urgency="routine",   reason="unknown device"),
    Action(action="close_alert",       target_ip="185.175.0.4", urgency="routine",   reason="looks fine"),
])

for verdict in ("uncertain", "false_positive"):
    review = review_plan(plan, SimpleNamespace(verdict=verdict))
    print(f"\n=== triage verdict: {verdict} ===")
    for i in review["items"]:
        note = i["rule"] or "; ".join(i["warnings"])
        print(f"  {i['status']:8} {i['action']:18} {i['target_ip']:12} {note}")
    for w in review["plan_warnings"]:
        print("  PLAN:", w)