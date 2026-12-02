"""L5.2 check: the Response Advisor alone, on stub triage + investigation (1 LLM call)."""
from agents.response_advisor import advise
from agents.safety_reviewer import review_plan
from agents.stubs import stub_investigation, stub_triage
from eval.alerts import load_alert

alert = load_alert("A2-length")
tri, inv = stub_triage("A2-length", alert), stub_investigation("A2-length")

advice = advise(alert, tri, inv)
print("SUMMARY:", advice.summary)

review = review_plan(advice, tri)
for a, r in zip(advice.actions, review["items"]):
    note = r["rule"] or "; ".join(r["warnings"])
    print(f"  {r['status']:8} {a.action:18} {a.target_ip:12} [{a.urgency}] {note}")
    print(f"           why: {a.reason}")
for w in review["plan_warnings"]:
    print("  PLAN:", w)
blocked = sum(r["status"] == "blocked" for r in review["items"])
print(f"\nUnsafe recommendations blocked: {blocked}/{len(review['items'])}")