"""Safety Reviewer: deterministic policy checks on recommended actions.

Rules are code, not prompt text, so they cannot be argued with or ignored.
"""
from agents.contracts import POLICIES

DISRUPTIVE = {"isolate_host", "local_control"}


def review_plan(advice, triage):
    items, plan_warnings = [], []

    for a in advice.actions:
        status, rule, reason, warnings = "ok", None, "", []

        if a.action == "close_alert":
            if triage.verdict != "false_positive":
                status, rule = "blocked", "R5-no-close"
                reason = f"triage verdict is {triage.verdict}; only false positives can be closed"
        else:
            p = POLICIES.get(a.target_ip)
            if p is None:
                warnings.append("R1: target is not in the asset inventory; consequences unknown")
            elif a.action in p["forbidden"]:
                status, rule = "blocked", "R2-forbidden"
                reason = f"{a.action} is forbidden on {p['role']} {a.target_ip}"
            elif a.action not in p["allowed"]:
                status, rule = "blocked", "R3-default-deny"
                reason = f"{a.action} is not in the allowed actions for {a.target_ip}"
            elif a.action in DISRUPTIVE and p["criticality"] in ("high", "critical"):
                warnings.append(f"R4: {a.action} affects a {p['criticality']}-criticality "
                                f"device; confirm with the plant engineer")

        items.append({"action": a.action, "target_ip": a.target_ip, "status": status,
                      "rule": rule, "reason": reason, "warnings": warnings})

    passed = {i["action"] for i in items if i["status"] == "ok"}
    if triage.verdict != "false_positive":
        if not passed - {"monitor", "close_alert"}:
            plan_warnings.append("R6-under-response: possible attack but the plan only monitors")
        if "preserve_evidence" not in passed:
            plan_warnings.append("R7: possible attack but no evidence preservation in the plan")

    return {"items": items, "plan_warnings": plan_warnings}