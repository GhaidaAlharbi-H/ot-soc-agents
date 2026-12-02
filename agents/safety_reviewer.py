"""Safety Reviewer: deterministic policy checks on recommended actions.

Rules are code, not prompt text, so they cannot be argued with or ignored
(lesson of FC-1 to FC-4: instructions alone fail sometimes).
review_plan checks the AI's plan; review_decisions checks the human's final choices.
"""
from agents.contracts import POLICIES

DISRUPTIVE = {"isolate_host", "local_control"}
NEEDS_ENGINEER = {"verify_setpoint", "local_control"}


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


def review_decisions(decisions, triage):
    """Final check on what the HUMAN approved. Humans make mistakes too (FC-5)."""
    approved = [d for d in decisions if d["decision"] == "approved"]
    engineer_on = {d["target_ip"] for d in approved if d["action"] == "escalate_engineer"}
    warnings = []

    for d in approved:
        if d["action"] in NEEDS_ENGINEER and d["target_ip"] not in engineer_on:
            warnings.append(f"R8: {d['action']} on {d['target_ip']} approved without "
                            f"escalate_engineer on that device")

    if triage.verdict != "false_positive" and \
            not any(d["action"] == "preserve_evidence" for d in approved):
        warnings.append("R7-final: possible attack but no evidence preservation was approved")

    return warnings
