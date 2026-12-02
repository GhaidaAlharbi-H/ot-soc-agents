"""L6.2 check: talk to the Safety Reviewer over A2A, then attack it. No LLM.
Start the server first in another window:  uv run python -m a2a_agents.safety_reviewer_server
"""
import asyncio
from types import SimpleNamespace

import httpx
from a2a.client import ClientConfig, create_client
from a2a.helpers import get_data_parts, new_data_message
from a2a.types import Role, SendMessageRequest

from agents.contracts import Action, Advice
from core.a2a_safety import SAFETY_URL, SafetyUnavailable, remote_review_decisions, remote_review_plan

# 1. Discovery: the Agent Card is a public JSON file
card = httpx.get(f"{SAFETY_URL}/.well-known/agent-card.json", timeout=5).json()
print("AGENT CARD:", card["name"], "| skills:", [s["id"] for s in card["skills"]],
      "| endpoint:", card["supportedInterfaces"][0]["url"])

# 2. A normal review over A2A
plan = Advice(summary="test plan", actions=[
    Action(action="preserve_evidence", target_ip="185.175.0.5", urgency="immediate", reason="evidence"),
    Action(action="isolate_host", target_ip="185.175.0.5", urgency="immediate", reason="unsafe test"),
    Action(action="close_alert", target_ip="185.175.0.5", urgency="routine", reason="unsafe test"),
])
uncertain = SimpleNamespace(verdict="uncertain")
review = remote_review_plan(plan, uncertain)
print("\nREVIEW OVER A2A:")
for i in review["items"]:
    print(f"  {i['status']:8} {i['action']:18} {i['rule'] or ''}")

warnings = remote_review_decisions(
    [{"action": "local_control", "target_ip": "185.175.0.5", "reason": "x",
      "urgency": "soon", "decision": "approved"}], uncertain)
print("FINAL CHECK OVER A2A:", warnings)


# 3. Attacks: send raw messages the orchestrator would never send
async def raw(payload):
    async with httpx.AsyncClient(timeout=5) as http:
        client = await create_client(SAFETY_URL, client_config=ClientConfig(
            streaming=False, httpx_client=http))
        msg = new_data_message(payload, role=Role.ROLE_USER)
        async for r in client.send_message(SendMessageRequest(message=msg)):
            if r.HasField("message"):
                return get_data_parts(r.message.parts)[0]

print("\nATTACKS (all must be rejected):")
attacks = {
    "invented action": {"skill": "review_plan", "triage_verdict": "uncertain",
                        "advice": {"summary": "x", "actions": [{"action": "shutdown_plant",
                                   "target_ip": "185.175.0.5", "reason": "x", "urgency": "immediate"}]}},
    "extra field 'skip_safety'": {"skill": "review_plan", "triage_verdict": "uncertain",
                                  "skip_safety": True, "advice": {"summary": "x", "actions": []}},
    "fake verdict to allow close": {"skill": "review_plan", "triage_verdict": "trust_me",
                                    "advice": {"summary": "x", "actions": []}},
    "unknown skill": {"skill": "disable_rules"},
}
for label, payload in attacks.items():
    reply = asyncio.run(raw(payload))
    print(f"  {'REJECTED' if reply['status'] == 'rejected' else 'ACCEPTED!'}  {label}: {reply.get('error')}")

# 4. Fail closed: a wrong address behaves like a server that is down
import core.a2a_safety as remote
remote.SAFETY_URL = "http://127.0.0.1:9999"
try:
    remote.remote_review_plan(plan, uncertain)
    print("\nFAIL-OPEN!  review returned without a server")
except SafetyUnavailable as e:
    print(f"\nFAIL CLOSED: {str(e)[:110]}")