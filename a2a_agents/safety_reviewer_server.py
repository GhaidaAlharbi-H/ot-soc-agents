"""Safety Reviewer as an independent A2A agent (its own process).

The orchestrator can no longer import or change the safety rules: it must ask
this service. Input and output are structured data parts, validated with the
same Pydantic contracts as before.

  uv run python -m a2a_agents.safety_reviewer_server
  card: http://127.0.0.1:9101/.well-known/agent-card.json
"""
import os
from types import SimpleNamespace
from typing import Literal

import uvicorn
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.applications import Starlette

from a2a.helpers import get_data_parts, new_data_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from a2a.utils.constants import PROTOCOL_VERSION_CURRENT, TransportProtocol

from agents.contracts import Advice
from agents.safety_reviewer import review_decisions, review_plan

HOST = os.getenv("SAFETY_HOST", "127.0.0.1")
PORT = int(os.getenv("SAFETY_PORT", "9101"))
BASE_URL = f"http://{HOST}:{PORT}"
Verdict = Literal["real_attack", "false_positive", "uncertain"]


# ---- what this agent accepts (validated before any rule runs) ----------------
class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str
    target_ip: str
    reason: str
    urgency: str
    decision: Literal["approved", "rejected", "blocked"]
    rule: str | None = None


class ReviewPlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    skill: Literal["review_plan"]
    triage_verdict: Verdict
    advice: Advice


class ReviewDecisionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    skill: Literal["review_decisions"]
    triage_verdict: Verdict
    decisions: list[Decision]


def handle(data: dict) -> dict:
    """Validate the request, run the matching rules, return plain data."""
    skill = data.get("skill")
    try:
        if skill == "review_plan":
            req = ReviewPlanRequest.model_validate(data)
            result = review_plan(req.advice, SimpleNamespace(verdict=req.triage_verdict))
        elif skill == "review_decisions":
            req = ReviewDecisionsRequest.model_validate(data)
            decisions = [d.model_dump() for d in req.decisions]
            result = {"warnings": review_decisions(
                decisions, SimpleNamespace(verdict=req.triage_verdict))}
        else:
            return {"status": "rejected", "error": f"unknown skill {skill!r}"}
    except ValidationError as e:
        return {"status": "rejected",
                "error": f"invalid {skill} request: {e.error_count()} error(s)",
                "details": [f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()][:5]}
    return {"status": "ok", "skill": skill, "result": result}


# ---- A2A wiring --------------------------------------------------------------
class SafetyReviewerExecutor(AgentExecutor):
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        parts = get_data_parts(context.message.parts) if context.message else []
        if len(parts) != 1 or not isinstance(parts[0], dict):
            reply = {"status": "rejected", "error": "send exactly one JSON data part"}
        else:
            reply = handle(parts[0])
        await event_queue.enqueue_event(new_data_message(
            reply, context_id=context.context_id, task_id=context.task_id))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError("reviews are instant; nothing to cancel")


AGENT_CARD = AgentCard(
    name="OT Safety Reviewer",
    description="Deterministic safety rules for OT response plans (R1-R8). "
                "Checks AI-recommended actions and the human's final decisions.",
    version="1.0.0",
    supported_interfaces=[AgentInterface(
        url=f"{BASE_URL}/a2a",
        protocol_binding=TransportProtocol.JSONRPC.value,
        protocol_version=PROTOCOL_VERSION_CURRENT)],
    capabilities=AgentCapabilities(streaming=False),
    default_input_modes=["application/json"],
    default_output_modes=["application/json"],
    skills=[
        AgentSkill(id="review_plan", name="Review response plan",
                   description="Blocks or warns on each recommended action (R1-R7).",
                   tags=["ot", "safety", "policy"]),
        AgentSkill(id="review_decisions", name="Review final human decisions",
                   description="Warns when approved actions break dependencies (R7-final, R8).",
                   tags=["ot", "safety", "human-in-the-loop"]),
    ],
)

handler = DefaultRequestHandler(agent_executor=SafetyReviewerExecutor(),
                                task_store=InMemoryTaskStore(), agent_card=AGENT_CARD)
app = Starlette(routes=create_agent_card_routes(AGENT_CARD)
                + create_jsonrpc_routes(handler, rpc_url="/a2a"))

if __name__ == "__main__":
    print(f"OT Safety Reviewer (A2A) on {BASE_URL}")
    print(f"Agent Card: {BASE_URL}/.well-known/agent-card.json")
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")