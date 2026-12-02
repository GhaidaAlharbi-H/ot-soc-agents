"""A2A client for the remote Safety Reviewer, with fail-closed behaviour.

The orchestrator calls these two functions instead of importing the rules.
Any problem (server down, wrong agent, bad reply) raises SafetyUnavailable,
and the orchestrator must stop: no safety review means no approvals.
"""
import asyncio
import os

import httpx
from a2a.client import A2ACardResolver, ClientConfig, create_client
from a2a.helpers import get_data_parts, new_data_message
from a2a.types import Role, SendMessageRequest

SAFETY_URL = os.getenv("SAFETY_REVIEWER_URL", "http://127.0.0.1:9101")
EXPECTED_NAME = "OT Safety Reviewer"
TIMEOUT_S = 10


class SafetyUnavailable(RuntimeError):
    """The safety review could not be obtained. Fail closed."""


async def _ask(payload: dict) -> dict:
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as http:
        # 1. Discovery: read the Agent Card from the CONFIGURED address only
        card = await A2ACardResolver(http, SAFETY_URL).get_agent_card()
        if card.name != EXPECTED_NAME or payload["skill"] not in {s.id for s in card.skills}:
            raise SafetyUnavailable(f"agent at {SAFETY_URL} is not the expected Safety Reviewer")
        # 2. Send one message with one structured data part
        client = await create_client(card, client_config=ClientConfig(
            streaming=False, httpx_client=http))
        try:
            request = SendMessageRequest(message=new_data_message(payload, role=Role.ROLE_USER))
            async for response in client.send_message(request):
                if response.HasField("message"):
                    parts = get_data_parts(response.message.parts)
                    if parts and isinstance(parts[0], dict):
                        return parts[0]
        finally:
            await client.close()
    raise SafetyUnavailable("no data reply from the Safety Reviewer")


def _call(payload: dict) -> dict:
    try:
        reply = asyncio.run(asyncio.wait_for(_ask(payload), TIMEOUT_S))
    except SafetyUnavailable:
        raise
    except Exception as e:  # network, timeout, protocol: all mean "no review"
        raise SafetyUnavailable(f"Safety Reviewer unreachable: {type(e).__name__}: {e}") from e
    if reply.get("status") != "ok":
        raise SafetyUnavailable(f"Safety Reviewer rejected the request: {reply.get('error')} "
                                f"{reply.get('details', '')}")
    return reply["result"]


def remote_review_plan(advice, triage) -> dict:
    result = _call({"skill": "review_plan", "triage_verdict": triage.verdict,
                    "advice": advice.model_dump()})
    if not isinstance(result.get("items"), list) or len(result["items"]) != len(advice.actions):
        raise SafetyUnavailable("Safety Reviewer reply does not match the plan")
    return result


def remote_review_decisions(decisions, triage) -> list:
    result = _call({"skill": "review_decisions", "triage_verdict": triage.verdict,
                    "decisions": decisions})
    if not isinstance(result.get("warnings"), list):
        raise SafetyUnavailable("Safety Reviewer reply has no warnings list")
    return result["warnings"]