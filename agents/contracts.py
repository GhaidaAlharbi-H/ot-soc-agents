"""Shared message formats between agents, and device action policies.

The action vocabulary is built from the asset inventory, so an agent can only
recommend actions that the inventory knows about.
"""
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict

from agents.tools import get_asset


def load_policies():
    """Role, criticality and allowed/forbidden actions per device IP."""
    known = json.loads(get_asset("0.0.0.0")).get("known_ips", [])
    policies = {}
    for ip in known:
        a = json.loads(get_asset(ip))
        assumed = a.get("assumed", {})
        policies[ip] = {
            "role": a.get("role", "unknown"),
            "criticality": assumed.get("criticality", "unknown"),
            "allowed": assumed.get("allowed_actions", []),
            "forbidden": assumed.get("forbidden_actions", []),
        }
    return policies


POLICIES = load_policies()
ACTIONS = tuple(sorted({x for p in POLICIES.values() for x in p["allowed"] + p["forbidden"]}
                       | {"close_alert"}))


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[ACTIONS]
    target_ip: str
    reason: str
    urgency: Literal["immediate", "soon", "routine"]


class Advice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actions: list[Action]
    summary: str