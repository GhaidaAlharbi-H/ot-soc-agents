"""Investigator agent (early version for L5): uses MCP tools from two servers
plus skills, and reports evidence-backed findings."""
import json
import re
from contextlib import contextmanager
from typing import Literal

from pydantic import BaseModel, ConfigDict

from agents.base_agent import finalize, run_agent
from core.mcp_tools import OT_KNOWLEDGE, SOC_DATA, MCPToolbox
from core.skills import catalog_text, discover, make_skill_tools
from core.tracing import log_event

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


# ---- output contract ---------------------------------------------------------
class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fact: str
    source: Literal["alert", "observed", "assumed", "baseline", "reference", "attack_map"]


class Technique(BaseModel):
    model_config = ConfigDict(extra="forbid")
    technique_id: str
    technique_name: str
    mapping_confidence: str


class InvestigationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    findings: list[Finding]
    technique: Technique
    hypothesis: Literal["attack", "fault", "undetermined"]
    evidence_for_attack: list[str]
    evidence_for_fault: list[str]
    open_questions: list[str]
    summary: str


SYSTEM = """You are the Investigator agent in an OT SOC for an electrical substation (Modbus/TCP).
Triage has passed you an alert that needs investigation. Build evidence-backed findings.
You do not recommend or take response actions; another agent does that.
Never state device facts, baseline numbers or protocol facts from memory:
get them from tools or from skill reference files.

{catalog}"""

FINAL = ("Give your investigation result as JSON. findings: each fact with its source "
         "('alert', 'observed', 'assumed', 'baseline', 'reference' or 'attack_map'). "
         "technique: from lookup_ics_technique; use 'none' in every field if nothing matched. "
         "hypothesis: attack, fault or undetermined. List the evidence for attack and for fault "
         "separately. open_questions: what a human should verify next.")


# ---- tools from several sources ---------------------------------------------
@contextmanager
def investigator_tools():
    skills, problems = discover()
    if problems:
        log_event("skill_problems", problems=problems)
    skill_schemas, skill_tools = make_skill_tools(skills)

    with MCPToolbox(OT_KNOWLEDGE, allow=["get_asset", "get_baseline"]) as ot, \
         MCPToolbox(SOC_DATA, allow=["lookup_ics_technique"]) as soc:
        sources = {"ot-knowledge": ot.tools_map, "soc-data": soc.tools_map,
                   "skills": skill_tools}
        seen = {}
        for src, tools in sources.items():           # tool shadowing defense
            for name in tools:
                if name in seen:
                    raise RuntimeError(f"tool '{name}' offered by both {seen[name]} and {src}")
                seen[name] = src
        schemas = ot.schemas + soc.schemas + skill_schemas
        tools_map = {**ot.tools_map, **soc.tools_map, **skill_tools}
        yield schemas, tools_map, catalog_text(skills)


# ---- process check -------------------------------------------------------------
def tool_trace(messages):
    """Every tool call the agent made, in order: [(name, args), ...]"""
    calls = []
    for m in messages:
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            try:
                args = json.loads(tc["function"]["arguments"])
            except (json.JSONDecodeError, TypeError):
                args = {}
            calls.append((tc["function"]["name"], args))
    return calls


def process_check(alert_text, calls):
    names = [n for n, _ in calls]
    first = lambda n: names.index(n) if n in names else None
    looked_up = {a.get("ip") for n, a in calls if n == "get_asset"}
    skill_at, asset_at = first("load_skill"), first("get_asset")
    return {
        "loaded skill": skill_at is not None,
        "skill loaded before other tools": skill_at is not None
                                           and (asset_at is None or skill_at < asset_at),
        "read protocol reference": "read_skill_file" in names,
        "looked up every device": set(IP_RE.findall(alert_text)) <= looked_up,
        "checked baseline": "get_baseline" in names,
        "mapped ATT&CK technique": "lookup_ics_technique" in names,
    }


def investigate(alert_text, max_steps=12):
    with investigator_tools() as (schemas, tools_map, catalog):
        log_event("investigate_start", tools=sorted(tools_map))
        run = run_agent(SYSTEM.format(catalog=catalog), alert_text,
                        schemas, tools_map, max_steps=max_steps)
    calls = tool_trace(run.messages)
    checks = process_check(alert_text, calls)
    log_event("investigate_process", calls=[n for n, _ in calls], checks=checks)
    return finalize(run, InvestigationResult, FINAL), run, calls, checks