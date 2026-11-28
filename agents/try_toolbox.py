"""L3.2 check: MCP tools behave exactly like the old local tools. No LLM.

Strict: same TYPE and same CONTENT.
"""
import json

from agents.tools import TOOLS as LOCAL
from core.mcp_tools import MCPToolbox, OT_KNOWLEDGE

CASES = [
    ("get_asset", {"ip": "185.175.0.4"}),
    ("get_asset", {"ip": "8.8.8.8"}),
    ("get_baseline", {"src_ip": "185.175.0.3", "dst_ip": "185.175.0.4"}),
    ("get_baseline", {"src_ip": "185.175.0.4", "dst_ip": "185.175.0.3"}),
]

with MCPToolbox(OT_KNOWLEDGE, allow=["get_asset", "get_baseline"]) as box:
    print("schemas for LLM:", [s["function"]["name"] for s in box.schemas])
    for name, args in CASES:
        r, l = box.tools_map[name](**args), LOCAL[name](**args)
        same = type(r) is type(l) and json.loads(r) == json.loads(l)
        print(f"{'SAME' if same else 'DIFFERENT'}  {name}{args}")

with MCPToolbox(OT_KNOWLEDGE, allow=["get_asset"]) as box:
    print("least privilege ->", list(box.tools_map))