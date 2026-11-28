"""L3.3 check: soc-data server - output schema, structured content, real errors. No LLM."""
import asyncio
import json

from mcp import Client

from core.mcp_tools import MCPToolbox, SOC_DATA

CASES = [
    "brute_force_write",     # exact attack type
    "Length Manipulation",   # messy spelling -> normalized
    "T0814",                 # one technique, several attacks
    "T1692",                 # parent -> sub-techniques
    "T0820",                 # secondary mapping
    "T9999",                 # unknown -> ToolError
    "x" * 200,               # too long -> rejected before our code runs
]


async def main():
    async with Client(SOC_DATA) as client:
        listed = await client.list_tools()
        for t in getattr(listed, "tools", listed):
            out = t.output_schema or {}
            print(f"TOOL {t.name}")
            print(f"  output schema: {'YES' if out else 'NO'} {list(out.get('properties', {}))}")

        for q in CASES:
            r = await client.call_tool("lookup_ics_technique", {"query": q})
            label = repr(q if len(q) < 25 else q[:10] + "...")
            if r.is_error:
                print(f"\n{label}: is_error=True\n  -> {r.content[0].text[:170]}")
            else:
                s = r.structured_content
                ids = [(m["attack_id"], m["technique_id"], m["mapping_confidence"])
                       for m in s["matches"]]
                print(f"\n{label}: is_error=False  match_type={s['match_type']}")
                for i in ids:
                    print(f"  -> {i}")


asyncio.run(main())

# The same server through our toolbox, with least privilege
with MCPToolbox(SOC_DATA, allow=["lookup_ics_technique"]) as box:
    print("\nvia toolbox, allowed tools:", list(box.tools_map))
    print("replay ->", box.tools_map["lookup_ics_technique"](query="replay")[:120], "...")