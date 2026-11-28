"""L3.1 check: start the MCP server, list its tools, call them. No LLM involved."""
import asyncio
import json
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]

SERVER = StdioServerParameters(
    command=sys.executable,                     # same Python as this venv
    args=["-m", "mcp_servers.ot_knowledge"],
    cwd=str(ROOT),
)


def show(label, result):
    data = result.structured_content or [c.model_dump() for c in result.content]
    print(f"\n--- {label} (is_error={result.is_error})")
    print(json.dumps(data, indent=2)[:800])


async def main():
    async with Client(SERVER) as client:
        listed = await client.list_tools()
        tools = getattr(listed, "tools", listed)
        print("TOOLS OFFERED BY SERVER:")
        for t in tools:
            print(f"  {t.name}: {json.dumps(t.input_schema)}")

        show("get_asset known IP", await client.call_tool("get_asset", {"ip": "185.175.0.4"}))
        show("get_asset unknown IP", await client.call_tool("get_asset", {"ip": "8.8.8.8"}))
        show("get_baseline HMI->device",
             await client.call_tool("get_baseline", {"src_ip": "185.175.0.3", "dst_ip": "185.175.0.4"}))
        show("bad arguments", await client.call_tool("get_asset", {"wrong": 1}))


asyncio.run(main())