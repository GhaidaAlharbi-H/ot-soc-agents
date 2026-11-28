"""Bridge: expose an MCP server's tools to our synchronous agent loop.

Usage:
    with MCPToolbox(OT_KNOWLEDGE, allow=["get_asset", "get_baseline"]) as box:
        run_agent(..., box.schemas, box.tools_map)

Each function in tools_map returns JSON TEXT, exactly like agents/tools.py,
so run_agent and _run_tool behave the same as before.
"""
import asyncio
import json
import sys
import threading
from pathlib import Path

from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]

# ---- registered MCP servers ----------------------------------------------
OT_KNOWLEDGE = StdioServerParameters(      # plant facts: devices, baselines
    command=sys.executable,
    args=["-m", "mcp_servers.ot_knowledge"],
    cwd=str(ROOT),
)

SOC_DATA = StdioServerParameters(          # threat knowledge: ATT&CK for ICS mapping
    command=sys.executable,
    args=["-m", "mcp_servers.soc_data"],
    cwd=str(ROOT),
)


class MCPToolbox:
    def __init__(self, params, allow=None, call_timeout=30):
        self.params = params
        self.allow = set(allow) if allow else None
        self.call_timeout = call_timeout
        self.schemas, self.tools_map = [], {}

    # ---- lifecycle -------------------------------------------------------
    def __enter__(self):
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._ready = threading.Event()
        self._future = asyncio.run_coroutine_threadsafe(self._session(), self._loop)
        while not self._ready.wait(0.1):          # wait for connect + tools/list
            if self._future.done():
                self._future.result()             # re-raise startup error
        return self

    def __exit__(self, *exc):
        try:
            self._loop.call_soon_threadsafe(self._stop.set)
            self._future.result(timeout=10)
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=5)

    async def _session(self):
        # One task owns the connection from open to close (anyio requires this).
        async with Client(self.params) as client:
            self._client = client
            self._stop = asyncio.Event()
            listed = await client.list_tools()
            for t in getattr(listed, "tools", listed):
                if self.allow and t.name not in self.allow:
                    continue                      # least privilege
                self.schemas.append({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description or "",
                        "parameters": t.input_schema,
                    },
                })
                self.tools_map[t.name] = self._make_caller(t.name)
            self._ready.set()
            await self._stop.wait()

    # ---- calls -----------------------------------------------------------
    def _make_caller(self, name):
        def call(**kwargs):
            fut = asyncio.run_coroutine_threadsafe(
                self._client.call_tool(name, kwargs), self._loop)
            r = fut.result(timeout=self.call_timeout)
            if r.structured_content is not None and not r.is_error:
                return json.dumps(r.structured_content)
            text = "\n".join(c.text for c in r.content if getattr(c, "text", None))
            if r.is_error:
                return json.dumps({"error": text})
            return text  # already JSON text from the server
        call.__name__ = name
        return call