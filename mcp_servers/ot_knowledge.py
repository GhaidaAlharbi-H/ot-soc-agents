"""OT knowledge MCP server: device facts and normal-traffic baselines.

Runs over stdio. NEVER print() here: stdout is the protocol wire.
"""
import json

from mcp.server import MCPServer

from agents.tools import get_asset as _get_asset, get_baseline as _get_baseline

mcp = MCPServer("ot-knowledge")


@mcp.tool()
def get_asset(ip: str) -> dict:
    """Look up an OT device by IP: role, register map, and which facts are
    observed in the dataset vs assumed. Returns an error with known IPs if unknown."""
    return json.loads(_get_asset(ip))


@mcp.tool()
def get_baseline(src_ip: str, dst_ip: str) -> dict:
    """Normal Modbus behavior between two devices, measured from benign traffic:
    poll interval, writes per hour, normal addresses, exceptions, length mismatches."""
    return json.loads(_get_baseline(src_ip, dst_ip))


if __name__ == "__main__":
    mcp.run("stdio")