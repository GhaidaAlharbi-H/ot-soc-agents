"""SOC data MCP server: MITRE ATT&CK for ICS mapping of the dataset's attacks.

Runs over stdio. NEVER print() here: stdout is the protocol wire.
"""
import csv
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

MAP_FILE = Path(__file__).with_name("attack_map.csv")
MAPPING_SOURCE = "project analyst mapping (mcp_servers/attack_map.csv), ATT&CK for ICS v20.0"

mcp = MCPServer("soc-data")


def _split(value):
    """'Evasion; Impair Process Control' -> ['Evasion', 'Impair Process Control']"""
    return [v.strip() for v in re.split(r"[;,]", value or "") if v.strip()]


with MAP_FILE.open(encoding="utf-8-sig", newline="") as f:
    ROWS = list(csv.DictReader(f))


# ---- output contract (becomes the tool's output schema) -------------------
class TechniqueEntry(BaseModel):
    attack_id: str
    technique_id: str
    technique_name: str
    tactics: list[str]
    secondary_ids: list[str]
    scenarios: list[str]
    observed_behavior: str
    mapping_confidence: str
    rationale: str


class TechniqueLookup(BaseModel):
    query: str
    match_type: Literal["attack_id", "technique_id", "secondary_id"]
    matches: list[TechniqueEntry]
    mapping_source: str


class AttackTypes(BaseModel):
    attack_types: list[str]
    mapping_source: str


def _entry(r):
    return TechniqueEntry(
        attack_id=r["attack_id"],
        technique_id=r["technique_id"],
        technique_name=r["technique_name"],
        tactics=_split(r["tactic"]),
        secondary_ids=_split(r["secondary_ids"]),
        scenarios=_split(r["scenarios"]),
        observed_behavior=r["observed_behavior"],
        mapping_confidence=r["confidence"],
        rationale=r["rationale"],
    )


# ---- tools ----------------------------------------------------------------
@mcp.tool()
def lookup_ics_technique(
    query: Annotated[str, Field(
        min_length=2, max_length=64,
        description="An attack type such as 'brute_force_write' or 'length manipulation', "
                    "or a technique ID such as 'T0814' or 'T1692'.")],
) -> TechniqueLookup:
    """Map an attack type or technique ID to MITRE ATT&CK for ICS, using the project's
    analyst mapping of the CIC Modbus 2023 attacks. Check mapping_confidence before
    relying on a match. Fails if nothing matches."""
    q = query.strip()
    key = re.sub(r"[\s\-]+", "_", q.lower())   # 'Length Manipulation' -> 'length_manipulation'
    tid = q.upper()                             # 't0814' -> 'T0814'

    checks = (
        ("attack_id",    lambda r: r["attack_id"] == key),
        ("technique_id", lambda r: r["technique_id"].upper() == tid
                                   or r["technique_id"].upper().startswith(tid + ".")),
        ("secondary_id", lambda r: tid in [s.upper() for s in _split(r["secondary_ids"])]),
    )
    for match_type, test in checks:
        hits = [_entry(r) for r in ROWS if test(r)]
        if hits:
            return TechniqueLookup(query=q, match_type=match_type,
                                   matches=hits, mapping_source=MAPPING_SOURCE)

    raise ToolError(f"No mapping for {q!r}. Known attack types: "
                    f"{', '.join(r['attack_id'] for r in ROWS)}")


@mcp.tool()
def list_attack_types() -> AttackTypes:
    """List the attack types this server can map to ATT&CK for ICS."""
    return AttackTypes(attack_types=[r["attack_id"] for r in ROWS],
                       mapping_source=MAPPING_SOURCE)


if __name__ == "__main__":
    mcp.run("stdio")