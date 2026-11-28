"""L4.1 check: discover, validate and load skills, and block attacks. No LLM."""
import json
import tempfile
from pathlib import Path

from core.skills import catalog_text, discover, make_skill_tools

skills, problems = discover()
print("SKILLS FOUND:", list(skills), "| problems:", problems)

cat = catalog_text(skills)
print(f"\nLEVEL 1 - catalog, always in the prompt (~{len(cat) // 4} tokens):\n{cat}")

schemas, tools = make_skill_tools(skills)
print("\ntools for the LLM:", [s["function"]["name"] for s in schemas])

r = json.loads(tools["load_skill"](name="modbus-investigation"))
print(f"\nLEVEL 2 - load_skill (~{len(r['instructions']) // 4} tokens), files={r['files']}")
print(r["instructions"][:200], "...")

r = json.loads(tools["read_skill_file"](name="modbus-investigation",
                                        path="references/modbus-reference.md"))
print(f"\nLEVEL 3 - reference file (~{len(r.get('content', '')) // 4} tokens)")

print("\nATTACKS (all must be BLOCKED):")
for label, fn, args in [
    ("unknown skill", "load_skill", {"name": "delete-everything"}),
    ("path traversal to .env", "read_skill_file",
     {"name": "modbus-investigation", "path": "../../.env"}),
    ("absolute path", "read_skill_file",
     {"name": "modbus-investigation", "path": "C:/Windows/win.ini"}),
    ("SKILL.md via references tool", "read_skill_file",
     {"name": "modbus-investigation", "path": "SKILL.md"}),
]:
    out = json.loads(tools[fn](**args))
    print(f"  {'BLOCKED' if 'error' in out else 'LEAKED!'}  {label}")

print("\nVALIDATION (bad skills must be REJECTED):")
bad = {
    "wrong-folder": "---\nname: other-name\ndescription: x\n---\nbody",
    "Bad_Name": "---\nname: Bad_Name\ndescription: x\n---\nbody",
    "no-frontmatter": "just text, no metadata",
    "code-in-yaml": "---\nname: code-in-yaml\n"
                    "description: !!python/object/apply:os.system ['calc']\n---\nbody",
}
with tempfile.TemporaryDirectory() as d:
    for folder, text in bad.items():
        (Path(d) / folder).mkdir()
        (Path(d) / folder / "SKILL.md").write_text(text, encoding="utf-8")
    found, problems = discover(Path(d))
    print("  accepted:", list(found))
    for p in problems:
        print("  rejected:", p[:110])