"""Agent Skills, built from scratch: discover SKILL.md files, validate them,
and load them in three levels (progressive disclosure).

Level 1  catalog_text(): name + description of every skill, for the system prompt
Level 2  load_skill(name): the SKILL.md body, only when the agent asks
Level 3  read_skill_file(name, path): one file under that skill's references/ folder
"""
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / "skills"
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_BODY_CHARS = 20_000   # about 5,000 tokens
MAX_REF_CHARS = 20_000


class SkillError(ValueError):
    pass


@dataclass
class Skill:
    name: str
    description: str
    body: str
    folder: Path
    files: list[str] = field(default_factory=list)


def parse_skill(folder: Path) -> Skill:
    text = (folder / "SKILL.md").read_text(encoding="utf-8-sig").replace("\r\n", "\n")
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.S)
    if not m:
        raise SkillError("missing YAML frontmatter between --- lines")

    meta = yaml.safe_load(m.group(1))        # safe_load never runs code from the file
    if not isinstance(meta, dict):
        raise SkillError("frontmatter must be key: value pairs")

    name, desc = meta.get("name"), meta.get("description")
    if not isinstance(name, str) or len(name) > 64 or not NAME_RE.match(name):
        raise SkillError("name must be 1-64 lowercase letters, digits and single hyphens")
    if name != folder.name:
        raise SkillError(f"name '{name}' must match its folder '{folder.name}'")
    if not isinstance(desc, str) or not 1 <= len(desc.strip()) <= 1024:
        raise SkillError("description must be 1-1024 characters")

    body = m.group(2).strip()
    if len(body) > MAX_BODY_CHARS:
        raise SkillError(f"body longer than {MAX_BODY_CHARS} characters")

    refs = folder / "references"
    files = sorted(p.relative_to(folder).as_posix()
                   for p in refs.rglob("*") if p.is_file()) if refs.is_dir() else []
    return Skill(name, " ".join(desc.split()), body, folder, files)


def discover(skills_dir: Path = SKILLS_DIR):
    """Return (valid skills by name, list of problems). Bad skills are skipped, not loaded."""
    skills, problems = {}, []
    for folder in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
        if not (folder / "SKILL.md").is_file():
            continue
        try:
            s = parse_skill(folder)
            skills[s.name] = s
        except (SkillError, yaml.YAMLError, OSError, UnicodeDecodeError) as e:
            problems.append(f"{folder.name}: {str(e).splitlines()[0]}")
    return skills, problems


def catalog_text(skills: dict) -> str:
    """Level 1: the short list that goes into the system prompt."""
    lines = [f"- {s.name}: {s.description}" for s in skills.values()]
    return ("Available skills. Before starting a task a skill covers, load it with "
            "load_skill and follow its steps:\n" + "\n".join(lines))


def make_skill_tools(skills: dict):
    """Return (tool schemas, tools map) in the same format as agents/tools.py."""
    names = sorted(skills)

    def load_skill(name):
        s = skills.get(name)
        if s is None:
            return json.dumps({"error": f"unknown skill '{name}'", "available": names})
        return json.dumps({"name": s.name, "instructions": s.body, "files": s.files})

    def read_skill_file(name, path):
        s = skills.get(name)
        if s is None:
            return json.dumps({"error": f"unknown skill '{name}'", "available": names})
        base = (s.folder / "references").resolve()
        target = (s.folder / path).resolve()
        if not target.is_relative_to(base) or not target.is_file():
            return json.dumps({"error": "only files listed under the skill's references/ "
                                        "folder can be read", "files": s.files})
        return json.dumps({"name": s.name, "path": path,
                           "content": target.read_text(encoding="utf-8-sig")[:MAX_REF_CHARS]})

    schemas = [
        {"type": "function", "function": {
            "name": "load_skill",
            "description": "Load the full instructions of a skill from the skills catalog.",
            "parameters": {"type": "object", "additionalProperties": False,
                           "properties": {"name": {"type": "string", "enum": names}},
                           "required": ["name"]}}},
        {"type": "function", "function": {
            "name": "read_skill_file",
            "description": "Read a reference file of a loaded skill, e.g. references/modbus-reference.md.",
            "parameters": {"type": "object", "additionalProperties": False,
                           "properties": {"name": {"type": "string", "enum": names},
                                          "path": {"type": "string", "maxLength": 200}},
                           "required": ["name", "path"]}}},
    ]
    return schemas, {"load_skill": load_skill, "read_skill_file": read_skill_file}