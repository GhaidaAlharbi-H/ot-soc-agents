"""L4.2: one Investigator run on an alert from the L2 suite (default A2-length)."""
import json
import sys
from pathlib import Path

from agents.investigator import investigate


def load_alert(alert_id):
    data = json.loads(Path("eval/l2_alerts.json").read_text(encoding="utf-8"))
    if isinstance(data, dict) and alert_id in data:
        item = data[alert_id]
    else:
        items = data if isinstance(data, list) else \
            next(v for v in data.values() if isinstance(v, list))
        item = next((a for a in items if alert_id in a.values()), None)
        if item is None:
            raise SystemExit(f"alert {alert_id} not found in eval/l2_alerts.json")
    if isinstance(item, str):
        return item
    for key in ("alert", "alert_text", "text"):
        if key in item:
            return item[key]
    raise SystemExit(f"no alert text field; keys are {list(item)}")


alert_id = sys.argv[1] if len(sys.argv) > 1 else "A2-length"
alert = load_alert(alert_id)
print(f"ALERT {alert_id}:\n{alert}\n")

result, run, calls, checks = investigate(alert)

print("TOOL CALLS IN ORDER:")
for i, (name, args) in enumerate(calls, 1):
    print(f"  {i:2}. {name} {json.dumps(args)}")

print("\nPROCESS CHECK (did it follow the skill on its own?):")
for check, ok in checks.items():
    print(f"  {'YES' if ok else 'NO '}  {check}")

print("\nRESULT:")
print(result.model_dump_json(indent=2))