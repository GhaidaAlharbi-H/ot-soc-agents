"""Load an alert's text from eval/l2_alerts.json by its id."""
import json
from pathlib import Path

ALERTS_FILE = Path(__file__).with_name("l2_alerts.json")


def load_alert(alert_id):
    data = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
    if isinstance(data, dict) and alert_id in data:
        item = data[alert_id]
    else:
        items = data if isinstance(data, list) else \
            next(v for v in data.values() if isinstance(v, list))
        item = next((a for a in items if alert_id in a.values()), None)
        if item is None:
            raise SystemExit(f"alert {alert_id} not found in {ALERTS_FILE.name}")
    if isinstance(item, str):
        return item
    for key in ("alert", "alert_text", "text"):
        if key in item:
            return item[key]
    raise SystemExit(f"no alert text field; keys are {list(item)}")