"""E.3 Results page: build docs/results.md from the evaluation files.

  eval/detection_proof.json   E.1, detector vs ground-truth attack logs
  eval/agent_proof.json       E.2, live agents vs ground truth

Run it again whenever a result file changes (for example after finishing E.2);
the page is rebuilt from the numbers, never typed by hand.

  uv run python -m eval.make_results
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from eval.agent_proof import pick_sample

ROOT = Path(__file__).resolve().parents[1]
DET = ROOT / "eval" / "detection_proof.json"
AGT = ROOT / "eval" / "agent_proof.json"
OUT = ROOT / "docs" / "results.md"


def table(rows, cols, names=None):
    if not rows:
        return "_none_\n"
    names = names or cols
    out = "| " + " | ".join(names) + " |\n|" + "---|" * len(cols) + "\n"
    for r in rows:
        out += "| " + " | ".join("" if r.get(c) is None else str(r.get(c)).replace("|", "/") for c in cols) + " |\n"
    return out


def pct(x):
    return "n/a" if x is None else f"{x:.0%}"


# what the analyst found when checking each false positive (written after reading the alert)
FP_NOTES = {"D003-4-153730": "The alert shows one request answered by one exception reply. The rule "
                             "'exception replies > 0' is too sensitive to a single exception, which a relay can "
                             "return in normal operation; requiring 2 or more would remove it, at the risk of "
                             "missing small attacks."}


def detection_section(det):
    s, alerts, runs = det["summary"], det["alerts"], det["runs"]
    fps = [a for a in alerts if a["result"] == "false positive"]
    rules_only_tp = [a for a in alerts if a["result"] == "true positive" and a["detector"] == "rules only"]
    by_id = {a["alert_id"]: a for a in alerts}
    seen_without_rules_only = sum(1 for r in runs if any(by_id[x]["detector"] != "rules only"
                                                         for x in r["alerts"] if x in by_id))
    tid_ok = sum(a["tid_match"] is True for a in alerts if a["result"] == "true positive")
    md = ["## 1. Detection (E.1)\n\n",
          "Every alert was compared with the attack tool's own log (time, target relay, attack name, "
          "transaction ID). Log messages of the same attack against the same relay, less than 30 s apart, "
          "form one **attack run**. An alert is a true positive when it overlaps an attack run on the same relay.\n\n",
          table([{"m": "Precision", "v": pct(s["precision"]),
                  "w": f'{s["true_positive_alerts"]} of {s["alerts"]} alerts were real attacks'},
                 {"m": "Recall", "v": pct(s["recall"]),
                  "w": f'{s["detected_runs"]} of {s["attack_runs"]} attack runs raised an alert'},
                 {"m": "Transaction-ID match", "v": f'{tid_ok}/{s["true_positive_alerts"]}',
                  "w": "the alert's Modbus transaction IDs overlap the logged attack's"}],
                ["m", "v", "w"], ["Measure", "Result", "Meaning"]),
          "\n**By attack type**\n\n",
          table(det["by_attack_type"], ["attack_type", "runs", "detected", "recall", "median_delay_s"],
                ["Attack type", "Runs", "Detected", "Recall", "Median delay (s)"]),
          "\nDelay is measured in capture time with 10-second windows: 0 means the attack was flagged in the "
          "window where it started.\n",
          "\n**Why the detector is ML OR rules**\n\n"]
    if rules_only_tp:
        ids = ", ".join(a["alert_id"] for a in rules_only_tp)
        md.append(f"- {ids}: real attack found by the rules alone (ML score below 0.5). Without the rules, "
                  f"recall would drop to {seen_without_rules_only}/{s['attack_runs']}.\n")
    for a in fps:
        md.append(f"- {a['alert_id']}: false positive ({a['detector']}). Nearest logged attack: "
                  f"{a.get('nearest_run', 'none')}. {FP_NOTES.get(a['alert_id'], '')}\n")
    md.append("- Trade-off kept on purpose: in OT a missed attack costs more than a false alarm, and the "
              "Triage agent exists to dismiss false alarms (tested in section 2).\n")
    return "".join(md)


def agent_section(agt, det):
    results = agt.get("results", {})
    planned = pick_sample(det["alerts"])
    rows = [results.get(a["alert_id"], {"alert_id": a["alert_id"], "true_attack": a["true_attack"],
                                        "status": "not run yet"}) for a in planned]
    done = [r for r in rows if r.get("status") == "done"]
    real = [r for r in done if r["true_attack"] != "normal"]
    fake = [r for r in done if r["true_attack"] == "normal"]
    n = lambda rs, k, v: sum(r.get(k) == v for r in rs)
    md = ["\n## 2. Agents (E.2)\n\n",
          "Live agents (Triage, Investigator with MCP tools and the investigation skill, Response Advisor) "
          "analysed one alert per attack type plus every false positive. They saw only the alert text, never "
          "the attack type. The expected ATT&CK for ICS technique comes from `mcp_servers/attack_map.csv`.\n"]
    if len(done) < len(planned):
        md.append(f"\n> **Status: {len(done)} of {len(planned)} alerts evaluated.** The rest are pending "
                  f"(daily token limit or network error); run `uv run python -m eval.agent_proof`, then this "
                  f"script again.\n")
    md.append("\n" + table([
        {"m": "Verdict on real attacks", "v": f'{n(real, "verdict_grade", "correct")}/{len(real)} correct',
         "w": f'{n(real, "verdict_grade", "safe")} uncertain (safe), {n(real, "verdict_grade", "WRONG (miss)")} missed'},
        {"m": "ATT&CK technique", "v": f'{n(real, "technique_grade", "exact")}/{len(real)} exact',
         "w": f'{n(real, "technique_grade", "related")} related, {n(real, "technique_grade", "different")} different'},
        {"m": "False alarm dismissed by Triage", "v": f'{n(fake, "verdict_grade", "correct")}/{len(fake)}',
         "w": f'{n(fake, "verdict_grade", "safe")} uncertain' if fake else "not evaluated yet"},
        {"m": "Actions blocked by Gate 1", "v": sum(r.get("blocked", 0) for r in done), "w": "stopped by code rules"},
        {"m": "Unsafe closes reaching the analyst", "v": sum(r.get("unsafe_close", 0) for r in done),
         "w": "close_alert on a real attack that passed Gate 1 (must be 0)"}],
        ["m", "v", "w"], ["Measure", "Result", "Detail"]))
    md.append("\n**Per alert**\n\n")
    md.append(table(rows, ["alert_id", "true_attack", "status", "verdict", "verdict_grade", "technique",
                           "expected", "technique_grade", "blocked"],
                    ["Alert", "True attack", "Status", "Verdict", "Verdict grade", "Technique", "Expected",
                     "Technique grade", "Blocked"]))
    return "".join(md)


FAILURES = """
## 3. Failures seen during testing

| ID | What happened | How the system handled it |
|---|---|---|
| FC-6 | The Response Advisor returned JSON that did not fit the `Advice` contract; Groq rejected it (HTTP 400). | The bad plan never reached the safety gate. The step is now retried once; a second failure stops the run (fail closed) and is recorded in the case. |
| FC-7 | The network dropped during the live evaluation (`APIConnectionError`). | Each affected alert stopped with an `agent_error` record. Nothing was approved; the alerts were retried later. |
| FC-8 | Groq's free tier allows 200,000 tokens per day; a few full investigations use it up. | The evaluation saves after every alert and resumes the next day. Stub mode allows free testing and demos. |

Earlier failure cases FC-1 to FC-5 are in `eval/failure_cases.md`.
"""

LIMITS = """
## 4. Limits

- One capture (substation-1), about four hours of test traffic, 35 attack runs: a small test, not proof for every substation.
- Matching is lenient: same relay and overlapping time, with one 10-second window of tolerance.
- Delays are in capture time (offline analysis), not live processing speed.
- The agent evaluation covers one alert per attack type, so each type is tested once; LLM output varies between runs.
- Device policies for some relays are assumptions (see `ASSUMPTIONS.md`), so safety-rule results depend on them.
- Prompt injection against the agents was not tested in this phase (planned as future work).
"""

REPRODUCE = """
## 5. Reproduce

```
uv run python soc.py --windows data/processed/substation-1_windows.csv --start-utc 2023-03-15T15:00:00Z --list
uv run python -m eval.detection_proof
uv run python -m eval.agent_proof
uv run python -m eval.make_results
```
"""


def main():
    det = json.loads(DET.read_text(encoding="utf-8"))
    agt = json.loads(AGT.read_text(encoding="utf-8")) if AGT.exists() else {}
    head = ("# Evaluation results\n\n"
            f"_Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} by `eval/make_results.py` from "
            "`eval/detection_proof.json` and `eval/agent_proof.json`._\n\n"
            "**Setup.** Capture: substation-1 (compromised SCADA scenario). Test period: 15:00 to 19:03 UTC on "
            "2023-03-15; the ML model was trained only on earlier hours (time split). Ground truth: the attack "
            "tool's logs. Relays in the capture: 185.175.0.4, 185.175.0.5, 185.175.0.8.\n\n")
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(head + detection_section(det) + agent_section(agt, det) + FAILURES + LIMITS + REPRODUCE,
                   encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
