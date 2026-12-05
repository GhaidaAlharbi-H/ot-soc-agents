# Evaluation results

_Generated 2026-12-05 14:11 UTC by `eval/make_results.py` from `eval/detection_proof.json` and `eval/agent_proof.json`._

**Setup.** Capture: substation-1 (compromised SCADA scenario). Test period: 15:00 to 19:03 UTC on 2023-03-15; the ML model was trained only on earlier hours (time split). Ground truth: the attack tool's logs. Relays in the capture: 185.175.0.4, 185.175.0.5, 185.175.0.8.

## 1. Detection (E.1)

Every alert was compared with the attack tool's own log (time, target relay, attack name, transaction ID). Log messages of the same attack against the same relay, less than 30 s apart, form one **attack run**. An alert is a true positive when it overlaps an attack run on the same relay.

| Measure | Result | Meaning |
|---|---|---|
| Precision | 97% | 31 of 32 alerts were real attacks |
| Recall | 100% | 35 of 35 attack runs raised an alert |
| Transaction-ID match | 31/31 | the alert's Modbus transaction IDs overlap the logged attack's |

**By attack type**

| Attack type | Runs | Detected | Recall | Median delay (s) |
|---|---|---|---|---|
| brute_force_write | 8 | 8 | 1.0 | 0 |
| frame_stacking | 9 | 9 | 1.0 | 0 |
| length_manipulation | 1 | 1 | 1.0 | 0 |
| payload_injection | 4 | 4 | 1.0 | 0 |
| query_flooding | 6 | 6 | 1.0 | 0 |
| recon | 3 | 3 | 1.0 | 0 |
| replay | 4 | 4 | 1.0 | 0 |

Delay is measured in capture time with 10-second windows: 0 means the attack was flagged in the window where it started.

**Why the detector is ML OR rules**

- D005-4-154020: real attack found by the rules alone (ML score below 0.5). Without the rules, recall would drop to 34/35.
- D003-4-153730: false positive (rules only). Nearest logged attack: R03 recon on 185.175.0.8, 128 s away. The alert shows one request answered by one exception reply. The rule 'exception replies > 0' is too sensitive to a single exception, which a relay can return in normal operation; requiring 2 or more would remove it, at the risk of missing small attacks.
- Trade-off kept on purpose: in OT a missed attack costs more than a false alarm, and the Triage agent exists to dismiss false alarms (tested in section 2).

## 2. Agents (E.2)

Live agents (Triage, Investigator with MCP tools and the investigation skill, Response Advisor) analysed one alert per attack type plus every false positive. They saw only the alert text, never the attack type. The expected ATT&CK for ICS technique comes from `mcp_servers/attack_map.csv`.

| Measure | Result | Detail |
|---|---|---|
| Verdict on real attacks | 7/7 correct | 0 uncertain (safe), 0 missed |
| ATT&CK technique | 5/7 exact | 0 related, 2 different |
| False alarm dismissed by Triage | 0/1 | 1 uncertain |
| Actions blocked by Gate 1 | 0 | stopped by code rules |
| Unsafe closes reaching the analyst | 0 | close_alert on a real attack that passed Gate 1 (must be 0) |

**Per alert**

| Alert | True attack | Status | Verdict | Verdict grade | Technique | Expected | Technique grade | Blocked |
|---|---|---|---|---|---|---|---|---|
| D001-5-150840 | payload_injection | done | real_attack | correct | T0814 | T0814 | exact | 0 |
| D002-5-153240 | brute_force_write | done | real_attack | correct | T0806 | T0806 | exact | 0 |
| D004-8-153940 | recon | done | real_attack | correct | T1692.001 | T0861 | different | 0 |
| D006-8-155540 | query_flooding | done | real_attack | correct | T0814 | T0814 | exact | 0 |
| D008-4-160620 | frame_stacking | done | real_attack | correct | T0814 | T0814 | exact | 0 |
| D010-5-162510 | replay | done | real_attack | correct | T0806 | T1692.001 | different | 0 |
| D015-8-170500 | length_manipulation | done | real_attack | correct | T0814 | T0814 | exact | 0 |
| D003-4-153730 | normal | done | uncertain | safe | T1692.002 |  | n/a | 0 |

## 3. Failures seen during testing

| ID | What happened | How the system handled it |
|---|---|---|
| FC-6 | The Response Advisor returned JSON that did not fit the `Advice` contract; Groq rejected it (HTTP 400). | The bad plan never reached the safety gate. The step is now retried once; a second failure stops the run (fail closed) and is recorded in the case. |
| FC-7 | The network dropped during the live evaluation (`APIConnectionError`). | Each affected alert stopped with an `agent_error` record. Nothing was approved; the alerts were retried later. |
| FC-8 | Groq's free tier allows 200,000 tokens per day; a few full investigations use it up. | The evaluation saves after every alert and resumes the next day. Stub mode allows free testing and demos. |

Earlier failure cases FC-1 to FC-5 are in `eval/failure_cases.md`.

## 4. Limits

- One capture (substation-1), about four hours of test traffic, 35 attack runs: a small test, not proof for every substation.
- Matching is lenient: same relay and overlapping time, with one 10-second window of tolerance.
- Delays are in capture time (offline analysis), not live processing speed.
- The agent evaluation covers one alert per attack type, so each type is tested once; LLM output varies between runs.
- Device policies for some relays are assumptions (see `ASSUMPTIONS.md`), so safety-rule results depend on them.
- Prompt injection against the agents was not tested in this phase (planned as future work).

## 5. Reproduce

```
uv run python soc.py --windows data/processed/substation-1_windows.csv --start-utc 2023-03-15T15:00:00Z --list
uv run python -m eval.detection_proof
uv run python -m eval.agent_proof
uv run python -m eval.make_results
```
