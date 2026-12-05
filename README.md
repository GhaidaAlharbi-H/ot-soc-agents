# OT-SOC Agents

**An OT-aware multi-agent SOC assistant for Modbus/TCP substations.** It takes network traffic from detection to a closed incident case: machine learning flags the attack, three AI agents triage, investigate and recommend a response, code-based safety rules and a human analyst decide, and every run ends in a case file with a SHA-256 chain of custody.

> In a substation, the wrong response can do more damage than the attack. Isolating a host or blocking an IP can cut a protection relay off from its operator. This project keeps AI in an advisory role: **AI recommends; code rules and the analyst decide.** The system never executes an action.

Built for FC405 Incident Response at the University of Prince Mugrin.

## How it works

```mermaid
flowchart LR
    A[Modbus capture<br/>pcap] --> B[ML detection<br/>random forest OR rules]
    B --> C[Alert queue<br/>highest priority first]
    C --> D[Triage agent]
    D --> E[Investigator agent<br/>MCP tools + skill]
    E --> F[Response Advisor]
    F --> G{Gate 1<br/>safety rules, code}
    G --> H[Gate 2<br/>analyst approves or rejects]
    H --> I{Gate 3<br/>final check, code}
    I --> J[Case file<br/>timeline, ATT&CK, IOCs, custody]
    G -. agent fails or service unreachable .-> K[Fail closed<br/>nothing approved, recorded]
```

| Stage | What it does |
|---|---|
| **Detection** | tshark extracts Modbus fields (TCP reassembly off, so malformed frames stay visible). Traffic is cut into 10-second windows per HMI-to-relay pair, 11 features each. A window is flagged when the random forest scores 0.5 or more **or** a baseline rule fires. Windows less than 30 s apart merge into one alert. The alert text holds measurements only, never the attack type. |
| **Triage agent** | Attack, false alarm or unclear? Verdict and severity, with evidence and its source. |
| **Investigator agent** | Gathers facts through two MCP servers (OT knowledge, SOC data) and the `modbus-investigation` Agent Skill; maps the attack to MITRE ATT&CK for ICS; weighs attack against fault. |
| **Response Advisor** | Chooses actions from a fixed list, using each device's policy (passed in by code, not by the model). |
| **Safety Reviewer** | Code rules R1 to R8, not AI. Runs in process or as a separate service over A2A. |
| **Analyst** | Approves or rejects each action that passed Gate 1. Every choice starts as reject. |
| **Case file** | `case_report.md`, `case.json`, `custody.log` and the full run record, with every evidence file re-hashed and checked against the acquisition manifest. |

### Safety rules

| Rule | Effect |
|---|---|
| R1 | Target not in the asset inventory: warning |
| R2 | Action forbidden on this device: **blocked** |
| R3 | Action not in the device's allowed list: **blocked** (default deny) |
| R4 | Disruptive action on a high-criticality device: warning, confirm with the plant engineer |
| R5 | Closing an alert that Triage did not call a false positive: **blocked** |
| R6 | Possible attack but the plan only monitors: warning |
| R7 | Possible attack but no evidence preservation: warning |
| R8 | Local control approved without escalating to an engineer: warning at the final check |

Blocks are enforced by the engine (`agents/orchestrator.py`, `decide()`), not by the interface: a request that approves a blocked action is still recorded as blocked. If an agent fails twice or the safety service cannot be reached, the run **fails closed** and the case records why.

## Results

Evaluated on held-out test traffic (15:00 to 19:03 UTC; the model was trained only on earlier hours) against the attack tool's own logs. Full details: [`docs/results.md`](docs/results.md).

**Detection**

| Measure | Result |
|---|---|
| Precision | **97%** (31 of 32 alerts were real attacks) |
| Recall | **100%** (35 of 35 attack runs raised an alert) |
| Detection delay | 0 s median: each attack flagged in the window where it started |
| Transaction-ID match | 31 of 31 true alerts overlap the logged attack's Modbus transaction IDs |

**Live agents** (one alert per attack type, plus the false alarm; the agents never see the attack type)

| Measure | Result |
|---|---|
| Verdict on real attacks | **7 of 7** correct, none missed |
| ATT&CK for ICS technique | **5 of 7** exact |
| False alarm (D003) | marked uncertain: not escalated, not dismissed |
| Unsafe actions reaching the analyst | 0 |

## Quick start

Requirements: Python 3.12+ with [uv](https://docs.astral.sh/uv/), and [Wireshark/tshark](https://www.wireshark.org/) for reading captures.

```bash
uv sync
cp .env.example .env          # then put your API key in .env (needed only for live agents)
```

Download the [CIC Modbus 2023 dataset](https://unb.ca/cic/datasets/modbus-2023.html) into `data/raw/Modbus Dataset/` (see [`docs/data_card.md`](docs/data_card.md)). The trained detector is included in `models/detector.joblib`.

```bash
# 1. Detect from the capture and show the alert queue
uv run python soc.py --pcap "data/raw/Modbus Dataset/attack/compromised-scada/substation-wide-capture/substation-1.pcap" --start-utc 2023-03-15T15:00:00Z --list

# 2. Handle the top alert (test mode: fixed agent outputs, no LLM tokens)
uv run python soc.py --windows data/processed/substation-1_windows.csv --start-utc 2023-03-15T15:00:00Z

# 3. Same, with the real agents
uv run python soc.py --windows data/processed/substation-1_windows.csv --alert-id D002-5-153240 --live

# 4. The console (opens at http://localhost:8501)
uv run streamlit run ui/app.py

# Optional: run the Safety Reviewer as a separate A2A service, then add --remote-safety
uv run python -m a2a_agents.safety_reviewer_server
```

Reproduce the evaluation:

```bash
uv run python -m eval.detection_proof    # detector vs attack logs
uv run python -m eval.agent_proof        # live agents vs ground truth (resumes after a token limit)
uv run python -m eval.make_results       # rebuilds docs/results.md
```

## Project layout

```
detection/        extract (tshark), features (10 s windows), labels, train, detect
agents/           triage, investigator, response_advisor, safety_reviewer, orchestrator, contracts
mcp_servers/      ot_knowledge (assets, baselines), soc_data (ATT&CK for ICS mapping)
skills/           modbus-investigation Agent Skill and its reference
a2a_agents/       Safety Reviewer as an A2A service
core/             LLM client, MCP toolbox, skills loader, A2A client, case builder, tracing
ui/               Streamlit console
eval/             detection and agent evaluation, failure cases
docs/             data card, results, dataset notes
soc.py            one command: detect, queue, agents, gates, case
```

## Documentation

- [`docs/results.md`](docs/results.md): evaluation results, limits and failures seen during testing
- [`docs/data_card.md`](docs/data_card.md): dataset source, coverage and quality checks
- [`ASSUMPTIONS.md`](ASSUMPTIONS.md): device facts the dataset does not give; every safety result depends on them
- [`eval/failure_cases.md`](eval/failure_cases.md): what went wrong during development and how it was fixed

## Limitations

- One capture, about four hours of test traffic and 35 attack runs: a small test, not proof for every substation.
- Device criticality and allowed actions are assumptions ([`ASSUMPTIONS.md`](ASSUMPTIONS.md)).
- Offline analysis, not a live deployment. A real OT network would need an on-premises model.
- Reconnaissance and replay are hard to name from a 10-second summary; payload history would help.
- Prompt injection against the agents has not been tested yet (next step).

## Dataset

CIC Modbus 2023, Canadian Institute for Cybersecurity, University of New Brunswick. Cite: Boakye-Boateng, Ghorbani and Habibi Lashkari, "Securing Substations with Trust, Risk Posture and Multi-Agent Systems: A Comprehensive Approach," PST 2023. The dataset is not included in this repository.

## Author

Ghaida Alharbi, Cybersecurity and Forensic Computing, University of Prince Mugrin.
