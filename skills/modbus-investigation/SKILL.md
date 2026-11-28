---

name: modbus-investigation

description: Step-by-step procedure for investigating a Modbus/TCP alert in an OT substation network. Profiles the devices, compares traffic with the measured baseline, interprets protocol details, maps the activity to MITRE ATT\&CK for ICS, and weighs attack against fault. Use when an alert involves Modbus traffic and needs investigation beyond triage.

---

# Modbus alert investigation

Goal: turn an alert into evidence-backed findings for the Response Advisor.

Investigate only. Do not recommend or take response actions.

## Step 1 - Profile every device

- Call get_asset for every IP in the alert, source and target.

- Note role, criticality and register map. Keep "observed" and "assumed" facts separate.

- An IP that is not in the asset list is itself a finding: an unknown device on the OT network.

## Step 2 - Compare with the baseline

- Call get_baseline for each source -> target pair.

- Write every deviation with numbers: the alert value against the baseline value.

| Check | Baseline field |
|---|---|
| Write rate | normal_writes_per_hour |
| Write addresses | normal_write_addresses |
| Read size | max_read_quantity |
| Exception replies | exception_replies |
| Several requests in one packet | multi_message_packets |
| Header length mismatches | header_length_mismatches |
| Poll timing | poll_interval_s |

- No baseline for a pair means the two devices never talk in normal operation. That is a finding.

## Step 3 - Interpret protocol details

- Do not state Modbus facts from memory.

- When the alert mentions function codes, exception codes, quantities or header lengths,

&#x20; read references/modbus-reference.md with read_skill_file.

## Step 4 - Map to MITRE ATT\&CK for ICS

- Call lookup_ics_technique with the suspected attack type or a technique ID.

- Report technique_id, technique_name and mapping_confidence.

- If mapping_confidence is low or low-medium, say the mapping is tentative.

## Step 5 - Attack or fault?
List the evidence for each explanation. These are analyst heuristics, not proof.

Rules for evidence:
- Baseline values describe NORMAL traffic, not this alert. Use a baseline value only
  when you compare it with an alert value (example: the alert shows header length
  mismatches, the baseline shows 0).
- If the alert does not say something (for example, whether the device replied with
  exceptions), it is unknown. Put it in open_questions, not in the evidence lists.
- A known, legitimate source IP is not evidence of a fault. A compromised HMI or IED
  sends attacks from its real address.
- Leave a list empty rather than fill it with weak or unrelated points.

Points toward an attack:
- The source is outside the OT network or not in the asset list.
- Writes to addresses outside normal_write_addresses.
- Reads at the protocol maximum size.
- Invalid values or malformed frames repeated at a high rate.
- Traffic on a pair that has no baseline.

Points toward a fault or misconfiguration:
- Only one device's replies change; requests stay normal.
- Slow drift instead of a sudden change.
- No writes at all.
- A change record that a human can confirm.

If the evidence fits both, say so. Do not force a conclusion.
## Output

- findings: each with fact and source (alert, observed, assumed, baseline, reference, attack_map)

- technique: technique_id, technique_name, mapping_confidence

- hypothesis: attack, fault or undetermined, with the evidence for each

- open_questions: what a human should check next
