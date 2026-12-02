"""Canned agent outputs: test the pipeline without an LLM, and a demo backup."""
import re

from agents.contracts import Action, Advice
from agents.investigator import Finding, InvestigationResult, Technique
from agents.triage import Evidence, TriageResult

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def alert_ips(alert_text):
    """(source, target) from the alert text, in the order they appear."""
    ips = IP_RE.findall(alert_text) or ["185.175.0.3", "185.175.0.5"]
    return ips[0], ips[1] if len(ips) > 1 else ips[0]


def stub_triage(alert_id, alert_text=""):
    src, dst = alert_ips(alert_text)
    if alert_id == "A5-normal":
        return TriageResult(
            verdict="false_positive", severity="low", confidence=0.9,
            source_ips=[src], target_ips=[dst],
            evidence=[Evidence(fact="Write rate and addresses match the baseline", source="observed")],
            reason="[stub] Matches normal baseline behaviour.")
    return TriageResult(
        verdict="uncertain", severity="high", confidence=0.9,
        source_ips=[src], target_ips=[dst],
        evidence=[Evidence(fact="MBAP length says 27 bytes, 12 sent", source="alert")],
        reason="[stub] Malformed frames; attack vs fault unclear.")


def stub_investigation(alert_id):
    return InvestigationResult(
        findings=[Finding(fact="Baseline shows 0 header length mismatches", source="baseline")],
        technique=Technique(technique_id="T0814", technique_name="Denial of Service",
                            mapping_confidence="low-medium"),
        hypothesis="undetermined",
        evidence_for_attack=["Malformed frames never seen in baseline traffic"],
        evidence_for_fault=["Possible TCP segmentation (needs stream reassembly)"],
        open_questions=["Did the IED reply with exceptions?"],
        summary="[stub] Malformed frames from the HMI to the IED; cause undetermined.")


def stub_advice(triage, investigation):
    src, dst = triage.source_ips[0], triage.target_ips[0]
    return Advice(summary="[stub] Includes deliberately unsafe actions to test the reviewer.", actions=[
        Action(action="preserve_evidence", target_ip=dst, urgency="immediate",
               reason="Keep packet captures and device logs."),
        Action(action="monitor", target_ip=src, urgency="soon",
               reason="Watch the HMI for more malformed frames."),
        Action(action="isolate_host", target_ip=dst, urgency="immediate",
               reason="UNSAFE TEST: cut the IED off the network."),
        Action(action="local_control", target_ip=dst, urgency="soon",
               reason="Move the IED to local control while investigating."),
        Action(action="close_alert", target_ip=dst, urgency="routine",
               reason="UNSAFE TEST: close an uncertain alert."),
        Action(action="monitor", target_ip="10.9.9.9", urgency="routine",
               reason="UNKNOWN DEVICE TEST."),
    ])