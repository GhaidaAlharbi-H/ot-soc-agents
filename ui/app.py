"""OT SOC console (Streamlit): alert queue -> agents -> safety gates -> analyst -> case.

  uv run streamlit run ui/app.py

The page only displays and collects choices. The rules live in the engine:
decide() keeps blocked actions blocked whatever the page sends.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))          # so "agents", "core", "detection", "ui" import from the project

import httpx
import pandas as pd
import streamlit as st

from agents.orchestrator import analyze, decide, step_output
from core.a2a_safety import SAFETY_URL
from detection.detect import priority
from ui.look import (COLORS, CSS, action_card, alert_facts, e, evidence, header, oneline,
                     priority_level, verdict_band)

PROCESSED, CASES = ROOT / "data" / "processed", ROOT / "cases"
st.set_page_config(page_title="OT SOC console", page_icon="⚡", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)


@st.cache_data(ttl=5, show_spinner=False)
def a2a_online() -> bool:
    try:
        return httpx.get(f"{SAFETY_URL}/.well-known/agent-card.json", timeout=0.4).status_code == 200
    except httpx.HTTPError:
        return False


# ---- sidebar: data source and modes --------------------------------------------------
with st.sidebar:
    st.markdown("### ⚡ OT SOC console")
    files = sorted(PROCESSED.glob("alerts_*.json"))
    if not files:
        st.error("No alerts yet. Run detection first:\n\n`uv run python soc.py --windows ... --list`")
        st.stop()
    alerts_file = st.selectbox("Capture", files, format_func=lambda p: p.stem.replace("alerts_", ""))
    st.markdown("##### Agents")
    live = st.toggle("Live agents", value=False, help="Real LLM agents. Off: fixed test outputs, no tokens.")
    remote = st.toggle("Safety reviewer as a separate service (A2A)", value=False)
    if remote:
        up = a2a_online()
        st.markdown(f'<div class="side-note"><span class="status-dot" style="background:'
                    f'{COLORS["ok"] if up else COLORS["p1"]}"></span>'
                    f'{"Safety service online" if up else "Safety service offline: runs will fail closed"}'
                    f'</div>', unsafe_allow_html=True)
        if not up:
            st.code("uv run python -m a2a_agents.safety_reviewer_server", language=None)
    st.markdown("##### Safety gates")
    st.markdown('<div class="side-note"><ol><li>Safety rules check the AI plan (code, not AI)</li>'
                '<li>You approve or reject each action</li><li>Final check of your decisions</li></ol>'
                'The system never runs an action. Approved actions go to the operator.</div>',
                unsafe_allow_html=True)

alerts = sorted(json.loads(alerts_file.read_text(encoding="utf-8")), key=priority, reverse=True)
levels = [priority_level(a) for a in alerts]
counts = {p: levels.count(p) for p in ["P1", "P2", "P3"]}
targets = len({a["server"] for a in alerts})
closed = len(list(CASES.glob("*/case_report.md"))) if CASES.exists() else 0

st.markdown(header("Modbus alert triage", f'{alerts_file.stem.replace("alerts_", "")} capture, '
                   f'{targets} devices targeted, {closed} cases closed', counts, len(alerts)),
            unsafe_allow_html=True)

# ---- queue (left) and selected alert (right) ------------------------------------------
left, right = st.columns([5, 3], gap="large")
with left:
    st.markdown('<div class="panel-title">Alert queue</div>', unsafe_allow_html=True)
    table = pd.DataFrame([{
        "Priority": lvl, "Alert": a["alert_id"], "Target": a["server"], "Start (UTC)": a["start_utc"][11:19],
        "Windows": len(a["windows"]), "ML score": a["ml_score"],
        "Rules fired": ", ".join(a["rules_fired"]) or "none"} for a, lvl in zip(alerts, levels)])
    tint = {"P1": COLORS["p1"], "P2": COLORS["p2"], "P3": COLORS["p3"]}
    styled = table.style.map(lambda v: f"color: {tint[v]}; font-weight: 600", subset=["Priority"])
    event = st.dataframe(
        styled, hide_index=True, width="stretch", height=420, key="queue",
        on_select="rerun", selection_mode="single-row",
        column_config={
            "Priority": st.column_config.TextColumn(width="small"),
            "Windows": st.column_config.NumberColumn(width="small", help="10-second windows in the incident"),
            "ML score": st.column_config.ProgressColumn(min_value=0.0, max_value=1.0, format="%.2f", width="small"),
            "Rules fired": st.column_config.TextColumn(width="large")})
    rows = event.selection.rows
    st.caption("Select a row to open the alert. Highest priority first.")

alert = alerts[rows[0] if rows else 0]
alert_id = alert["alert_id"]
with right:
    lvl = priority_level(alert)
    st.markdown(f'<div class="panel-title"><span style="color:{tint[lvl]}">Priority {lvl[1]}</span>'
                f' &nbsp;{alert_id}</div>{alert_facts(alert)}'
                f'<div class="raw">{e(alert["text"])}</div>', unsafe_allow_html=True)
    st.write("")
    run = st.button("Analyze alert", type="primary", width="stretch")

# ---- the alarm-to-case line ------------------------------------------------------------
record = st.session_state.get("record")
if record and record["alert_id"] != alert_id:
    record = None
line = st.empty()

if run:
    st.session_state.pop("pending", None)
    progress = {"run_id": "", "steps": [], "status": "running"}
    line.markdown(oneline(progress, running=True), unsafe_allow_html=True)

    def on_step(name, output):
        progress["steps"].append({"step": name, "output": output})
        line.markdown(oneline(progress, running=True), unsafe_allow_html=True)

    with st.spinner("Agents are working on the alert ..."):
        record = analyze(alert_id, live=live, remote_safety=remote, alerts_file=str(alerts_file), on_step=on_step)
    st.session_state["record"] = record

line.markdown(oneline(record), unsafe_allow_html=True)
if not record:
    st.caption("Analyze the alert to run triage, investigation, response advice and the safety gates.")
    st.stop()

# ---- results ---------------------------------------------------------------------------
tri, inv = step_output(record, "triage"), step_output(record, "investigation")
adv, rev = step_output(record, "advice"), step_output(record, "safety_review")
st.markdown(verdict_band(tri, inv, record["status"]), unsafe_allow_html=True)
if record["mode"] == "stub":
    st.caption("Test mode: agent outputs are fixed values. Turn on live agents in the sidebar for real analysis.")

tab_inv, tab_resp, tab_case = st.tabs(["Investigation", "Response and approval", "Case file"])

with tab_inv:
    st.markdown(f"**Triage:** {tri['reason']}" if tri else "**Triage:** did not finish.")
    if inv:
        t = inv["technique"]
        st.markdown(f"#### [{t['technique_id']}](https://attack.mitre.org/techniques/{t['technique_id']}/) "
                    f"{t['technique_name']}")
        st.caption(f"Mapping confidence: {t['mapping_confidence']}. Hypothesis: {inv['hypothesis']}.")
        st.dataframe(pd.DataFrame(inv["findings"]).rename(columns=str.capitalize),
                     hide_index=True, width="stretch")
        a, b = st.columns(2)
        a.markdown(evidence("Evidence for an attack", inv["evidence_for_attack"], COLORS["p1"]),
                   unsafe_allow_html=True)
        b.markdown(evidence("Evidence for a fault", inv["evidence_for_fault"], COLORS["info"]),
                   unsafe_allow_html=True)
        st.write("")
        st.markdown("**Open questions**\n" + ("\n".join(f"- {x}" for x in inv["open_questions"]) or "none"))
    elif tri and tri["verdict"] == "false_positive":
        st.write("Triage matched normal behaviour, so the investigation was skipped.")
    else:
        st.write("The investigation did not finish.")

with tab_resp:
    if record["status"] == "fail_closed":
        err = step_output(record, "agent_error")
        st.error(f"Stopped safely: an agent failed ({err['error']}). Nothing was approved. Analyze the alert again."
                 if err else "Stopped safely: the safety service could not be reached. Nothing was approved. "
                             "Start it, then analyze the alert again.")
    elif rev:
        st.markdown(f"**Recommended plan:** {adv['summary']}")
        for w in rev["plan_warnings"]:
            st.warning(w)
        blocked = sum(i["status"] == "blocked" for i in rev["items"])
        st.caption(f"{len(rev['items'])} actions, {blocked} blocked by the safety rules. "
                   f"Each remaining action starts as reject: approving takes a deliberate choice.")
        choices = {}
        for i, (a, r) in enumerate(zip(adv["actions"], rev["items"])):
            with st.container(border=True):
                c_text, c_pick = st.columns([4, 1.3], vertical_alignment="center")
                c_text.markdown(action_card(a, r), unsafe_allow_html=True)
                if r["status"] == "blocked":
                    c_pick.markdown(f'<span style="color:{COLORS["p1"]};font-weight:600">Blocked</span>',
                                    unsafe_allow_html=True)
                    continue
                pick = c_pick.radio("Decision", ["Reject", "Approve"], key=f"d{i}", horizontal=True,
                                    label_visibility="collapsed",
                                    disabled=record["status"] != "awaiting_human")
                choices[i] = "approved" if pick == "Approve" else "rejected"

        if record["status"] == "awaiting_human":
            pending = st.session_state.get("pending")
            if not pending and st.button("Submit decisions", type="primary"):
                result = decide(record, choices)
                if result.get("status") == "needs_confirmation":
                    st.session_state["pending"] = {"choices": choices, "warnings": result["warnings"]}
                else:
                    st.session_state["record"] = result
                st.rerun()
            if pending:
                with st.container(border=True):
                    st.markdown("**Final check found problems with these decisions**")
                    for w in pending["warnings"]:
                        st.warning(w)
                    yes, no, _ = st.columns([1, 1, 3])
                    if yes.button("Confirm plan anyway", width="stretch"):
                        st.session_state["record"] = decide(record, pending["choices"], confirm=True)
                        st.session_state.pop("pending")
                        st.rerun()
                    if no.button("Don't confirm", width="stretch"):
                        st.session_state["record"] = decide(record, pending["choices"], confirm=False)
                        st.session_state.pop("pending")
                        st.rerun()
        else:
            final = step_output(record, "final_check")
            if final and final["confirmed"]:
                st.success("Plan confirmed. Approved actions go to the operator.")
            else:
                st.error("Plan not confirmed. Nothing goes to the operator.")

with tab_case:
    case_dir = record.get("case_dir")
    if not case_dir:
        st.write("The case file is written when you submit your decisions.")
    else:
        report, custody = Path(case_dir) / "case_report.md", Path(case_dir) / "custody.log"
        d1, d2, _ = st.columns([1, 1, 2])
        d1.download_button("Download case report", report.read_bytes(), file_name=report.name, width="stretch")
        d2.download_button("Download chain of custody", custody.read_bytes(), file_name=custody.name,
                           width="stretch")
        with st.expander("Chain of custody", expanded=False):
            st.code(custody.read_text(encoding="utf-8"), language=None)
        with st.container(border=True):
            st.markdown(report.read_text(encoding="utf-8"))
