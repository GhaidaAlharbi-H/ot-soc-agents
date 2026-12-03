"""Look and feel of the OT SOC console.

Design rule borrowed from control-room HMIs (ISA-101 "high-performance HMI"):
the screen is grey, and colour is used ONLY to mean something.
  red / orange / yellow  alarm priority 1 / 2 / 3 (and blocked or failed)
  blue                   the thing you can act on, or the step running now
  green                  approved or confirmed
Everything normal stays grey, so an abnormal state is the first thing you see.
"""
from html import escape

COLORS = {"p1": "#e5484d", "p2": "#f0882a", "p3": "#d9b53a", "info": "#5aa9e6", "ok": "#46a758",
          "muted": "#8b96a0", "line": "#3a424a"}

CSS = """
<style>
html, body, .stApp, .stMarkdown, p, li, label, input, textarea, button, select,
h1, h2, h3, h4, [data-testid="stWidgetLabel"] {
  font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif;
}
[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1500px; }
[data-testid="stSidebar"] { background: #191d21; border-right: 1px solid #2f363d; }
[data-testid="stDataFrame"] { font-variant-numeric: tabular-nums; }
.mono { font-family: "Cascadia Mono", Consolas, "SFMono-Regular", monospace; }

/* header */
.console-head { display: flex; justify-content: space-between; align-items: flex-end;
  gap: 1rem; flex-wrap: wrap; border-bottom: 1px solid #2f363d; padding-bottom: .9rem; margin-bottom: 1.1rem; }
.console-head h1 { font-size: 1.55rem; font-weight: 600; letter-spacing: -.01em; margin: 0; padding: 0; }
.console-head .sub { color: #8b96a0; font-size: .9rem; margin-top: .15rem; }
.alarm-summary { display: flex; gap: .45rem; flex-wrap: wrap; }
.alarm { display: flex; align-items: center; gap: .5rem; background: #24292e; border: 1px solid #3a424a;
  border-radius: 4px; padding: .32rem .7rem; font-size: .88rem; color: #dde3e8; }
.alarm b { font-variant-numeric: tabular-nums; font-size: 1.05rem; }
.alarm .sq { width: .7rem; height: .7rem; border-radius: 2px; }
.alarm.quiet { color: #8b96a0; }

/* panels */
.panel-title { font-size: 1.02rem; font-weight: 600; margin: 0 0 .5rem 0; }
.facts { font-size: .9rem !important; display: grid; grid-template-columns: max-content 1fr; gap: .38rem 1rem; font-size: .9rem; margin-bottom: .8rem; }
.facts dt { color: #8b96a0; }
.facts dd { margin: 0; color: #dde3e8; }
.facts dd.mono, .facts dd .mono { font-size: .84rem !important; }
.chip { display: inline-block; border: 1px solid #3a424a; border-radius: 3px; padding: 0 .4rem;
  margin: 0 .25rem .25rem 0; font-size: .8rem; color: #c3cbd2; background: #2c3238; }
.raw { font-family: "Cascadia Mono", Consolas, monospace; font-size: .78rem; line-height: 1.5;
  color: #aab4bd; background: #191d21; border: 1px solid #2f363d; border-radius: 4px; padding: .7rem .8rem;
  max-height: 9.5rem; overflow-y: auto; }

/* the alarm-to-case line: drawn like a substation one-line diagram.
   circles are agents, squares are gates (breakers): filled = passed, hollow red = open/blocked */
.oneline { display: flex; align-items: flex-start; margin: 1.2rem 0 1.1rem 0; overflow-x: auto; padding-bottom: .3rem; }
.node { flex: 1 1 0; min-width: 104px; position: relative; text-align: center; }
.node::before { content: ""; position: absolute; top: 8px; left: -50%; width: 100%; height: 2px; background: #3a424a; z-index: 0; }
.node:first-child::before { display: none; }
.node.done::before, .node.active::before, .node.warn::before, .node.failed::before { background: #8b96a0; }
.sym { position: relative; z-index: 1; width: 18px; height: 18px; margin: 0 auto .45rem auto;
  border: 2px solid #3a424a; background: #1c2024; }
.agent .sym { border-radius: 50%; }
.gate .sym { border-radius: 2px; }
.done .sym { background: #c3cbd2; border-color: #c3cbd2; }
.active .sym { background: #5aa9e6; border-color: #5aa9e6; box-shadow: 0 0 0 4px rgba(90,169,230,.25); }
.warn .sym { background: #d9b53a; border-color: #d9b53a; }
.failed .sym { background: #1c2024; border-color: #e5484d; }
.skipped .sym { border-style: dashed; }
.node .name { font-size: .84rem; color: #dde3e8; font-weight: 600; }
.node .state { font-size: .76rem; color: #8b96a0; margin-top: .1rem; padding: 0 .3rem; }
.node.failed .state { color: #e5484d; }
.node.active .state { color: #5aa9e6; }
.node.pending .name { color: #8b96a0; font-weight: 500; }
@media (prefers-reduced-motion: no-preference) {
  .active .sym { animation: pulse 1.4s ease-in-out infinite; }
  @keyframes pulse { 50% { box-shadow: 0 0 0 7px rgba(90,169,230,.08); } }
}

/* verdict band */
.band { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0; background: #24292e;
  border: 1px solid #3a424a; border-left: 5px solid var(--sev); border-radius: 4px; margin-bottom: 1rem; }
.band > div { padding: .7rem 1rem; border-right: 1px solid #2f363d; }
.band > div:last-child { border-right: none; }
.band .k { color: #8b96a0; font-size: .8rem; }
.band .v { font-size: 1.08rem; font-weight: 600; margin-top: .1rem; color: #dde3e8; }
.band .v small { font-weight: 400; color: #aab4bd; font-size: .82rem; }
@media (max-width: 900px) { .band { grid-template-columns: repeat(2, minmax(0, 1fr)); } }

/* case report inside the tab: document scale, not page scale */
.stTabs [data-testid="stMarkdownContainer"] h1 { font-size: 1.35rem; padding-top: .2rem; }
.stTabs [data-testid="stMarkdownContainer"] h2 { font-size: 1.08rem; padding-top: .9rem; color: #c3cbd2; }
.stTabs [data-testid="stMarkdownContainer"] table { font-size: .86rem; }

/* response actions */
.act { border-left: 4px solid var(--c); padding: .1rem 0 .1rem .8rem; }
.act .title { font-weight: 600; font-size: .96rem; }
.act .title .mono { font-weight: 400; color: #aab4bd; font-size: .86rem; }
.act .why { color: #aab4bd; font-size: .86rem; margin-top: .15rem; }
.act .rule { margin-top: .4rem; font-size: .84rem; color: var(--c); }
.urg { font-size: .76rem; color: #8b96a0; border: 1px solid #3a424a; border-radius: 3px; padding: 0 .35rem; margin-left: .4rem; }

/* evidence columns */
.ev { border-top: 3px solid var(--c); background: #24292e; border-radius: 0 0 4px 4px; padding: .7rem .9rem; height: 100%; }
.ev h4 { font-size: .92rem; margin: 0 0 .4rem 0; }
.ev ul { margin: 0; padding-left: 1.1rem; font-size: .88rem; color: #c3cbd2; }

.status-dot { display: inline-block; width: .55rem; height: .55rem; border-radius: 50%; margin-right: .4rem; }
.side-note { color: #8b96a0; font-size: .84rem; line-height: 1.5; }
.side-note ol { padding-left: 1.1rem; margin: .3rem 0; }
</style>
"""


def e(x) -> str:
    return escape(str(x))


def priority_level(alert) -> str:
    """Alarm priority shown to the analyst (display only; queue order uses detect.priority)."""
    rules, windows = len(alert["rules_fired"]), len(alert["windows"])
    if rules >= 4 or (rules >= 3 and windows >= 3):
        return "P1"
    if rules >= 3 or (rules >= 2 and alert["ml_score"] >= 0.9):
        return "P2"
    return "P3"


def header(title, subtitle, counts, total):
    alarms = "".join(
        f'<div class="alarm{" quiet" if counts[p] == 0 else ""}"><span class="sq" style="background:{COLORS[p.lower()]}"></span>'
        f'Priority {p[1]} <b>{counts[p]}</b></div>' for p in ["P1", "P2", "P3"])
    return (f'<div class="console-head"><div><h1>{e(title)}</h1><div class="sub">{e(subtitle)}</div></div>'
            f'<div class="alarm-summary"><div class="alarm quiet">Open alerts <b>{total}</b></div>{alarms}</div></div>')


def alert_facts(a):
    rules = "".join(f'<span class="chip">{e(r)}</span>' for r in a["rules_fired"]) or '<span class="chip">none</span>'
    tids = f'{a["tid_min"]} to {a["tid_max"]}' if a.get("tid_min") is not None else "not recorded"
    return (f'<dl class="facts">'
            f'<dt>Source</dt><dd class="mono">{e(a["client"])} (HMI)</dd>'
            f'<dt>Target</dt><dd class="mono">{e(a["server"])}</dd>'
            f'<dt>Time (UTC)</dt><dd>{e(a["start_utc"][:19])} to {e(a["end_utc"][11:19])}</dd>'
            f'<dt>Detector</dt><dd>{e(a["detector"])}, ML score {a["ml_score"]:.2f}</dd>'
            f'<dt>Rules fired</dt><dd>{rules}</dd>'
            f'<dt>Transaction IDs</dt><dd class="mono">{e(tids)}</dd></dl>')


FLOW = [("triage", "Triage", "agent"), ("investigation", "Investigator", "agent"),
        ("advice", "Response advisor", "agent"), ("gate1", "Safety rules", "gate"),
        ("gate2", "Analyst decision", "gate"), ("gate3", "Final check", "gate"), ("case", "Case", "agent")]


def flow_states(record, running=False):
    """State and short text for each node of the alarm-to-case line."""
    steps = {s["step"]: s["output"] for s in (record or {}).get("steps", [])}
    st = {k: ("pending", "") for k, _, _ in FLOW}
    st["detect"] = ("done", "flagged")
    tri, inv, adv = steps.get("triage"), steps.get("investigation"), steps.get("advice")
    rev, dec, fin = steps.get("safety_review"), steps.get("human_decisions"), steps.get("final_check")
    if tri:
        st["triage"] = ("done", tri["verdict"].replace("_", " "))
    if inv:
        st["investigation"] = ("done", inv["technique"]["technique_id"])
    elif tri and tri["verdict"] == "false_positive":
        st["investigation"] = ("skipped", "skipped")
    if adv:
        st["advice"] = ("done", f'{len(adv["actions"])} actions')
    if rev:
        blocked = sum(i["status"] == "blocked" for i in rev["items"])
        st["gate1"] = ("done", f"{blocked} blocked")
    if dec:
        approved = sum(d["decision"] == "approved" for d in dec)
        st["gate2"] = ("done", f"{approved} approved")
    if fin:
        st["gate3"] = ("done", "confirmed") if fin["confirmed"] else ("warn", "not confirmed")
    if "agent_error" in steps:
        first = next(k for k, _, _ in FLOW if st[k][0] == "pending")
        st[first] = ("failed", "failed")
    if "safety_unavailable" in steps:
        k = "gate3" if dec or rev else "gate1"
        st[k] = ("failed", "unreachable")
    status = (record or {}).get("status")
    if status == "closed":
        st["case"] = ("done", "closed")
    elif status == "fail_closed":
        st["case"] = ("failed", "fail closed")
    elif status == "awaiting_human":
        st["gate2"] = ("active", "waiting for you")
    elif running:
        nxt = next((k for k, _, _ in FLOW if st[k][0] == "pending"), None)
        if nxt:
            st[nxt] = ("active", "working")
    return st


def oneline(record, running=False):
    st = flow_states(record, running)
    nodes = [("detect", "Detection", "agent")] + FLOW
    html = "".join(f'<div class="node {kind} {st[k][0]}"><div class="sym"></div>'
                   f'<div class="name">{e(name)}</div><div class="state">{e(st[k][1]) or "&nbsp;"}</div></div>'
                   for k, name, kind in nodes)
    return f'<div class="oneline" role="list" aria-label="Alert handling steps">{html}</div>'


SEVERITY = {"critical": COLORS["p1"], "high": COLORS["p2"], "medium": COLORS["p3"], "low": COLORS["muted"]}


def verdict_band(tri, inv, status):
    sev = (tri or {}).get("severity", "low")
    tech = (f'{e(inv["technique"]["technique_id"])} <small>{e(inv["technique"]["technique_name"])}</small>'
            if inv else "none")
    cells = [("Triage verdict", e(tri["verdict"].replace("_", " ")) if tri else "did not finish"),
             ("Severity", e(sev) if tri else "unknown"),
             ("MITRE ATT&amp;CK for ICS", tech),
             ("Status", e(status.replace("_", " ")))]
    body = "".join(f'<div><div class="k">{k}</div><div class="v">{v}</div></div>' for k, v in cells)
    return f'<div class="band" style="--sev:{SEVERITY.get(sev, COLORS["muted"])}">{body}</div>'


def action_card(a, r):
    if r["status"] == "blocked":
        color, rule = COLORS["p1"], f'Blocked by rule {e(r["rule"])}: {e(r["reason"])}'
    elif r["warnings"]:
        color, rule = COLORS["p3"], "<br>".join(f"Warning: {e(w)}" for w in r["warnings"])
    else:
        color, rule = COLORS["muted"], ""
    return (f'<div class="act" style="--c:{color}"><div class="title">{e(a["action"].replace("_", " "))} '
            f'<span class="mono">{e(a["target_ip"])}</span><span class="urg">{e(a["urgency"])}</span></div>'
            f'<div class="why">{e(a["reason"])}</div>'
            + (f'<div class="rule">{rule}</div>' if rule else "") + "</div>")


def evidence(title, items, color):
    li = "".join(f"<li>{e(x)}</li>" for x in items) or "<li>none</li>"
    return f'<div class="ev" style="--c:{color}"><h4>{e(title)}</h4><ul>{li}</ul></div>'
