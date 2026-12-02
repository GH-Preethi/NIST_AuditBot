"""Results dashboard for the AI-assisted post-quantum migration model.

    streamlit run dashboard.py

Reads any run folder made by `python -m pqcmigrate.pipeline --out <folder>`,
and can start new runs from the sidebar.
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from pqcmigrate import load_dotenv
from pqcmigrate.govern import AuditLog
from pqcmigrate.score import GRI_2025, SURVEY_YEAR

load_dotenv()
ROOT = Path(__file__).resolve().parent

# ---------------------------------------------------------------- palette
# Categorical slots 1-3 (validated all-pairs) and the reserved status colours.
S1, S2, S3 = "#257de0", "#f47230", "#00b894"
STATUS = {"ok": "#0aac23", "at_risk": "#fbb315", "miss": "#dc3c3d"}
STATUS_LABEL = {"ok": "✓ On track (P90)", "at_risk": "▲ At risk (only P50 meets it)", "miss": "✕ Misses (P50 late)"}
BLUE_RAMP = [[0, "#cce3fd"], [0.5, "#519ced"], [1, "#0e3d7e"]]
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"

st.set_page_config(page_title="PQC migration model", page_icon="🔐", layout="wide")


def style(fig: go.Figure, height: int = 380, **kw) -> go.Figure:
    fig.update_layout(
        height=height, template="plotly_white", margin=dict(l=10, r=10, t=40, b=10),
        font=dict(family='system-ui, -apple-system, "Segoe UI", sans-serif', color=INK, size=13),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, font=dict(color=INK2)),
        hoverlabel=dict(bgcolor="white", font_color=INK), **kw)
    fig.update_xaxes(gridcolor=GRID, linecolor=AXIS, tickfont=dict(color=INK2), title_font=dict(color=INK2))
    fig.update_yaxes(gridcolor=GRID, linecolor=AXIS, tickfont=dict(color=INK2), title_font=dict(color=INK2))
    return fig


# ---------------------------------------------------------------- data access

def find_runs() -> list[Path]:
    runs = {p.parent for p in ROOT.glob("*/evaluation.json")} | {p.parent for p in ROOT.glob("*/*/evaluation.json")}
    return sorted(runs, key=lambda p: p.stat().st_mtime, reverse=True)


@st.cache_data(show_spinner=False)
def load_run(path: str, mtime: float) -> dict:
    p = Path(path)
    d = {"metrics": json.loads((p / "evaluation.json").read_text())}
    for name in ("scores", "migration_plan"):
        f = p / f"{name}.csv"
        d[name] = pd.read_csv(f) if f.exists() else pd.DataFrame()
    for name in ("findings", "briefs", "model_card"):
        f = p / f"{name}.json"
        d[name] = json.loads(f.read_text()) if f.exists() else ({} if name != "findings" else [])
    return d


def decisions_path(run: Path) -> Path:
    return run / "decisions.json"


def load_decisions(run: Path) -> dict:
    f = decisions_path(run)
    return json.loads(f.read_text()) if f.exists() else {}


def record_decision(run: Path, action_id: str, reviewer: str, approved: bool, note: str) -> None:
    dec = load_decisions(run)
    dec[action_id] = {"status": "approved" if approved else "rejected", "reviewer": reviewer, "note": note,
                      "ts": time.time()}
    decisions_path(run).write_text(json.dumps(dec, indent=2))
    AuditLog(run / "audit_log.jsonl").append("human_decision", action=action_id, reviewer=reviewer,
                                             approved=approved, note=note)


# ---------------------------------------------------------------- sidebar

st.sidebar.title("🔐 PQC migration model")
runs = find_runs()

with st.sidebar.expander("Start a new run", expanded=not runs):
    name = st.text_input("Folder name", value=time.strftime("run_%Y%m%d_%H%M"))
    timeline = st.selectbox("Quantum timeline (GRI 2025 survey)", ["midpoint", "optimistic", "pessimistic"])
    capacity = st.number_input("Migrations your org can run in parallel", 1, 500, 3)
    assets = st.number_input("Systems in the synthetic organisation", 20, 1000, 120, step=20)
    seed = st.number_input("Random seed", 0, 10_000, 42)
    import os
    has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
    use_claude = st.checkbox("Use Claude (review + approval briefs)", value=has_key, disabled=not has_key,
                             help=None if has_key else "Add ANTHROPIC_API_KEY to .env to enable")
    briefs = st.slider("Claude approval briefs", 0, 30, 10, disabled=not use_claude)
    st.caption("With Claude: about 7 minutes. Without: under a minute.")
    if st.button("Run the model", type="primary", width="stretch"):
        cmd = [sys.executable, "-m", "pqcmigrate.pipeline", "--out", name, "--assets", str(assets),
               "--seed", str(seed), "--capacity", str(capacity), "--timeline", timeline, "--briefs", str(briefs)]
        if not use_claude:
            cmd.append("--no-llm")
        with st.status("Running Discover → Score → Migrate → Govern…", expanded=False) as status:
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            if proc.returncode == 0:
                status.update(label="Run finished", state="complete")
                st.cache_data.clear()
                st.rerun()
            else:
                status.update(label="Run failed", state="error")
                st.code(proc.stderr[-3000:])

if not runs:
    st.title("No runs yet")
    st.write("Start one from the sidebar, or run `python -m pqcmigrate.pipeline --out results` in a terminal.")
    st.stop()

labels = [str(r.relative_to(ROOT)) for r in runs]
choice = st.sidebar.selectbox("Run to view", labels)
run = ROOT / choice
data = load_run(str(run), (run / "evaluation.json").stat().st_mtime)
m = data["metrics"]
scores, plan, findings, briefs_d = data["scores"], data["migration_plan"], data["findings"], data["briefs"]
tl = m.get("threat_timeline", {})
st.sidebar.caption(f"Timeline: GRI 2025 **{tl.get('scenario', '?')}** · "
                   f"Claude: **{'on' if m.get('llm_review_calls') else 'off'}** · "
                   f"Parallel workstreams: **{m['plan'].get('parallel_capacity')}**")
st.sidebar.caption("All results come from a seeded synthetic organisation unless the page says otherwise.")
_scans = sorted({p.parent.name for pat in ("*/scan_summary.json", "*/*/scan_summary.json") for p in ROOT.glob(pat)})
st.sidebar.markdown("**Real-code scans**")
st.sidebar.caption(("Open tab ⑦ to view: " + ", ".join(_scans)) if _scans else
                   "None yet. A scan shows up here after `python -m pqcmigrate.scan` finishes.")

# ---------------------------------------------------------------- header + KPIs

st.title("Post-quantum migration: results")
st.caption(f"Run `{choice}` · Discover → Score → Migrate → Govern")

vuln_systems = int((scores["algorithms"].fillna("") != "").sum()) if not scores.empty else 0
exposed = int((scores["p_exposed"] >= 0.5).sum()) if not scores.empty else 0
p1 = m["plan"]["phase1_by_2030"]
c = st.columns(5)
c[0].metric("Systems scanned", len(scores))
c[1].metric("Vulnerable crypto found", vuln_systems)
c[2].metric("Likely exposed", exposed, help="Systems with P(HNDL exposure) ≥ 0.5")
c[3].metric("Late for 2030", p1["miss"], help="Phase-1 (ML-KEM) actions whose P50 finish is after 2030")
c[4].metric("Retention decisions", m["plan"]["retention_flags"],
            help="Shelf life alone exceeds the median time to a quantum computer")

tabs = st.tabs(["① Discover", "② Risk score", "③ Migration plan", "④ Approvals", "⑤ Timeline sensitivity",
                "⑥ Evidence for the paper", "⑦ Real-code scans"])

# ---------------------------------------------------------------- Discover
with tabs[0]:
    st.subheader("Where is quantum-vulnerable cryptography?")
    st.write("Rules catch the obvious cases, the ML classifier catches more, and Claude reviews what the "
             "classifier is unsure about. Measured against the synthetic ground truth:")
    rows = [("Rules only", m["discovery_rules_only"]), ("Rules + ML", m["discovery_rules_plus_ml"])]
    if "discovery_rules_plus_ml_plus_claude" in m:
        rows.append(("Rules + ML + Claude", m["discovery_rules_plus_ml_plus_claude"]))
    names = [r[0] for r in rows]
    fig = go.Figure()
    for metric, col in (("precision", S1), ("recall", S2)):
        vals = [r[1][metric] for r in rows]
        fig.add_bar(name=metric.capitalize(), x=names, y=vals, marker_color=col, text=[f"{v:.0%}" for v in vals],
                    textposition="outside", hovertemplate="%{x}<br>" + metric + ": %{y:.1%}<extra></extra>")
    style(fig, 340, barmode="group", bargap=0.35, bargroupgap=0.08, yaxis=dict(range=[0, 1.12], tickformat=".0%"))
    st.plotly_chart(fig, width="stretch")

    if findings:
        fd = pd.DataFrame(findings)
        st.markdown("**Inventory (CBOM evidence)**")
        f1, f2, f3 = st.columns(3)
        sel_sys = f1.multiselect("System", sorted(fd["asset"].unique()))
        sel_alg = f2.multiselect("Algorithm", sorted(fd["algorithm"].unique()))
        sel_m = f3.multiselect("Found by", sorted(fd["method"].unique()))
        mask = pd.Series(True, index=fd.index)
        for col, sel in (("asset", sel_sys), ("algorithm", sel_alg), ("method", sel_m)):
            if sel:
                mask &= fd[col].isin(sel)
        view = fd[mask]
        st.dataframe(view[["asset", "algorithm", "usage", "method", "confidence", "location", "snippet"]],
                     width="stretch", hide_index=True, height=320)
        cb = run / "cbom.json"
        if cb.exists():
            st.download_button("Download CBOM (CycloneDX 1.6)", cb.read_bytes(), "cbom.json", "application/json")

# ---------------------------------------------------------------- Score
with tabs[1]:
    st.subheader("Which systems are exposed to harvest-now, decrypt-later?")
    med = tl.get("median_years_from_now", 0)
    st.write(f"Mosca's inequality: a system is exposed when **shelf life (x) + migration time (y) > time to a "
             f"quantum computer (z)**. Each dot is a system; colour is its probability of exposure. Systems above "
             f"the dashed line have x + y beyond the median expert estimate (z ≈ {med} years).")
    if not scores.empty:
        sc = scores.copy()
        sc["algorithms"] = sc["algorithms"].fillna("none found")
        fig = go.Figure()
        fig.add_scatter(x=sc["shelf_life_x"], y=sc["migration_y_p90"], mode="markers",
                        marker=dict(size=10, color=sc["p_exposed"], colorscale=BLUE_RAMP, cmin=0, cmax=1,
                                    line=dict(color="white", width=2),
                                    colorbar=dict(title="P(exposed)", tickformat=".0%", thickness=12)),
                        customdata=sc[["asset", "data_class", "p_exposed", "algorithms", "rank"]],
                        hovertemplate="<b>%{customdata[0]}</b> (rank %{customdata[4]})<br>%{customdata[1]} data"
                                      "<br>x = %{x} y<br>y (P90) = %{y:.1f} y<br>P(exposed) = %{customdata[2]:.0%}"
                                      "<br>%{customdata[3]}<extra></extra>", showlegend=False)
        xmax = float(sc["shelf_life_x"].max()) + 2
        fig.add_scatter(x=[0, med], y=[med, 0], mode="lines", line=dict(color=INK2, dash="dash", width=2),
                        hoverinfo="skip", showlegend=False)
        fig.add_annotation(x=med, y=0.3, text=f"x + y = {med}", showarrow=False, xanchor="left",
                           font=dict(color=INK2))
        style(fig, 440, xaxis_title="Shelf life x (years data must stay secret)",
              yaxis_title="Migration time y (P90, years)", xaxis=dict(range=[0, xmax]))
        st.plotly_chart(fig, width="stretch")

        st.markdown("**Ranked systems**")
        show = sc[["rank", "asset", "data_class", "shelf_life_x", "migration_y_p90", "p_exposed", "priority",
                   "algorithms"]]
        st.dataframe(show, hide_index=True, width="stretch", height=360, column_config={
            "p_exposed": st.column_config.ProgressColumn("P(exposed)", min_value=0, max_value=1, format="%.2f"),
            "priority": st.column_config.NumberColumn("Priority", format="%.3f"),
            "shelf_life_x": "x (years)", "migration_y_p90": "y P90 (years)", "data_class": "Data"})
        rk = m["ranking"]
        st.caption(f"Ranking check vs ground truth: precision@k AI {rk['precision_at_k_ai']:.0%}, shelf-life only "
                   f"{rk['precision_at_k_shelf_life_only']:.0%}, random {rk['precision_at_k_random']:.0%}. "
                   f"Migration-time model MAE {m['migration_time']['mae_model_years']} y vs "
                   f"{m['migration_time']['mae_baseline_years']} y baseline.")

# ---------------------------------------------------------------- Migrate
with tabs[2]:
    st.subheader("Can the migration finish before NIST's deadlines?")
    st.write("Phase 1 moves key exchange to hybrid ML-KEM (deadline 2030), phase 2 moves signatures to ML-DSA "
             "(deadline 2035). Bars run from start to P50 finish; the thin whisker reaches the P90 finish.")
    if not plan.empty:
        ph = st.radio("Phase", ["Phase 1: ML-KEM key exchange", "Phase 2: ML-DSA signatures"], horizontal=True)
        phase = 1 if ph.startswith("Phase 1") else 2
        p = plan[plan["phase"] == phase].sort_values("start").reset_index(drop=True)
        limit = st.slider("Show first N actions", 5, max(5, len(p)), min(30, max(5, len(p))))
        p = p.head(limit)
        fig = go.Figure()
        for status in ("ok", "at_risk", "miss"):
            q = p[p["deadline_risk"] == status]
            if q.empty:
                continue
            fig.add_bar(name=STATUS_LABEL[status], y=q["asset"], x=q["finish_p50"] - q["start"], base=q["start"],
                        orientation="h", marker=dict(color=STATUS[status], cornerradius=4),
                        error_x=dict(type="data", symmetric=False, array=q["finish_p90"] - q["finish_p50"],
                                     arrayminus=[0] * len(q), color=INK2, thickness=1.5, width=0),
                        customdata=q[["target", "start", "finish_p50", "finish_p90", "p_exposed"]],
                        hovertemplate="<b>%{y}</b><br>%{customdata[0]}<br>start %{customdata[1]:.1f} → P50 "
                                      "%{customdata[2]:.1f} (P90 %{customdata[3]:.1f})<br>P(exposed) "
                                      "%{customdata[4]:.0%}<extra></extra>")
        dl = 2030 if phase == 1 else 2035
        fig.add_vline(x=dl, line=dict(color=INK, width=2, dash="dot"))
        fig.add_annotation(x=dl, y=0, yref="paper", yanchor="top", xanchor="left", xshift=4, yshift=-4,
                           text=f"NIST IR 8547 deadline: {dl}", showarrow=False, font=dict(color=INK))
        style(fig, max(380, 22 * len(p) + 80), barmode="overlay", xaxis_title="Year",
              yaxis=dict(autorange="reversed", categoryorder="array", categoryarray=list(p["asset"])))
        st.plotly_chart(fig, width="stretch")

    st.markdown("**How many parallel workstreams would it take?**")
    sweep = m.get("capacity_sweep", {})
    if sweep:
        caps = list(sweep.keys())
        lab = ["unlimited" if int(k) >= 1000 else str(k) for k in caps]
        key = "phase1_by_2030"
        fig = go.Figure()
        for status in ("ok", "at_risk", "miss"):
            vals = [sweep[k][key][status] for k in caps]
            fig.add_bar(name=STATUS_LABEL[status], x=lab, y=vals, marker=dict(color=STATUS[status]),
                        text=vals, textposition="inside", insidetextfont=dict(color="#0b0b0b" if status == "at_risk"
                                                                             else "white"),
                        hovertemplate="%{x} workstreams<br>%{y} actions<extra>" + STATUS_LABEL[status] + "</extra>")
        style(fig, 340, barmode="stack", bargap=0.35, xaxis_title="Migrations run in parallel",
              yaxis_title="Phase-1 actions (ML-KEM by 2030)")
        fig.update_traces(marker_line=dict(color="white", width=2))
        st.plotly_chart(fig, width="stretch")

# ---------------------------------------------------------------- Govern
with tabs[3]:
    st.subheader("Human approval queue")
    st.write("Nothing is executed until a named person approves it. Claude writes a brief for the top actions; "
             "every recommendation and decision goes into a tamper-evident audit log.")
    log_ok = AuditLog.verify(run / "audit_log.jsonl") if (run / "audit_log.jsonl").exists() else False
    st.markdown(("✓ **Audit log intact** (hash chain verified)" if log_ok else
                 "✕ **Audit log failed verification**: it was edited after it was written"))
    reviewer = st.text_input("Your name (recorded with each decision)", key="reviewer")
    dec = load_decisions(run)
    if not plan.empty:
        only_briefed = st.checkbox("Only actions with a Claude brief", value=bool(briefs_d))
        q = plan.copy()
        if only_briefed and briefs_d:
            q = q[q["id"].isin(briefs_d.keys())]
        q = q.sort_values("priority", ascending=False).head(40)
        counts = pd.Series([dec.get(i, {}).get("status", "pending") for i in plan["id"]]).value_counts()
        st.caption(f"Approved {counts.get('approved', 0)} · Rejected {counts.get('rejected', 0)} · "
                   f"Pending {counts.get('pending', 0)}")
        for _, a in q.iterrows():
            d = dec.get(a["id"], {})
            badge = {"approved": "✓ approved", "rejected": "✕ rejected"}.get(d.get("status"), "○ pending")
            risk = STATUS_LABEL[a["deadline_risk"]]
            with st.expander(f"{badge} · **{a['id']}** · P(exposed) {a['p_exposed']:.0%} · {risk}"):
                st.markdown(f"**Target:** {a['target']}  \n**Evidence:** {a['evidence']}  \n"
                            f"**Schedule:** start {a['start']:.1f}, P50 finish {a['finish_p50']:.1f}, "
                            f"P90 finish {a['finish_p90']:.1f}")
                b = briefs_d.get(a["id"])
                if b:
                    st.markdown(f"**Claude brief** ({b.get('model', 'Claude')})")
                    st.write(b["summary"])
                    c1, c2 = st.columns(2)
                    c1.markdown("**Steps**\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(b["steps"], 1)))
                    c2.markdown("**Reviewer should check**\n" + "\n".join(f"- {s}" for s in b["reviewer_should_check"]))
                    c1.markdown("**Risks**\n" + "\n".join(f"- {s}" for s in b["risks"]))
                    c2.markdown(f"**Rollback**\n\n{b['rollback']}")
                if d:
                    st.caption(f"{d['status']} by {d['reviewer']}" + (f": {d['note']}" if d.get("note") else ""))
                note = st.text_input("Note", key=f"note-{a['id']}")
                b1, b2, _ = st.columns([1, 1, 4])
                if b1.button("Approve", key=f"ok-{a['id']}", disabled=not reviewer, type="primary"):
                    record_decision(run, a["id"], reviewer, True, note)
                    st.rerun()
                if b2.button("Reject", key=f"no-{a['id']}", disabled=not reviewer):
                    record_decision(run, a["id"], reviewer, False, note)
                    st.rerun()
        if not reviewer:
            st.info("Enter your name above to approve or reject actions.")

# ---------------------------------------------------------------- Sensitivity
with tabs[4]:
    st.subheader("How much does the quantum timeline matter?")
    st.write("The GRI Quantum Threat Timeline Report 2025 surveyed 26 experts. Reading each answer at the top "
             "(optimistic) or bottom (pessimistic) of its likelihood bin gives a range; the midpoint is the default.")
    fig = go.Figure()
    for sc_name, col in (("optimistic", S2), ("midpoint", S1), ("pessimistic", S3)):
        pts = GRI_2025[sc_name]
        xs = [SURVEY_YEAR] + [SURVEY_YEAR + h for h in pts]
        ys = [0] + list(pts.values())
        fig.add_scatter(x=xs, y=ys, mode="lines+markers", name=sc_name.capitalize(), line=dict(color=col, width=2),
                        marker=dict(size=8, line=dict(color="white", width=2)),
                        hovertemplate=sc_name + "<br>by %{x}: %{y:.0%}<extra></extra>")
    style(fig, 360, yaxis=dict(tickformat=".0%", range=[0, 1.02], title="P(quantum computer breaks RSA-2048)"),
          xaxis_title="Year")
    st.plotly_chart(fig, width="stretch")
    ts = m.get("timeline_scenarios")
    if ts:
        tdf = pd.DataFrame([{"Reading": k.capitalize(), "Median arrival year": v["crqc_year_median"],
                             "Systems P ≥ 0.5": v["assets_p_exposed_ge_0_5"],
                             "Systems P ≥ 0.9": v["assets_p_exposed_ge_0_9"],
                             "Retention decisions": v["retention_flags"]} for k, v in ts.items()])
        st.dataframe(tdf, hide_index=True, width="stretch")

# ---------------------------------------------------------------- Evidence
with tabs[5]:
    st.subheader("Evidence beyond one synthetic run")
    exp = ROOT / "experiments" / "summary.json"
    if exp.exists():
        st.markdown("**Repeated synthetic runs** (mean and 95% confidence interval)")
        sj = json.loads(exp.read_text())
        keys = ["Score: precision@k, AI", "Score: precision@k, shelf life only", "Score: precision@k, random"]
        keys = [k for k in keys if k in sj]
        if keys:
            names = ["AI model" if k.endswith("AI") else k.split(", ", 1)[1].capitalize() for k in keys]
            means = [sj[k]["mean"] for k in keys]
            fig = go.Figure(go.Bar(x=names, y=means, marker=dict(color=S1, cornerradius=4),
                                   error_y=dict(type="data", symmetric=False,
                                                array=[sj[k]["ci95_high"] - sj[k]["mean"] for k in keys],
                                                arrayminus=[sj[k]["mean"] - sj[k]["ci95_low"] for k in keys],
                                                color=INK2, thickness=1.5, width=6),
                                   text=[f"{v:.0%}" for v in means], textposition="inside",
                                   insidetextanchor="middle",
                                   hovertemplate="%{x}: %{y:.1%}<extra></extra>"))
            style(fig, 320, bargap=0.45, yaxis=dict(tickformat=".0%", range=[0, 1.05], title="Precision@k (finds truly exposed)"),
                  title=dict(text=f"Ranking quality over {sj[keys[0]]['n']} seeds", font=dict(color=INK2, size=13)))
            st.plotly_chart(fig, width="stretch")
        md = ROOT / "experiments" / "summary.md"
        if md.exists():
            with st.expander("All metrics"):
                st.markdown(md.read_text())
    else:
        st.info("Run `python -m pqcmigrate.experiments --seeds 10` to add repeated-run results here.")

    sheets = sorted(ROOT.glob("real_code_eval/*/review_sheet.csv"))
    if sheets:
        from pqcmigrate.scan import grade
        done, pending = [], []
        for sh in sheets:
            rows = list(csv.DictReader(open(sh, newline="", encoding="utf-8")))
            n_lab = sum(1 for r in rows if (r.get("truth") or "").strip())
            (done if rows and n_lab == len(rows) else pending).append((sh, n_lab, len(rows)))
        st.markdown("**Real open-source code** (hand-labelled samples; see README for who labelled them)")
        def has_claude(sh):
            return any((r.get("claude") or "").strip() for r in csv.DictReader(open(sh, newline="", encoding="utf-8")))

        with_c = [sh for sh, _, _ in done if has_claude(sh)]
        without_c = [sh for sh, _, _ in done if not has_claude(sh)]
        if done:
            # Compare all methods on the same lines: use only sheets that have Claude's column when any do.
            base = with_c or [sh for sh, _, _ in done]
            g = grade([str(sh) for sh in base])
            st.caption("Projects in this chart: " + ", ".join(sh.parent.name for sh in base)
                       + (f" · without Claude yet (left out so every bar uses the same lines): "
                          + ", ".join(sh.parent.name for sh in without_c) if with_c and without_c else ""))
            cfgs = [k for k in ("rules", "rules+ml", "rules+ml+claude_review", "rules+ml+claude_verify")
                    if isinstance(g.get(k), dict)]
            nice = {"rules": "Rules", "rules+ml": "Rules + ML", "rules+ml+claude_review": "+ Claude (unsure lines)",
                    "rules+ml+claude_verify": "+ Claude (checks every hit)"}
            fig = go.Figure()
            for metric, col in (("precision", S1), ("recall", S2)):
                vals = [g[k][metric] for k in cfgs]
                fig.add_bar(name=metric.capitalize(), x=[nice[k] for k in cfgs], y=vals, marker_color=col,
                            text=[f"{v:.0%}" for v in vals], textposition="outside",
                            hovertemplate="%{x}<br>" + metric + ": %{y:.1%}<extra></extra>")
            style(fig, 340, barmode="group", bargap=0.35, bargroupgap=0.08,
                  yaxis=dict(range=[0, 1.12], tickformat=".0%"))
            st.plotly_chart(fig, width="stretch")
        if without_c:
            import os
            if os.environ.get("ANTHROPIC_API_KEY"):
                if st.button(f"Add Claude's predictions to {len(without_c)} sheet(s) without them "
                             "(about 1 minute each, uses your API key)"):
                    from pqcmigrate.scan import claude_fill
                    with st.spinner("Asking Claude…"):
                        claude_fill([str(sh) for sh in without_c])
                    st.rerun()
            else:
                st.caption("Add ANTHROPIC_API_KEY to .env to add Claude's predictions to the remaining sheets.")
        for sh, n_lab, n in pending:
            st.info(f"**{sh.parent.name}**: {n_lab} of {n} sample lines labelled. Finish labelling in the "
                    "**⑦ Real-code scans** tab to include it here.")

# ---------------------------------------------------------------- Real-code scans
with tabs[6]:
    st.subheader("Scans of real code")
    scan_dirs = sorted({p.parent for pat in ("*/scan_summary.json", "*/*/scan_summary.json", "*/*/*/scan_summary.json")
                        for p in ROOT.glob(pat)}, key=lambda p: p.stat().st_mtime, reverse=True)
    if not scan_dirs:
        st.info("No scans yet. Run `python -m pqcmigrate.scan <folder> --out real_code_eval/<name> --eval-sample 30`.")
    else:
        pick = st.selectbox("Scan", [str(d.relative_to(ROOT)) for d in scan_dirs])
        sd = ROOT / pick
        summ = json.loads((sd / "scan_summary.json").read_text())
        fnd = pd.DataFrame(json.loads((sd / "findings.json").read_text())) if (sd / "findings.json").exists() \
            else pd.DataFrame()
        k = st.columns(4)
        k[0].metric("Lines checked", summ.get("candidate_lines", "?"), help="Lines a rule matched or that look crypto-related")
        k[1].metric("Findings", summ.get("findings", len(fnd)))
        vuln = int(fnd["label"].isin(["RSA", "ECC", "DH"]).sum()) if not fnd.empty else 0
        k[2].metric("Quantum-vulnerable", vuln)
        k[3].metric("Claude calls", summ.get("llm_calls", 0))
        if summ.get("claude_capped"):
            st.caption("Claude reviewed only part of the lines (cap reached). Raise --max-llm-lines to cover more.")

        if not fnd.empty:
            c1, c2 = st.columns(2)
            fam = fnd["label"].value_counts().reindex(["RSA", "ECC", "DH", "SAFE"]).fillna(0).astype(int)
            fig = go.Figure(go.Bar(x=fam.index, y=fam.values, marker=dict(color=S1, cornerradius=4), text=fam.values,
                                   textposition="outside", hovertemplate="%{x}: %{y} lines<extra></extra>"))
            style(fig, 300, bargap=0.45, title=dict(text="Findings by algorithm family", font=dict(color=INK2, size=13)),
                  yaxis=dict(range=[0, max(1, fam.max()) * 1.2]))
            c1.plotly_chart(fig, width="stretch")
            fnd["file"] = fnd["location"].str.rsplit(":", n=1).str[0]
            top = fnd[fnd["label"].isin(["RSA", "ECC", "DH"])]["file"].value_counts().head(10)[::-1]
            fig = go.Figure(go.Bar(x=top.values, y=top.index, orientation="h", marker=dict(color=S1, cornerradius=4),
                                   text=top.values, textposition="outside",
                                   hovertemplate="%{y}: %{x} findings<extra></extra>"))
            style(fig, 300, bargap=0.35, title=dict(text="Files with the most vulnerable crypto",
                                                    font=dict(color=INK2, size=13)),
                  xaxis=dict(range=[0, max(1, top.max()) * 1.15]))
            c2.plotly_chart(fig, width="stretch")

            g1, g2 = st.columns(2)
            sel_l = g1.multiselect("Algorithm family", ["RSA", "ECC", "DH", "SAFE"], key="scan-fam")
            sel_m = g2.multiselect("Found by", sorted(fnd["method"].unique()), key="scan-method")
            mask = pd.Series(True, index=fnd.index)
            if sel_l:
                mask &= fnd["label"].isin(sel_l)
            if sel_m:
                mask &= fnd["method"].isin(sel_m)
            st.dataframe(fnd[mask][["label", "algorithm", "method", "confidence", "location", "snippet"]],
                         hide_index=True, width="stretch", height=320)
            if (sd / "cbom.json").exists():
                st.download_button("Download CBOM", (sd / "cbom.json").read_bytes(), f"{sd.name}_cbom.json",
                                   "application/json")

        sheet = sd / "review_sheet.csv"
        if sheet.exists():
            st.markdown("**Label the sample** (this is what gives you precision and recall)")
            st.caption("truth: RSA, ECC or DH if the code really uses it · SAFE for ML-KEM/ML-DSA/AES/HMAC · "
                       "none for comments, docstrings or non-crypto words. Your edits save to review_sheet.csv.")
            sdf = pd.read_csv(sheet, dtype=str, keep_default_na=False)
            n_lab = int((sdf["truth"].str.strip() != "").sum())
            st.progress(n_lab / max(1, len(sdf)), text=f"{n_lab} of {len(sdf)} labelled")
            edited = st.data_editor(
                sdf, hide_index=True, width="stretch", height=420, key=f"edit-{pick}",
                disabled=[c for c in sdf.columns if c not in ("truth", "note")],
                column_order=["truth", "snippet", "location", "stratum", "rule", "ml", "claude", "note"],
                column_config={"truth": st.column_config.SelectboxColumn(
                    "truth", options=["RSA", "ECC", "DH", "SAFE", "none"], required=False, width="small"),
                    "snippet": st.column_config.TextColumn("snippet", width="large")})
            import os
            if (sdf["claude"].str.strip() == "").all() and os.environ.get("ANTHROPIC_API_KEY"):
                if st.button("Add Claude's predictions to this sheet"):
                    from pqcmigrate.scan import claude_fill
                    with st.spinner("Asking Claude…"):
                        claude_fill([str(sheet)])
                    st.rerun()
            if st.button("Save labels", type="primary"):
                edited.to_csv(sheet, index=False)
                st.success("Saved.")
                st.rerun()
            if n_lab == len(sdf) and len(sdf):
                from pqcmigrate.scan import grade
                g = grade([str(sheet)])
                rows_ = [{"Method": k, "Precision": v["precision"], "Recall": v["recall"], "F1": v["f1"]}
                         for k, v in g.items() if isinstance(v, dict) and "precision" in v]
                st.dataframe(pd.DataFrame(rows_), hide_index=True, width="stretch")
