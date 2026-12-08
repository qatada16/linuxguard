"""Streamlit investigation workspace over local LinuxGuard evidence.

Run from code/: streamlit run linuxguard/dashboard/app.py
"""

import base64
import collections
from contextlib import closing
import csv
import html
import importlib.util
import json
from pathlib import Path
import sqlite3

import pandas as pd
import streamlit as st

from linuxguard import ai as ai_module
from linuxguard.config import load_config
from linuxguard.reports import incident_markdown
from linuxguard.storage import EvidenceStore

_ROOT = Path(__file__).resolve().parents[2]
_LOGO = Path(__file__).with_name("assets") / "linuxguard-shield.png"
_BLUE = "#5ab9fc"
_AMBER = "#efb766"
_SEVERITIES = ["critical", "high", "medium", "low"]
_SEVERITY_COLORS = {"critical": "#ff8e9a", "high": "#efb766", "medium": "#5ab9fc", "low": "#aab5c5"}


def _default_db():
    try:
        return str(load_config(_ROOT / "config" / "linuxguard.yaml")["storage"]["database"])
    except Exception:
        return str(_ROOT / "data" / "linuxguard.db")


def _workspaces():
    workspaces = {}
    experiments = _ROOT / "data" / "experiments"
    for folder in sorted(experiments.glob("extended-pc-*"), reverse=True):
        try:
            summary = json.loads((folder / "summary.json").read_text())
            if summary.get("status") not in {"completed", "needs_baseline_review"}:
                continue
            runs = int(summary["runs"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        for name, model in [("original ML", "original-model"), ("retrained ML", "candidate-model")]:
            database = folder / model / "test.db"
            if database.is_file() and database.with_name("labels.csv").is_file():
                workspaces[f"{runs} runs · {name}"] = str(database)
        if workspaces:
            break
    recorded = sorted(experiments.glob("scenario-10x-*/test.db"), reverse=True)
    if recorded:
        workspaces["Recorded evaluation"] = str(recorded[0])
    workspaces["Configured database"] = _default_db()
    return workspaces


def _evaluate_module():
    spec = importlib.util.spec_from_file_location("evaluate", _ROOT / "eval" / "evaluate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _timestamp(value, *, date=True):
    if not value:
        return "No events yet"
    return pd.to_datetime(value, utc=True).strftime("%d %b %Y · %H:%M:%S UTC" if date else "%H:%M:%S")


def _heading(title, description):
    st.title(title)
    st.write(description)


def _alert_frame(rows):
    frame = pd.DataFrame(rows)[["id", "ts", "severity", "source", "title", "status", "evidence_count"]]
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    frame["source"] = frame["source"].map({"rule": "Rule", "ml": "ML anomaly"})
    frame["severity"] = frame["severity"].str.capitalize()
    frame["status"] = frame["status"].str.capitalize()
    return frame


def _alert_table(rows, *, height=300):
    def severity_color(value):
        return "color: " + _SEVERITY_COLORS.get(str(value).lower(), "#e9edf3")

    st.dataframe(
        _alert_frame(rows).style.map(severity_color, subset=["severity"]),
        hide_index=True, height=height, width="stretch",
        column_config={
            "id": st.column_config.NumberColumn("Alert", format="#%d", width="small"),
            "ts": st.column_config.DatetimeColumn("Time (UTC)", format="DD MMM, HH:mm:ss"),
            "severity": "Severity", "source": "Source", "title": st.column_config.TextColumn("Finding", width="large"),
            "status": "Status", "evidence_count": st.column_config.NumberColumn("Evidence", width="small"),
        },
    )


def overview(store):
    _heading("Security overview", "Review detected activity, then follow each finding back to its audit evidence.")
    alerts, events = store.list_alerts(), store.events()
    hosts = sorted({e["host"] for e in events})
    with st.container(border=True):
        left, right = st.columns([1, 2])
        left.markdown("**Evidence coverage**")
        left.caption(", ".join(hosts) if hosts else "No hosts recorded")
        right.markdown("**" + (_timestamp(events[0]["ts"]) if events else "No events yet") + "**")
        right.caption("through " + _timestamp(events[-1]["ts"]) if events else "Collect or replay an audit capture to begin.")

    columns = st.columns(4)
    for col, label, count, tip in zip(
        columns,
        ["Audit events", "Total alerts", "Rule detections", "ML anomalies"],
        [len(events), len(alerts), sum(a["source"] == "rule" for a in alerts), sum(a["source"] == "ml" for a in alerts)],
        ["Normalized events in the selected database.", "Findings linked to audit evidence.",
         "Findings from configured detection rules.", "Unusual activity; requires analyst review."],
    ):
        col.metric(label, f"{count:,}", help=tip, border=True)

    activity, severity = st.columns([2, 1])
    with activity, st.container(border=True):
        st.header("Audit activity")
        st.caption("Recorded events per minute · UTC")
        if events:
            times = pd.to_datetime([e["ts"] for e in events], utc=True)
            volume = pd.Series(1, index=times, name="Events").resample("1min").sum()
            st.vega_lite_chart(
                pd.DataFrame({"Minute": volume.index, "Events": volume.values,
                              "Time (UTC)": volume.index.strftime("%H:%M UTC")}),
                {"mark": {"type": "area", "color": _BLUE, "opacity": 0.65,
                          "line": {"color": _BLUE, "strokeWidth": 2}},
                 "encoding": {
                     "x": {"field": "Minute", "type": "temporal", "scale": {"type": "utc"},
                           "axis": {"title": "Time (UTC)", "format": "%H:%M", "grid": False}},
                     "y": {"field": "Events", "type": "quantitative", "axis": {"tickMinStep": 1}},
                     "tooltip": [{"field": "Time (UTC)", "type": "nominal"},
                                 {"field": "Events", "type": "quantitative"}]}},
                height=220, width="stretch")
        else:
            st.info("No audit events in this workspace yet.")
    with severity, st.container(border=True):
        st.header("Alert severity")
        st.caption("Findings in the selected evidence database")
        if alerts:
            counts = collections.Counter(a["severity"] for a in alerts)
            frame = pd.DataFrame({"Severity": [s.capitalize() for s in _SEVERITIES],
                                  "Alerts": [counts[s] for s in _SEVERITIES]})
            st.vega_lite_chart(frame, {
                "mark": {"type": "bar", "cornerRadiusEnd": 3},
                "encoding": {
                    "x": {"field": "Alerts", "type": "quantitative", "axis": {"title": None, "tickMinStep": 1}},
                    "y": {"field": "Severity", "type": "nominal", "sort": [s.capitalize() for s in _SEVERITIES],
                          "axis": {"title": None}},
                    "color": {"field": "Severity", "type": "nominal", "legend": None,
                              "scale": {"domain": [s.capitalize() for s in _SEVERITIES],
                                        "range": [_SEVERITY_COLORS[s] for s in _SEVERITIES]}},
                    "tooltip": [{"field": "Severity", "type": "nominal"},
                                {"field": "Alerts", "type": "quantitative"}]}}, height=220, width="stretch")
        else:
            st.info("No alerts recorded. This does not establish that the host is secure.")

    head, action = st.columns([3, 1], vertical_alignment="center")
    head.header("Recent findings")
    opened = sum(a["status"] != "closed" for a in alerts)
    head.caption(f"{opened:,} open · {len(alerts) - opened:,} closed · latest 6 findings shown")
    action.button("Investigate alerts", width="stretch",
                  on_click=lambda: st.session_state.update(view="Alerts"))
    if alerts:
        _alert_table(alerts[:6], height=252)
    else:
        st.info("Run detection on a capture to populate the investigation queue.")


def alerts_page(store, scope):
    _heading("Alert investigation", "Inspect the finding, review the evidence, and record your investigation status.")
    c1, c2, c3, c4 = st.columns([1, 1, 1, 1.5])
    source = c1.selectbox("Detection source", ["All sources", "rule", "ml"],
                          format_func=lambda s: {"rule": "Rule detections", "ml": "ML anomalies"}.get(s, s))
    severity = c2.selectbox("Severity", ["All severities", *_SEVERITIES], format_func=str.capitalize)
    status = c3.selectbox("Investigation status", ["All statuses", "new", "investigating", "closed"], format_func=str.capitalize)
    rows = store.list_alerts(source=None if source == "All sources" else source,
                             severity=None if severity == "All severities" else severity,
                             status=None if status == "All statuses" else status)
    search = c4.text_input("Search findings", placeholder="Rule ID, title, or reason")
    if search:
        rows = [r for r in rows if search.casefold() in " ".join(str(r.get(k) or "") for k in ("rule_id", "title", "reason")).casefold()]
    if not rows:
        st.info("No findings match these filters. Try another source, severity, or status.")
        return
    st.caption(f"{len(rows):,} matching findings · newest first · all times in UTC")
    with st.expander("Alert queue", expanded=True):
        _alert_table(rows, height=220)
    by_id = {r["id"]: r for r in rows}
    aid = st.selectbox("Inspect alert", list(by_id), key=f"inspect:{scope}",
                       format_func=lambda i: f"#{i} · {by_id[i]['title']} · {_timestamp(by_id[i]['ts'], date=False)} UTC")
    alert = store.get_alert(aid)
    identity = f"{scope}:{aid}:{alert['fingerprint']}"
    st.divider()
    st.header(alert["title"])
    st.caption(f"Alert #{aid} · {_timestamp(alert['ts'])}")
    details = st.columns(4)
    details[0].metric("Severity", alert["severity"].capitalize(), border=True)
    details[1].metric("Detection source", f"Rule {alert['rule_id']}" if alert["source"] == "rule" else "ML anomaly", border=True)
    details[2].metric("Evidence events", by_id[aid]["evidence_count"], border=True)
    details[3].metric("Status", alert["status"].capitalize(), border=True)
    with st.container(border=True):
        st.markdown("**Detection reason**")
        st.write(alert["reason"])
        if alert["anomaly_score"] is not None:
            st.caption(f"Anomaly score {alert['anomaly_score']:.4f} · unusual activity requires review; it is not proof of intrusion.")

    with st.form(f"status:{identity}"):
        s1, s2 = st.columns([3, 1], vertical_alignment="bottom")
        states = ["new", "investigating", "closed"]
        new_status = s1.selectbox("Update investigation status", states, index=states.index(alert["status"]), format_func=str.capitalize)
        if s2.form_submit_button("Save status", width="stretch"):
            store.set_alert_status(aid, new_status)
            st.toast(f"Alert #{aid} marked {new_status}.")
            st.rerun()

    timeline, raw, explanation_tab, report_tab = st.tabs(["Event timeline", "Raw evidence", "Explanation", "Incident report"])
    with timeline:
        minutes = st.slider("Related activity window (± minutes)", 1, 15, 2)
        related = store.related_events(aid, minutes=minutes)
        st.caption(f"{len(related):,} related events · triggering evidence highlighted in blue · UTC")
        if related:
            frame = pd.DataFrame(related)[["is_evidence", "ts", "event_type", "exe", "user", "pid", "path", "src_ip"]]
            frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
            st.dataframe(frame.style.apply(
                lambda row: ["background-color: #1b354a; color: #e9edf3" if row["is_evidence"] else "" for _ in row], axis=1),
                width="stretch", hide_index=True, height=360,
                column_config={"is_evidence": st.column_config.CheckboxColumn("Evidence"),
                               "ts": st.column_config.DatetimeColumn("Time (UTC)", format="HH:mm:ss.SSS"),
                               "event_type": "Event", "exe": "Executable", "user": "User", "pid": "PID",
                               "path": "Path", "src_ip": "Source IP"})
        st.caption("Related events share a user, process identifier, or source IP. Correlation alone does not establish causation.")
    evidence = store.timeline(aid)
    with raw:
        st.write("Original audit records linked directly to this finding.")
        for event in evidence:
            with st.expander(f"Audit {event.get('audit_id')} · {event.get('event_type')} · {event.get('exe') or 'No executable'}"):
                st.code(event["raw"].rstrip("\n"), language=None)
    with explanation_tab:
        st.write("Explain the recorded evidence in plain language.")
        ai_cfg = load_config(_ROOT / "config" / "linuxguard.yaml")["ai"]
        mode = st.radio("Explanation mode", ["standard", "local"], horizontal=True,
                        format_func=lambda m: "Standard template" if m == "standard" else "Local model · Ollama",
                        key=f"mode:{identity}")
        st.caption("The standard template works offline. Local model failures fall back to that template.")
        explanation_key = f"explanation:{identity}:{mode}"
        if st.button("Generate explanation", key=f"explain:{identity}"):
            with st.spinner("Preparing explanation…"):
                st.session_state[explanation_key] = ai_module.explain(
                    alert, evidence, mode=mode, model=ai_cfg["model"],
                    endpoint=ai_cfg["endpoint"], timeout=ai_cfg["timeout_seconds"])
        explanation = st.session_state.get(explanation_key)
        if explanation:
            st.caption("Produced by: " + explanation[1])
            st.write(explanation[0])
    with report_tab:
        st.write("Export the finding, related timeline, raw evidence, and suggested investigation steps.")
        report = incident_markdown(store, aid, related_minutes=minutes, explanation=explanation)
        st.download_button("Download incident report", report, type="primary",
                           file_name=f"incident-alert-{aid}.md", mime="text/markdown")
        with st.expander("Preview incident report"):
            st.markdown(report)


def evaluation_page(store_path):
    _heading("Detection evaluation", "Compare rules alone with rules plus ML on the same labelled scenario runs.")
    with st.expander("Evaluation evidence", expanded=not (Path(store_path).parent / "labels.csv").is_file()):
        test_db = st.text_input("Test database", value=store_path, key=f"eval-db:{store_path}")
        labels = st.text_input("Scenario labels (CSV)", value=str(Path(store_path).parent / "labels.csv"), key=f"eval-labels:{store_path}")
    if not Path(test_db).is_file() or not Path(labels).is_file():
        st.info("Choose the recorded evaluation workspace, or provide its test database and labels.csv above.")
        return
    try:
        with open(labels, newline="", encoding="utf-8") as stream:
            lbls = list(csv.DictReader(stream))
        required = {"scenario_id", "label", "start_ts", "end_ts"}
        if not lbls or any(not required.issubset(row) or row["label"] not in {"benign", "malicious"} for row in lbls):
            raise ValueError("Labels must contain scenario_id, label (benign or malicious), start_ts, and end_ts, with at least one run.")
        keys = [(row["scenario_id"], row.get("repetition", "")) for row in lbls]
        if len(set(keys)) != len(keys):
            raise ValueError("Repeated scenarios need distinct repetition values in the labels CSV.")
        for row in lbls:
            if pd.to_datetime(row["end_ts"], utc=True) < pd.to_datetime(row["start_ts"], utc=True):
                raise ValueError("A scenario end time precedes its start time.")
        with closing(sqlite3.connect(Path(test_db).resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            connection.row_factory = sqlite3.Row
            alerts = [dict(r) for r in connection.execute("SELECT source, rule_id, ts FROM alerts")]
        a, b, per = _evaluate_module().compare(lbls, alerts)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, csv.Error) as exc:
        st.error(f"Could not evaluate this evidence: {exc}")
        return

    columns = st.columns(4)
    for col, title, value in zip(columns, ["Labelled runs", "Scenario types", "Malicious runs", "Benign runs"],
                                  [len(lbls), len(per), a["n_malicious"], a["n_benign"]]):
        col.metric(title, f"{value:,}", border=True)
    chart, explanation = st.columns([1.5, 1])
    names = {"precision": "Precision", "recall": "Recall", "false_positive_rate": "False-positive rate"}
    comparison = pd.DataFrame({"Metric": list(names.values()), "Rules only": [a[k] for k in names],
                               "Rules + ML": [b[k] for k in names]}).set_index("Metric")
    with chart, st.container(border=True):
        st.header("Rules vs rules + ML")
        st.caption("Proportion of scenario runs · lower false-positive rate is better")
        st.vega_lite_chart(comparison.reset_index().melt(id_vars="Metric", var_name="Configuration", value_name="Rate"), {
            "mark": {"type": "bar", "cornerRadiusEnd": 3},
            "encoding": {
                "x": {"field": "Rate", "type": "quantitative", "scale": {"domain": [0, 1]},
                      "axis": {"title": None, "format": ".0%"}},
                "y": {"field": "Metric", "type": "nominal", "sort": list(names.values()), "axis": {"title": None}},
                "yOffset": {"field": "Configuration", "sort": ["Rules only", "Rules + ML"]},
                "color": {"field": "Configuration", "type": "nominal",
                          "scale": {"domain": ["Rules only", "Rules + ML"], "range": [_BLUE, _AMBER]},
                          "legend": {"title": None, "orient": "bottom"}},
                "tooltip": [{"field": "Metric", "type": "nominal"},
                            {"field": "Configuration", "type": "nominal"},
                            {"field": "Rate", "type": "quantitative", "format": ".1%"}]}},
            height=260, width="stretch")
    with explanation, st.container(border=True):
        st.header("What changed with ML")
        st.metric("Additional malicious runs caught", b["tp"] - a["tp"])
        st.metric("Additional benign runs flagged", b["fp"] - a["fp"])
        st.caption("Both configurations use the same evidence. ML anomalies require analyst review.")
    st.header("Measured results")
    results = pd.DataFrame([
        {"Configuration": label, **{name: (f"{m[key]:.1%}" if m[key] is not None else "N/A") for key, name in names.items()},
         "True positives": m["tp"], "False positives": m["fp"], "Missed malicious runs": m["fn"]}
        for label, m in [("A · Rules only", a), ("B · Rules + ML", b)]
    ])
    st.dataframe(results, hide_index=True, width="stretch")
    st.header("Per-scenario findings")
    frame = pd.DataFrame([{"Scenario": r["scenario_id"], "Label": r["label"].capitalize(), "Runs": r["runs"],
                           "Rules only": f"{r['A_caught']}/{r['runs']}", "Rules + ML": f"{r['B_caught']}/{r['runs']}",
                           "Detectors fired": ", ".join(r["B"]) or "None"} for r in per])
    st.dataframe(frame, hide_index=True, width="stretch", height=340)
    st.download_button("Download comparison CSV", results.to_csv(index=False), "linuxguard-evaluation.csv", "text/csv")
    with st.expander("Method and limitations"):
        st.write("The unit of evaluation is one labelled scenario run. Alerts are assigned to the nearest scenario start within the experiment interval, with 5 seconds of edge grace. A malicious run with an alert is a true positive; a benign run with an alert is a false positive.")
        st.write("These results describe this controlled lab dataset. The saved ML model uses a provisional scripted baseline. Event timestamp differences do not measure end-to-end collection or dashboard latency.")


def main():
    st.set_page_config(page_title="LinuxGuard · Investigation", page_icon=str(_LOGO), layout="wide")
    st.markdown("<style>" + Path(__file__).with_name("style.css").read_text() + "</style>", unsafe_allow_html=True)
    logo = base64.b64encode(_LOGO.read_bytes()).decode("ascii")
    st.sidebar.markdown(f'<div class="lg-brand"><img src="data:image/png;base64,{logo}" alt="" width="48" height="48"><span>LinuxGuard<small>Security investigation</small></span></div>', unsafe_allow_html=True)
    views = ["Overview", "Alerts", "Evaluation"]
    requested = st.query_params.get("view", "Overview")
    page = st.sidebar.radio("Workspace", views, index=views.index(requested) if requested in views else 0, key="view")
    st.query_params["view"] = page
    st.sidebar.divider()
    workspaces = _workspaces()
    workspace = st.sidebar.selectbox("Evidence workspace", [*workspaces, "Custom database"])
    with st.sidebar.expander("Database path", expanded=workspace == "Custom database"):
        db = st.text_input("Evidence database", value=workspaces.get(workspace, ""), key=f"database:{workspace}")
    st.sidebar.button("Refresh evidence", width="stretch")
    st.sidebar.caption("Reads saved evidence from the selected database. Refresh after collecting new events.")
    st.sidebar.divider()
    st.sidebar.markdown("**Detection & investigation**")
    st.sidebar.caption("Rule findings and ML anomalies stay distinct. Every alert links to its triggering evidence.")
    try:
        path = Path(db).expanduser()
        if not db or not path.is_file():
            st.error(f"Database not found: {db or 'choose an evidence database in the sidebar'}")
            return
        scope = str(path.resolve())
        st.markdown('<div class="lg-workspace">Local evidence <span> / </span>' + html.escape(path.name) + '</div>', unsafe_allow_html=True)
        # Validate read-only first: a mistyped selection must never create or initialize a database.
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise ValueError("Select a LinuxGuard evidence database created by the pipeline.")
        with EvidenceStore(path) as store:
            if page == "Overview":
                overview(store)
            elif page == "Alerts":
                alerts_page(store, scope)
            else:
                evaluation_page(scope)
    except (OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
        st.error(f"Could not open this evidence workspace: {exc}")


if __name__ == "__main__":
    main()
