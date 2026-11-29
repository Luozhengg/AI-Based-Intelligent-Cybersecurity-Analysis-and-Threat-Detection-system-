"""Streamlit entry point for the beginner-friendly cybersecurity dashboard."""
import json

import pandas as pd
import streamlit as st

from app.config import DB_PATH, DEMO_PATH
from app.database import get_alerts, initialize_database, save_analysis, update_alert_status
from app.detection import apply_model
from app.demo_data import make_demo_data
from app.log_processing import load_logs
from app.model import load_model, train_model

st.set_page_config(page_title="Cybersecurity Threat Detection", page_icon="🛡️", layout="wide")
initialize_database(DB_PATH)
st.title("🛡️ AI-Based Cybersecurity Analysis")
st.caption("Analyze security logs with understandable detection rules and a Random Forest model. This is an educational prototype, not a production security monitor.")

with st.sidebar:
    st.header("Analyze security logs")
    uploaded = st.file_uploader("Upload CSV or JSON", type=["csv", "json"])
    if st.button("Generate / use demo data", use_container_width=True):
        demo = make_demo_data()
        demo.to_csv(DEMO_PATH, index=False)
        st.session_state["logs"] = demo
        st.success("Synthetic demo logs are ready.")
    if uploaded is not None and st.button("Load uploaded file", use_container_width=True):
        try:
            st.session_state["logs"] = load_logs(uploaded.name, uploaded.getvalue())
            st.success(f"Loaded {len(st.session_state['logs'])} rows.")
        except ValueError as error:
            st.error(str(error))

logs = st.session_state.get("logs")
if logs is not None:
    st.subheader("Input preview")
    st.dataframe(logs.head(10), use_container_width=True)
    left, right = st.columns(2)
    if left.button("Train / evaluate model"):
        try:
            model, metrics = train_model(logs)
            st.session_state["evaluation"] = metrics
            st.success("Model trained and saved locally.")
        except ValueError as error:
            st.error(str(error))
    model = load_model()
    if right.button("Analyze logs", type="primary"):
        if model is None:
            st.error("Train a model first, or use the included demo data.")
        else:
            results = apply_model(logs, model)
            save_analysis(DB_PATH, results)
            st.session_state["last_results"] = results
            st.success(f"Analysis complete. {int(results.is_threat.sum())} suspicious events found and saved.")

if "evaluation" in st.session_state:
    metrics = st.session_state["evaluation"]
    st.subheader("Model evaluation on a held-out sample")
    st.caption(f"Actual test rows: {metrics['test_rows']}. This result comes from the selected labeled data and does not guarantee performance on real traffic.")
    st.metric("Accuracy", f"{metrics['accuracy']:.1%}")
    st.write("Confusion matrix (rows: actual normal/threat, columns: predicted normal/threat)")
    st.dataframe(pd.DataFrame(metrics["confusion_matrix"], index=["Actual normal", "Actual threat"], columns=["Predicted normal", "Predicted threat"]))

alerts = get_alerts(DB_PATH)
st.subheader("Alert dashboard")
if alerts.empty:
    st.info("No alerts saved yet. Load demo or uploaded logs, train a model, then analyze them.")
else:
    c1, c2, c3 = st.columns(3)
    c1.metric("Total alerts", len(alerts))
    c2.metric("Open alerts", int((alerts.status == "Open").sum()))
    c3.metric("High severity", int((alerts.severity == "High").sum()))
    severity_filter = st.multiselect("Severity", sorted(alerts.severity.unique()), default=sorted(alerts.severity.unique()))
    status_filter = st.multiselect("Status", ["Open", "Investigating", "Resolved"], default=["Open", "Investigating", "Resolved"])
    visible = alerts[alerts.severity.isin(severity_filter) & alerts.status.isin(status_filter)]
    st.bar_chart(alerts.groupby("severity").size().rename("Alerts"))
    st.dataframe(visible, use_container_width=True, hide_index=True)
    st.download_button("Export filtered alerts as CSV", visible.to_csv(index=False), "security_alerts.csv", "text/csv")
    st.download_button("Export filtered alerts as JSON", visible.to_json(orient="records", date_format="iso", indent=2), "security_alerts.json", "application/json")
    st.markdown("**Update alert status**")
    chosen_id = st.selectbox("Alert ID", visible.alert_id.tolist()) if not visible.empty else None
    chosen_status = st.selectbox("New status", ["Open", "Investigating", "Resolved"])
    if chosen_id is not None and st.button("Save status"):
        update_alert_status(DB_PATH, chosen_id, chosen_status)
        st.rerun()
