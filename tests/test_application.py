import json
import pandas as pd
import pytest

from app.database import get_alerts, initialize_database, save_analysis, update_alert_status
from app.detection import apply_model, detect_with_rules
from app.demo_data import make_demo_data
from app.log_processing import load_logs, normalize_logs, extract_features
from app.model import train_model


def test_csv_and_json_upload_parsing():
    csv = b"timestamp,source_ip,event_type,login_status\n2026-01-01,192.0.2.1,login,failed"
    assert load_logs("events.csv", csv).iloc[0].source_ip == "192.0.2.1"
    json_bytes = json.dumps([{"src_ip": "192.0.2.2", "event": "login", "status": "success"}]).encode()
    assert load_logs("events.json", json_bytes).iloc[0].event_type == "login"


def test_validation_and_feature_extraction():
    with pytest.raises(ValueError): normalize_logs(pd.DataFrame({"event": ["login"]}))
    features = extract_features(pd.DataFrame([{"source_ip": "1.2.3.4", "login_status": "failed", "destination_port": 22, "request": "/../../x"}]))
    assert features.iloc[0][["failed_login", "suspicious_port", "suspicious_request"]].tolist() == [1, 1, 1]


def test_detection_finds_repeated_login_and_request():
    logs = pd.DataFrame([{"source_ip": "203.0.113.4", "login_status": "failed", "request": "/home"} for _ in range(3)] + [{"source_ip": "203.0.113.5", "request": "<script>alert(1)</script>"}])
    findings = detect_with_rules(logs)
    assert findings.iloc[0].rule_detection
    assert findings.iloc[3].rule_detection


def test_training_metrics_and_model_inference(tmp_path):
    logs = make_demo_data(80)
    model, metrics = train_model(logs, tmp_path / "model.joblib")
    assert metrics["test_rows"] > 0
    assert 0 <= metrics["accuracy"] <= 1
    assert set(apply_model(logs.head(3), model).is_threat.unique()) <= {True, False}


def test_database_alert_lifecycle(tmp_path):
    path = tmp_path / "events.db"
    initialize_database(path)
    logs = pd.DataFrame([{"source_ip": "203.0.113.8", "event_type": "login", "login_status": "failed", "request": "", "destination_port": 22, "timestamp": pd.Timestamp("2026-01-01", tz="UTC"), "label": "threat", "rule_reason": "test alert", "rule_severity": "High", "detection_method": "Rule-based", "is_threat": True}])
    save_analysis(path, logs)
    alerts = get_alerts(path)
    assert len(alerts) == 1
    update_alert_status(path, int(alerts.iloc[0].alert_id), "Resolved")
    assert get_alerts(path).iloc[0].status == "Resolved"
