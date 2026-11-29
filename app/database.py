"""Small SQLite persistence layer for events and manageable alerts."""
import sqlite3
from pathlib import Path
import pandas as pd


def connect(db_path):
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database(db_path):
    with connect(db_path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS security_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT, source_ip TEXT, event_type TEXT,
            login_status TEXT, request_info TEXT, destination_port INTEGER, timestamp TEXT, label TEXT
        );
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL,
            severity TEXT NOT NULL, reason TEXT NOT NULL, detection_method TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(event_id) REFERENCES security_events(event_id)
        );
        """)


def save_analysis(db_path, analyzed):
    initialize_database(db_path)
    with connect(db_path) as db:
        for _, row in analyzed.iterrows():
            cursor = db.execute("INSERT INTO security_events(source_ip,event_type,login_status,request_info,destination_port,timestamp,label) VALUES(?,?,?,?,?,?,?)", (row.source_ip,row.event_type,row.login_status,row.request,int(row.destination_port),row.timestamp.isoformat(),row.label))
            if bool(row.is_threat):
                db.execute("INSERT INTO alerts(event_id,severity,reason,detection_method) VALUES(?,?,?,?)", (cursor.lastrowid,row.rule_severity,row.rule_reason,row.detection_method))


def get_alerts(db_path):
    initialize_database(db_path)
    with connect(db_path) as db:
        return pd.read_sql_query("SELECT a.alert_id,a.severity,a.reason,a.detection_method,a.status,a.created_at,e.source_ip,e.event_type,e.login_status,e.destination_port,e.request_info,e.timestamp FROM alerts a JOIN security_events e ON e.event_id=a.event_id ORDER BY a.alert_id DESC", db)


def update_alert_status(db_path, alert_id, status):
    if status not in {"Open", "Investigating", "Resolved"}:
        raise ValueError("Invalid alert status.")
    with connect(db_path) as db:
        db.execute("UPDATE alerts SET status=? WHERE alert_id=?", (status, int(alert_id)))
