"""Read common log formats and convert them to consistent security events."""
import json
from io import BytesIO, StringIO
from typing import Any

import numpy as np
import pandas as pd

REQUIRED_COLUMNS = ["timestamp", "source_ip", "event_type", "login_status", "destination_port", "request", "label"]
ALIASES = {
    "time": "timestamp", "date": "timestamp", "src_ip": "source_ip", "ip": "source_ip",
    "source": "source_ip", "event": "event_type", "type": "event_type",
    "status": "login_status", "login": "login_status", "port": "destination_port",
    "dst_port": "destination_port", "request_info": "request", "url": "request",
    "is_threat": "label", "attack": "label", "target": "label",
}


def _parse_json(content: bytes) -> pd.DataFrame:
    text = content.decode("utf-8-sig")
    try:
        parsed: Any = json.loads(text)
    except json.JSONDecodeError:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        parsed = rows
    if isinstance(parsed, dict):
        parsed = parsed.get("logs", parsed.get("events", [parsed]))
    if not isinstance(parsed, list):
        raise ValueError("JSON must contain a list of log records.")
    return pd.DataFrame(parsed)


def normalize_logs(frame: pd.DataFrame) -> pd.DataFrame:
    """Normalize aliases and fill safe defaults for optional log fields."""
    if frame.empty:
        raise ValueError("The uploaded file contains no log rows.")
    frame = frame.copy()
    frame.columns = [str(c).strip().lower().replace(" ", "_") for c in frame.columns]
    frame = frame.rename(columns={c: ALIASES[c] for c in frame.columns if c in ALIASES})
    if "source_ip" not in frame:
        raise ValueError("A source_ip (or src_ip / ip) column is required.")
    defaults = {"timestamp": pd.Timestamp.now(tz="UTC").isoformat(), "event_type": "unknown", "login_status": "unknown", "destination_port": 0, "request": "", "label": "normal"}
    for column, default in defaults.items():
        if column not in frame:
            frame[column] = default
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], errors="coerce", utc=True)
    frame["timestamp"] = frame["timestamp"].fillna(pd.Timestamp.now(tz="UTC"))
    for column in ("source_ip", "event_type", "login_status", "request", "label"):
        frame[column] = frame[column].fillna(defaults.get(column, "")).astype(str).str.strip()
    frame["source_ip"] = frame["source_ip"].replace("", "unknown")
    frame["event_type"] = frame["event_type"].replace("", "unknown").str.lower()
    frame["login_status"] = frame["login_status"].replace("", "unknown").str.lower()
    frame["request"] = frame["request"].fillna("")
    frame["destination_port"] = pd.to_numeric(frame["destination_port"], errors="coerce").fillna(0).clip(0, 65535).astype(int)
    frame["label"] = frame["label"].str.lower().replace({"1": "threat", "true": "threat", "attack": "threat", "malicious": "threat", "0": "normal", "false": "normal", "benign": "normal"})
    return frame[REQUIRED_COLUMNS].reset_index(drop=True)


def load_logs(filename: str, content: bytes) -> pd.DataFrame:
    """Load CSV or JSON bytes and normalize the resulting records."""
    suffix = filename.lower().rsplit(".", 1)[-1]
    try:
        frame = pd.read_csv(BytesIO(content)) if suffix == "csv" else _parse_json(content) if suffix == "json" else None
    except (UnicodeDecodeError, pd.errors.ParserError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read this file: {exc}") from exc
    if frame is None:
        raise ValueError("Upload a .csv or .json file.")
    return normalize_logs(frame)


def extract_features(logs: pd.DataFrame) -> pd.DataFrame:
    """Build readable numeric and text features for rule and model analysis."""
    data = normalize_logs(logs)
    failed = data["login_status"].str.contains(r"fail|denied|invalid", regex=True)
    suspicious_request = data["request"].str.contains(r"\.\./|%2e%2e|<script|union\s+select|/\.env", case=False, regex=True)
    return pd.DataFrame({
        "failed_login": failed.astype(int),
        "destination_port": data["destination_port"],
        "suspicious_port": data["destination_port"].isin([21, 22, 23, 445, 3389, 4444, 5900]).astype(int),
        "suspicious_request": suspicious_request.astype(int),
        "event_is_network": data["event_type"].str.contains("network|connect|port|firewall", regex=True).astype(int),
        "event_is_auth": data["event_type"].str.contains("login|auth|user", regex=True).astype(int),
    })
