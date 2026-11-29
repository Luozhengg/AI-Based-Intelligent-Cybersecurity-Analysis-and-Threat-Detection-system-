"""Generate a repeatable, clearly synthetic demonstration dataset."""
import pandas as pd


def make_demo_data(rows=240, seed=42):
    rng = __import__("numpy").random.default_rng(seed)
    records = []
    for i in range(rows):
        threat = i % 5 == 0
        if threat and i % 2 == 0:
            status, port, request, event = "failed", 22, "/login", "login"
        elif threat:
            status, port, request, event = "success", 443, "/../../etc/passwd", "web_request"
        else:
            status, port, request, event = "success", int(rng.choice([80, 443, 8080])), "/home", "web_request"
        records.append({"timestamp": pd.Timestamp("2026-01-01", tz="UTC") + pd.Timedelta(minutes=i), "source_ip": f"192.0.2.{(i % 35) + 1}" if not threat else f"198.51.100.{(i % 5) + 1}", "event_type": event, "login_status": status, "destination_port": port, "request": request, "label": "threat" if threat else "normal"})
    return pd.DataFrame(records)
