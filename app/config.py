"""Shared file locations and application settings."""
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DB_PATH = DATA_DIR / "cybersecurity.db"
MODEL_PATH = DATA_DIR / "threat_model.joblib"
DEMO_PATH = DATA_DIR / "demo_security_logs.csv"
DATA_DIR.mkdir(exist_ok=True)
