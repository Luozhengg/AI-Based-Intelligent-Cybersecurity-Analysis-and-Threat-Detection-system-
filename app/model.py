"""Train and evaluate a small Random Forest using transparent synthetic examples."""
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from app.config import MODEL_PATH
from app.log_processing import extract_features, normalize_logs


def train_model(logs: pd.DataFrame, model_path=MODEL_PATH):
    clean = normalize_logs(logs)
    target = clean["label"].map({"normal": 0, "threat": 1})
    known = target.notna()
    clean, target = clean.loc[known], target.loc[known].astype(int)
    if len(clean) < 4 or target.nunique() < 2:
        raise ValueError("Training needs at least four labeled rows, including both normal and threat examples.")
    stratify = target if target.value_counts().min() >= 2 else None
    train_x, test_x, train_y, test_y = train_test_split(extract_features(clean), target, test_size=0.25, random_state=42, stratify=stratify)
    model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced", max_depth=8)
    model.fit(train_x, train_y)
    prediction = model.predict(test_x)
    joblib.dump(model, model_path)
    return model, {"test_rows": len(test_y), "accuracy": float(accuracy_score(test_y, prediction)), "confusion_matrix": confusion_matrix(test_y, prediction, labels=[0, 1]).tolist(), "report": classification_report(test_y, prediction, labels=[0, 1], target_names=["normal", "threat"], zero_division=0, output_dict=True)}


def load_model(model_path=MODEL_PATH):
    try:
        return joblib.load(model_path)
    except (FileNotFoundError, EOFError):
        return None
