"""Explainable rule detection and optional Random Forest assistance."""
import pandas as pd

from app.log_processing import extract_features, normalize_logs

FAILED_LOGIN_LIMIT = 3


def detect_with_rules(logs: pd.DataFrame) -> pd.DataFrame:
    """Add rule findings and easy-to-read explanations to each event."""
    data = normalize_logs(logs)
    features = extract_features(data)
    repeated = data["login_status"].str.contains(r"fail|denied|invalid", regex=True).groupby(data["source_ip"]).transform("sum") >= FAILED_LOGIN_LIMIT
    reasons, kinds, severities = [], [], []
    for i, row in data.iterrows():
        why = []
        if bool(repeated.iloc[i]): why.append(f"{int((data['source_ip'] == row['source_ip']).sum())} repeated failed logins from this IP")
        if features.loc[i, "suspicious_port"]: why.append(f"connection to suspicious port {row['destination_port']}")
        if features.loc[i, "suspicious_request"]: why.append("request contains a suspicious web pattern")
        reasons.append("; ".join(why))
        kinds.append("Rule-based" if why else "None")
        severities.append("High" if len(why) > 1 or repeated.iloc[i] else "Medium" if why else "Info")
    result = data.copy()
    result["rule_reason"] = reasons
    result["rule_detection"] = [bool(x) for x in reasons]
    result["rule_severity"] = severities
    result["detection_method"] = kinds
    return result


def apply_model(logs: pd.DataFrame, model) -> pd.DataFrame:
    """Apply a trained classifier and combine its result with explicit rules."""
    result = detect_with_rules(logs)
    predictions = model.predict(extract_features(result))
    result["model_prediction"] = predictions.astype(int)
    result["is_threat"] = result["rule_detection"] | (predictions == 1)
    for index in result.index[result["is_threat"] & ~result["rule_detection"]]:
        result.at[index, "rule_reason"] = "Random Forest model classified this event as suspicious"
        result.at[index, "detection_method"] = "Machine learning"
        result.at[index, "rule_severity"] = "Medium"
    result.loc[result["rule_detection"], "is_threat"] = True
    return result
