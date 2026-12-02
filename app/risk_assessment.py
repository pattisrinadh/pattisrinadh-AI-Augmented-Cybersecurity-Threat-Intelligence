from __future__ import annotations

import math
from typing import Any

from app.preprocessing import normalize_column_key

CATEGORY_SEVERITY_POINTS = {
    "ddos": 25,
    "dos": 25,
    "infiltration": 25,
    "bot": 25,
    "heartbleed": 25,
    "ransomware": 25,
    "bruteforce": 20,
    "ftppatator": 20,
    "sshpatator": 20,
    "webattack": 20,
    "sqlinjection": 20,
    "portscan": 15,
    "threatintelligence": 15,
    "abuseipdbreports": 15,
}


def _level_for_score(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def _category_points(category: str, is_malicious: bool) -> int:
    if not is_malicious:
        return 0
    category_key = normalize_column_key(category)
    if category_key in CATEGORY_SEVERITY_POINTS:
        return CATEGORY_SEVERITY_POINTS[category_key]
    if any(token in category_key for token in ("brute", "patator")):
        return 20
    if any(token in category_key for token in ("ddos", "dos", "infiltration", "bot")):
        return 25
    if "scan" in category_key:
        return 15
    if any(token in category_key for token in ("webattack", "sqlinjection")):
        return 20
    return 10


def recommended_action(severity: str, source_ip: str | None) -> str:
    source_note = (
        f"source {source_ip}" if source_ip else "the identified traffic"
    )
    if severity == "High":
        return (
            f"Investigate {source_note}, preserve relevant logs, and verify business "
            "context. Consider a temporary block only after analyst review; never "
            "block automatically from this alert."
        )
    if severity == "Medium":
        return (
            f"Review {source_note} and related network events, check whether the "
            "activity is authorized, and monitor for repeat behavior."
        )
    return (
        f"Record {source_note}, review the detection when practical, and continue "
        "normal monitoring."
    )


def assess_risk(
    *,
    attack_category: str,
    model_prediction: str,
    model_confidence: float,
    suspicious_event_count: int = 1,
    source_ip: str | None = None,
    threat_intelligence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    prediction_key = normalize_column_key(model_prediction)
    model_was_run = prediction_key not in {"notrun", "notmodeled"}
    malicious = model_was_run and prediction_key not in {
        "benign",
        "normal",
        "normaltraffic",
        "legitimate",
        "0",
        "0.0",
        "notmalicious",
    }

    confidence = model_confidence if math.isfinite(model_confidence) else 0.0
    confidence = min(1.0, max(0.0, confidence))
    event_count = max(1, int(suspicious_event_count))

    intel_is_live = (
        isinstance(threat_intelligence, dict)
        and threat_intelligence.get("mode") == "live"
        and threat_intelligence.get("outcome") == "success"
        and isinstance(threat_intelligence.get("score"), int)
    )
    model_points = 30 if malicious else 0
    if model_was_run:
        category_points = _category_points(attack_category, malicious)
    elif intel_is_live and threat_intelligence["score"] >= 25:
        category_points = CATEGORY_SEVERITY_POINTS["abuseipdbreports"]
    else:
        category_points = 0
    confidence_points = round(confidence * 10) if malicious else 0
    repeat_points = min(15, max(0, event_count - 1) * 3)

    intel_points = 0
    report_points = 0
    if intel_is_live:
        intel_score = min(100, max(0, threat_intelligence["score"]))
        intel_points = round(intel_score * 0.4)
        reports = threat_intelligence.get("total_reports", 0)
        if isinstance(reports, int) and not isinstance(reports, bool):
            report_points = min(5, max(0, reports))

    raw_score = (
        model_points
        + category_points
        + confidence_points
        + repeat_points
        + intel_points
        + report_points
    )
    score = min(100, max(0, raw_score))
    severity = _level_for_score(score)

    reasons = [
        f"Model prediction: {model_prediction} (+{model_points})",
        f"Attack category severity: {attack_category} (+{category_points})",
    ]
    if malicious:
        reasons.append(
            f"Model confidence contribution: {confidence_points}/10 "
            f"({confidence:.0%})"
        )
    if event_count > 1:
        reasons.append(
            f"{event_count} suspicious events in this source/category group "
            f"(+{repeat_points})"
        )
    if intel_is_live:
        reasons.append(
            f"AbuseIPDB score: {threat_intelligence['score']}/100 "
            f"(+{intel_points}); reports: "
            f"{threat_intelligence.get('total_reports', 0)} (+{report_points})"
        )
    else:
        reasons.append(
            "Threat-intelligence reputation unavailable; this score uses limited "
            "detection information."
        )
    if raw_score > 100:
        reasons.append(f"Raw score {raw_score} capped at 100.")

    return {
        "risk_score": score,
        "severity": severity,
        "detection_reason": "; ".join(reasons),
        "limited_information": not intel_is_live,
        "score_components": {
            "malicious_model_prediction": model_points,
            "attack_category_severity": category_points,
            "model_confidence_support": confidence_points,
            "repeated_suspicious_events": repeat_points,
            "threat_intelligence_reputation": intel_points,
            "threat_intelligence_reports": report_points,
        },
        "recommended_action": recommended_action(severity, source_ip),
    }
