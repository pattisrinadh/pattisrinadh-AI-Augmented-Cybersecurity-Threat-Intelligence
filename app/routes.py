import ipaddress
import json
import logging
import sqlite3
import uuid
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from flask import (
    Blueprint,
    current_app,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from app.database import (
    dashboard_alert_summary,
    get_analysis,
    get_security_alert,
    latest_analysis,
    query_security_alerts,
    get_report_record,
    report_alert_statistics,
    report_analysis_runs,
    report_category_options,
    report_security_alerts,
    report_threat_lookups,
    recent_threat_lookups,
    recent_report_records,
    save_analysis,
    save_report_record,
    save_security_alert,
    save_threat_lookup,
    update_security_alert_status,
)
from app.dataset_io import DatasetValidationError, parse_uploaded_csv
from app.demo import run_demo, simulated_intelligence_result
from app.ml_pipeline import is_normal_label, predict_frame
from app.preprocessing import normalize_column_key
from app.reporting import generate_security_pdf
from app.risk_assessment import assess_risk
from app.threat_intelligence import (
    ThreatIntelligenceError,
    demo_result,
    lookup_abuseipdb,
    validate_public_ip,
)

main = Blueprint("main", __name__)
logger = logging.getLogger(__name__)


def _read_model_metrics():
    metrics_path = Path(current_app.config["METRICS_PATH"])
    if not metrics_path.is_file():
        return None
    with metrics_path.open(encoding="utf-8") as metrics_file:
        return json.load(metrics_file)


def _table_preview(frame: pd.DataFrame, limit: int = 100):
    preview = []
    for row in frame.head(limit).itertuples(index=False, name=None):
        preview.append(
            [
                "" if pd.isna(value) else str(value)[:500]
                for value in row
            ]
        )
    return preview


def _attack_distribution(labels: list[str]) -> list[dict]:
    counts = Counter(labels)
    if not counts:
        return []
    total = sum(counts.values())
    top = counts.most_common(5)
    distribution = [
        {
            "label": label,
            "count": count,
            "percentage": round(count * 100 / total, 1),
        }
        for label, count in top
    ]
    other_count = total - sum(item["count"] for item in distribution)
    if other_count:
        distribution.append(
            {
                "label": "Other",
                "count": other_count,
                "percentage": round(other_count * 100 / total, 1),
            }
        )
    return distribution


def _find_source_ip_column(columns: list[str]) -> str | None:
    aliases = {"sourceip", "srcip", "srcaddr", "sourceaddress", "srcaddress"}
    for column in columns:
        if normalize_column_key(column) in aliases:
            return column
    return None


def _normalize_source_ip(value) -> str | None:
    if value is None or pd.isna(value):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _live_intelligence_by_ip() -> dict[str, dict]:
    results = {}
    for lookup in recent_threat_lookups(50):
        if (
            lookup["mode"] == "live"
            and lookup["outcome"] == "success"
            and lookup["ip_address"] not in results
        ):
            results[lookup["ip_address"]] = lookup["result"]
    return results


def _build_detection_alerts(
    results: pd.DataFrame,
    analysis_run_id: str,
    detected_at: str,
    use_live_intelligence: bool = True,
) -> list[dict]:
    source_column = _find_source_ip_column(results.columns.tolist())
    source_ips = (
        [_normalize_source_ip(value) for value in results[source_column].tolist()]
        if source_column
        else [None] * len(results)
    )
    categories = results["Predicted Category"].astype(str).tolist()
    malicious_flags = results["Is Malicious"].astype(bool).tolist()
    confidences = results["Confidence"].astype(float).tolist()
    event_counts = Counter(
        (source_ip or "__no_source_ip__", category)
        for source_ip, category, malicious in zip(
            source_ips, categories, malicious_flags
        )
        if malicious
    )
    intelligence = _live_intelligence_by_ip() if use_live_intelligence else {}
    risk_scores = []
    risk_levels = []
    alerts = []

    for source_ip, category, malicious, confidence in zip(
        source_ips, categories, malicious_flags, confidences
    ):
        threat_info = intelligence.get(source_ip) if source_ip else None
        event_count = (
            event_counts[(source_ip or "__no_source_ip__", category)]
            if malicious
            else 1
        )
        assessment = assess_risk(
            attack_category=category if malicious else "Benign",
            model_prediction=category if malicious else "Benign",
            model_confidence=confidence,
            suspicious_event_count=event_count,
            source_ip=source_ip,
            threat_intelligence=threat_info,
        )
        risk_scores.append(assessment["risk_score"])
        risk_levels.append(assessment["severity"])

        if not malicious and assessment["severity"] == "Low":
            continue
        intel_flagged = not malicious and threat_info is not None
        category_name = category if malicious else "Threat Intelligence"
        threat_name = (
            f"{category} traffic detected"
            if malicious
            else "Reputation flagged source activity"
        )
        alerts.append(
            {
                "alert_id": uuid.uuid4().hex,
                "analysis_run_id": analysis_run_id,
                "threat_name": threat_name,
                "attack_category": category_name,
                "source_ip": source_ip,
                "risk_score": assessment["risk_score"],
                "severity": assessment["severity"],
                "detected_at": detected_at,
                "detection_reason": (
                    assessment["detection_reason"]
                    if not intel_flagged
                    else assessment["detection_reason"]
                    + "; source reputation raised this event for review."
                ),
                "risk_components": assessment["score_components"],
                "limited_information": assessment["limited_information"],
                "threat_intelligence": threat_info,
                "recommended_action": assessment["recommended_action"],
                "model_confidence": confidence,
            }
        )

    results["Risk Score"] = risk_scores
    results["Risk Level"] = risk_levels
    return alerts


def _safe_csv_value(value):
    if isinstance(value, str) and value.lstrip(" \t\r\n")[:1] in {
        "=",
        "+",
        "-",
        "@",
    }:
        return "'" + value
    return value


def _write_results_csv(results: pd.DataFrame, destination: Path) -> None:
    export = results.copy()
    string_columns = export.select_dtypes(include=["object", "string"]).columns
    for column in string_columns:
        export[column] = export[column].map(_safe_csv_value)
    destination.parent.mkdir(parents=True, exist_ok=True)
    export.to_csv(destination, index=False)


def _parse_report_filters(form) -> dict[str, str]:
    filters = {
        "start_date": (form.get("start_date", "") or "").strip(),
        "end_date": (form.get("end_date", "") or "").strip(),
        "category": (form.get("category", "") or "").strip()[:100],
        "severity": (form.get("severity", "") or "").strip(),
        "status": (form.get("status", "") or "").strip(),
    }
    for key in ("start_date", "end_date"):
        if filters[key]:
            try:
                filters[key] = date.fromisoformat(filters[key]).isoformat()
            except ValueError as error:
                raise ValueError(f"Enter a valid {key.replace('_', ' ')}.") from error
    if (
        filters["start_date"]
        and filters["end_date"]
        and filters["start_date"] > filters["end_date"]
    ):
        raise ValueError("The start date must be on or before the end date.")
    if filters["category"] and filters["category"] not in report_category_options():
        raise ValueError("Choose an attack category from the available options.")
    if filters["severity"] not in {"", "Low", "Medium", "High"}:
        raise ValueError("Choose a valid risk severity.")
    if filters["status"] not in {"", "new", "reviewed", "resolved"}:
        raise ValueError("Choose a valid alert status.")
    return filters


def _report_scope(filters: dict[str, str]) -> str:
    parts = []
    if filters["start_date"] or filters["end_date"]:
        parts.append(
            f"Date range: {filters['start_date'] or 'any'} through "
            f"{filters['end_date'] or 'any'}"
        )
    if filters["category"]:
        parts.append(f"Attack category: {filters['category']}")
    if filters["severity"]:
        parts.append(f"Risk severity: {filters['severity']}")
    if filters["status"]:
        parts.append(f"Alert status: {filters['status']}")
    if filters["category"] or filters["severity"] or filters["status"]:
        parts.append(
            "category/severity/status filters apply to alerts and linked "
            "intelligence; traffic totals cover each selected analysis run"
        )
    return "; ".join(parts) if parts else "All available stored records"


def _demo_report_data(generated_at: str, filters: dict[str, str]) -> dict:
    sample_alerts = [
        {
            "alert_id": "SAMPLE-01",
            "threat_name": "Possible DDoS activity",
            "attack_category": "DDoS",
            "source_ip": None,
            "risk_score": None,
            "severity": "High",
            "status": "Sample",
            "detection_reason": "Example alert shown in the sample dashboard preview.",
            "recommended_action": (
                "Review authorized traffic logs and verify whether the activity "
                "is expected. Sample recommendation only."
            ),
        },
        {
            "alert_id": "SAMPLE-02",
            "threat_name": "Repeated login attempts",
            "attack_category": "Brute force",
            "source_ip": None,
            "risk_score": None,
            "severity": "Medium",
            "status": "Sample",
            "detection_reason": "Example alert shown in the sample dashboard preview.",
            "recommended_action": (
                "Investigate repeated failed login attempts and verify whether "
                "the activity is authorized. Sample recommendation only."
            ),
        },
        {
            "alert_id": "SAMPLE-03",
            "threat_name": "Unusual port activity",
            "attack_category": "Port scan",
            "source_ip": None,
            "risk_score": None,
            "severity": "Low",
            "status": "Sample",
            "detection_reason": "Example alert shown in the sample dashboard preview.",
            "recommended_action": (
                "Review the related traffic when practical. Sample recommendation only."
            ),
        },
    ]
    return {
        "report_type": "Demo / Sample Security Report",
        "generated_at": generated_at,
        "is_demo": True,
        "filters": filters,
        "scope_description": (
            "Sample dashboard preview only. No real traffic analysis or threat "
            "intelligence findings are included."
        ),
        "summary": {
            "analysis_count": 0,
            "total_traffic": 12480,
            "normal_traffic": 11936,
            "malicious_traffic": 544,
            "alert_count": "3 sample examples",
            "high_risk_count": "38 (sample preview)",
            "alerts_truncated": False,
        },
        "analysis_files": [],
        "attack_distribution": [
            {"label": "DDoS", "count": None, "percentage": 42},
            {"label": "Brute force", "count": None, "percentage": 28},
            {"label": "Port scan", "count": None, "percentage": 18},
            {"label": "Other", "count": None, "percentage": 12},
        ],
        "severity_distribution": [
            {"label": "High", "count": None},
            {"label": "Medium", "count": None},
            {"label": "Low", "count": None},
        ],
        "alerts": sample_alerts,
        "alert_count": len(sample_alerts),
        "intelligence_findings": [],
        "model_metrics": _read_model_metrics(),
    }


def _build_demo_pdf_data(
    results: pd.DataFrame,
    alerts: list[dict],
    metrics: dict,
    generated_at: str,
) -> dict:
    malicious_results = results[results["Is Malicious"]]
    attack_distribution = _attack_distribution(
        malicious_results["Predicted Category"].astype(str).tolist()
    )
    severity_counts = Counter(alert["severity"] for alert in alerts)
    simulated_intelligence = simulated_intelligence_result()
    return {
        "report_type": "Demo / Sample Security Report",
        "generated_at": generated_at,
        "is_demo": True,
        "filters": {
            "start_date": "",
            "end_date": "",
            "category": "",
            "severity": "",
            "status": "",
        },
        "scope_description": (
            "SIMULATED: a temporary Random Forest was trained on the bundled "
            "synthetic labeled CSV and evaluated on separate simulated flows. "
            "The threat-intelligence example is simulated, was not queried from "
            "an external provider, and was not used in risk scoring."
        ),
        "summary": {
            "analysis_count": 1,
            "total_traffic": len(results),
            "normal_traffic": len(results) - len(malicious_results),
            "malicious_traffic": len(malicious_results),
            "alert_count": len(alerts),
            "high_risk_count": severity_counts.get("High", 0),
            "alerts_truncated": False,
        },
        "analysis_files": ["data/demo/demo_traffic.csv"],
        "attack_distribution": attack_distribution,
        "severity_distribution": [
            {"label": level, "count": severity_counts.get(level, 0)}
            for level in ("High", "Medium", "Low")
        ],
        "alerts": [{**alert, "status": "new"} for alert in alerts],
        "alert_count": len(alerts),
        "intelligence_findings": [
            {
                "ip_address": simulated_intelligence["ip_address"],
                "created_at": "Simulated example — not a real lookup",
                "source": simulated_intelligence["source"],
                "result": simulated_intelligence,
            }
        ],
        "model_metrics": metrics,
    }


def _build_report_data(filters: dict[str, str]) -> dict:
    analyses = report_analysis_runs(filters["start_date"], filters["end_date"])
    alerts, alert_count = report_security_alerts(
        start_date=filters["start_date"],
        end_date=filters["end_date"],
        category=filters["category"],
        severity=filters["severity"],
        status=filters["status"],
        limit=501,
    )
    alert_statistics = report_alert_statistics(
        start_date=filters["start_date"],
        end_date=filters["end_date"],
        category=filters["category"],
        severity=filters["severity"],
        status=filters["status"],
    )
    lookups = report_threat_lookups(filters["start_date"], filters["end_date"])
    has_alert_filter = any(
        filters[key] for key in ("category", "severity", "status")
    )
    if has_alert_filter:
        matching_ips = {alert["source_ip"] for alert in alerts if alert["source_ip"]}
        lookups = [
            finding for finding in lookups if finding["ip_address"] in matching_ips
        ]

    intelligence_findings = []
    seen_ips = set()
    for finding in lookups:
        if finding["ip_address"] not in seen_ips:
            intelligence_findings.append(finding)
            seen_ips.add(finding["ip_address"])
    for alert in alerts:
        intelligence = alert.get("threat_intelligence")
        if (
            alert.get("source_ip")
            and alert["source_ip"] not in seen_ips
            and isinstance(intelligence, dict)
            and intelligence.get("mode") == "live"
            and intelligence.get("outcome") == "success"
        ):
            intelligence_findings.append(
                {
                    "ip_address": alert["source_ip"],
                    "created_at": alert["detected_at"],
                    "source": intelligence.get("source", "Threat intelligence"),
                    "result": intelligence,
                }
            )
            seen_ips.add(alert["source_ip"])

    has_filters = any(filters.values())
    if not analyses and not alert_count and not intelligence_findings:
        if not has_filters:
            return _demo_report_data(
                datetime.now(timezone.utc).isoformat(), filters
            )
        raise ValueError("No stored analysis or live findings match these filters.")

    total_traffic = sum(int(item.get("total", 0) or 0) for item in analyses)
    normal_traffic = sum(int(item.get("normal", 0) or 0) for item in analyses)
    malicious_traffic = sum(int(item.get("malicious", 0) or 0) for item in analyses)
    severity_distribution = alert_statistics["severity_distribution"]
    category_distribution = alert_statistics["attack_distribution"]
    category_total = sum(item["count"] for item in category_distribution)
    for item in category_distribution:
        item["percentage"] = (
            round(item["count"] * 100 / category_total, 1)
            if category_total
            else 0
        )

    report_alerts = alerts[:500]
    return {
        "report_type": "Filtered Security Report" if has_filters else "Security Analysis Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "is_demo": False,
        "filters": filters,
        "scope_description": _report_scope(filters),
        "summary": {
            "analysis_count": len(analyses),
            "total_traffic": total_traffic,
            "normal_traffic": normal_traffic,
            "malicious_traffic": malicious_traffic,
            "alert_count": alert_count,
            "high_risk_count": next(
                item["count"]
                for item in severity_distribution
                if item["label"] == "High"
            ),
            "alerts_truncated": alert_count > len(report_alerts),
        },
        "analysis_files": sorted(
            {str(item.get("filename", "Traffic CSV")) for item in analyses}
        ),
        "attack_distribution": category_distribution,
        "severity_distribution": severity_distribution,
        "alerts": report_alerts,
        "alert_count": alert_count,
        "intelligence_findings": intelligence_findings,
        "model_metrics": _read_model_metrics(),
    }


def _render_upload(error=None, preview=None, filename=None, size_bytes=None):
    return render_template(
        "upload.html",
        error=error,
        preview=preview,
        filename=filename,
        size_bytes=size_bytes,
    )


@main.get("/")
def index():
    dashboard = latest_analysis()
    alert_stats = None
    if dashboard is not None:
        alert_stats = dashboard_alert_summary(dashboard["run_id"])
        dashboard["high_risk"] = alert_stats["high_risk"]
        dashboard["malicious"] = alert_stats["total"]
        dashboard["alerts"] = [
            {
                "title": alert["threat_name"],
                "risk": alert["severity"],
                "risk_score": alert["risk_score"],
                "source_ip": alert["source_ip"],
                "status": alert["status"],
                "alert_id": alert["alert_id"],
            }
            for alert in alert_stats["recent_alerts"]
        ]
        if alert_stats["total"]:
            dashboard["severity_distribution"] = [
                {
                    **item,
                    "percentage": round(item["count"] * 100 / alert_stats["total"], 1),
                }
                for item in alert_stats["severity_distribution"]
            ]
        else:
            dashboard["severity_distribution"] = [
                {**item, "percentage": 0}
                for item in alert_stats["severity_distribution"]
            ]
    return render_template(
        "index.html",
        dashboard=dashboard,
        is_real_analysis=dashboard is not None,
        alert_stats=alert_stats,
    )


@main.get("/health")
def health():
    return {"status": "ok", "application": "AI-Augmented Cybersecurity"}


@main.route("/demo", methods=["GET", "POST"])
def demo_mode():
    error = None
    result_view = None
    if request.method == "POST":
        try:
            results, prediction_info, metrics = run_demo(
                current_app.config["DEMO_TRAINING_PATH"],
                current_app.config["DEMO_TRAFFIC_PATH"],
            )
        except (
            AttributeError,
            EOFError,
            ImportError,
            KeyError,
            OSError,
            TypeError,
            ValueError,
        ) as demo_error:
            logger.exception("Could not run the bundled demo")
            error = f"The simulated demo could not be completed: {demo_error}"
        else:
            generated_at = datetime.now(timezone.utc).isoformat()
            demo_run_id = f"demo-{uuid.uuid4().hex}"
            alerts = _build_detection_alerts(
                results,
                demo_run_id,
                generated_at,
                use_live_intelligence=False,
            )
            pdf_data = _build_demo_pdf_data(
                results,
                alerts,
                metrics,
                generated_at,
            )
            report_id = uuid.uuid4().hex
            filename = f"security-report-{report_id}.pdf"
            report_path = Path(current_app.config["REPORTS_DIR"]) / filename
            report_record = {
                "report_id": report_id,
                "generated_at": generated_at,
                "report_type": pdf_data["report_type"],
                "is_demo": True,
                "filename": filename,
                "filters": pdf_data["filters"],
                "summary": {
                    **pdf_data["summary"],
                    "attack_distribution": pdf_data["attack_distribution"],
                    "severity_distribution": pdf_data["severity_distribution"],
                    "analysis_files": pdf_data["analysis_files"],
                    "scope_description": pdf_data["scope_description"],
                },
            }
            malicious_count = int(results["Is Malicious"].sum())
            severity_counts = Counter(alert["severity"] for alert in alerts)
            result_view = {
                "run_id": demo_run_id,
                "filename": "data/demo/demo_traffic.csv",
                "total": len(results),
                "normal": len(results) - malicious_count,
                "malicious": malicious_count,
                "alert_count": len(alerts),
                "high_risk": severity_counts.get("High", 0),
                "attack_distribution": pdf_data["attack_distribution"],
                "columns": results.columns.tolist(),
                "rows": _table_preview(results, limit=100),
                "alerts": alerts,
                "intelligence": simulated_intelligence_result(),
                "metrics": metrics,
                "report_url": None,
                "download_url": None,
                "prediction_classes": prediction_info["classes"],
            }
            try:
                generate_security_pdf(report_path, pdf_data)
                save_report_record(report_record)
            except (OSError, sqlite3.Error, ValueError) as report_error:
                report_path.unlink(missing_ok=True)
                logger.exception("Could not save the demo PDF report")
                error = (
                    "Demo predictions completed, but the sample PDF could not "
                    f"be saved: {report_error}"
                )
            else:
                result_view["report_url"] = url_for(
                    "main.report_details", report_id=report_id
                )
                result_view["download_url"] = url_for(
                    "main.download_report", report_id=report_id
                )

    return render_template("demo.html", result=result_view, error=error)


@main.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "GET":
        return _render_upload()

    uploaded_file = request.files.get("file")
    if uploaded_file is None:
        return _render_upload(error="Choose a CSV file to upload."), 400
    try:
        frame, size_bytes = parse_uploaded_csv(
            uploaded_file,
            max_bytes=current_app.config["MAX_UPLOAD_SIZE"],
            max_rows=current_app.config["MAX_UPLOAD_ROWS"],
            max_columns=current_app.config["MAX_UPLOAD_COLUMNS"],
        )
    except DatasetValidationError as error:
        return _render_upload(error=str(error)), 400

    preview = {
        "columns": frame.columns.tolist(),
        "rows": _table_preview(frame, limit=10),
        "row_count": len(frame),
        "column_count": len(frame.columns),
    }
    return _render_upload(
        preview=preview,
        filename=uploaded_file.filename,
        size_bytes=size_bytes,
    )


@main.route("/detect", methods=["GET", "POST"])
def detect():
    model_path = Path(current_app.config["MODEL_PATH"])
    metrics = _read_model_metrics()
    error = None
    result_view = None

    if request.method == "POST":
        uploaded_file = request.files.get("file")
        if uploaded_file is None:
            error = "Choose a CSV file to analyze."
        elif not model_path.is_file():
            error = (
                "No trained model is available yet. Train it with the command "
                "shown below, then upload a traffic CSV."
            )
        else:
            try:
                frame, _ = parse_uploaded_csv(
                    uploaded_file,
                    max_bytes=current_app.config["MAX_UPLOAD_SIZE"],
                    max_rows=current_app.config["MAX_UPLOAD_ROWS"],
                    max_columns=current_app.config["MAX_UPLOAD_COLUMNS"],
                )
                artifact = joblib.load(model_path)
                results, prediction_info = predict_frame(frame, artifact)
            except DatasetValidationError as validation_error:
                error = str(validation_error)
            except (
                AttributeError,
                EOFError,
                ImportError,
                KeyError,
                OSError,
                TypeError,
                ValueError,
            ) as model_error:
                logger.exception("Could not run traffic classification")
                error = f"Analysis could not be completed: {model_error}"
            else:
                labels = prediction_info["labels"]
                malicious_labels = [
                    label for label in labels if not is_normal_label(label)
                ]
                run_id = uuid.uuid4().hex
                created_at = datetime.now(timezone.utc).isoformat()
                alerts = _build_detection_alerts(results, run_id, created_at)
                severity_counts = Counter(alert["severity"] for alert in alerts)
                summary = {
                    "run_id": run_id,
                    "created_at": created_at,
                    "filename": uploaded_file.filename or "uploaded.csv",
                    "total": len(results),
                    "normal": len(results) - len(malicious_labels),
                    "malicious": len(malicious_labels),
                    "high_risk": severity_counts["High"],
                    "alert_count": len(alerts),
                    "attack_distribution": _attack_distribution(malicious_labels),
                    "alerts": [
                        {
                            "title": alert["threat_name"],
                            "risk": alert["severity"],
                            "risk_score": alert["risk_score"],
                            "source_ip": alert["source_ip"],
                            "status": "new",
                        }
                        for alert in alerts[:5]
                    ],
                    "severity_distribution": [
                        {
                            "label": level,
                            "count": severity_counts.get(level, 0),
                        }
                        for level in ("High", "Medium", "Low")
                    ],
                }
                results_path = Path(current_app.config["RESULTS_DIR"]) / f"{run_id}.csv"
                try:
                    _write_results_csv(results, results_path)
                    expired_runs = save_analysis(
                        run_id, created_at, summary, alerts=alerts
                    )
                except (OSError, sqlite3.Error) as storage_error:
                    results_path.unlink(missing_ok=True)
                    logger.exception("Could not save traffic analysis results")
                    error = f"Analysis ran but results could not be saved: {storage_error}"
                else:
                    for expired_run in expired_runs:
                        expired_path = (
                            Path(current_app.config["RESULTS_DIR"])
                            / f"{expired_run}.csv"
                        )
                        expired_path.unlink(missing_ok=True)
                    result_view = {
                        "summary": summary,
                        "columns": results.columns.tolist(),
                        "rows": _table_preview(results, limit=100),
                        "truncated": len(results) > 100,
                        "download_url": url_for(
                            "main.download_results", run_id=run_id
                        ),
                    }

    return render_template(
        "detect.html",
        error=error,
        metrics=metrics,
        model_available=model_path.is_file(),
        result=result_view,
    )


@main.get("/detections/<run_id>/download")
def download_results(run_id: str):
    try:
        canonical_id = uuid.UUID(hex=run_id).hex
    except ValueError:
        return render_template("error.html", message="Analysis result not found."), 404

    analysis = get_analysis(canonical_id)
    if analysis is None:
        return render_template("error.html", message="Analysis result not found."), 404

    results_path = Path(current_app.config["RESULTS_DIR"]) / f"{canonical_id}.csv"
    if not results_path.is_file():
        return render_template(
            "error.html", message="The saved CSV results are no longer available."
        ), 404
    return send_file(
        results_path,
        as_attachment=True,
        download_name=f"traffic-analysis-{canonical_id[:8]}.csv",
        mimetype="text/csv",
    )


@main.route("/intelligence", methods=["GET", "POST"])
def intelligence():
    api_key = current_app.config["ABUSEIPDB_API_KEY"]
    mode = "live" if api_key else "demo"
    searched_ip = ""
    error = None
    result = None

    if request.method == "POST":
        searched_ip = request.form.get("ip_address", "").strip()
        try:
            ip_address = validate_public_ip(searched_ip)
        except ThreatIntelligenceError as validation_error:
            error = validation_error.message
        else:
            if api_key:
                try:
                    result = lookup_abuseipdb(ip_address, api_key)
                except ThreatIntelligenceError as lookup_error:
                    error = lookup_error.message
                    result = {
                        "ip_address": ip_address,
                        "score": None,
                        "country": None,
                        "isp": None,
                        "total_reports": None,
                        "last_reported": None,
                        "categories": [],
                        "source": "AbuseIPDB",
                        "risk_label": "Not assessed",
                        "risk_key": "demo",
                        "recommended_action": (
                            "No reputation result was returned. Resolve the API "
                            "error before making a security decision."
                        ),
                        "mode": "live",
                        "outcome": lookup_error.outcome,
                    }
            else:
                result = demo_result(ip_address)

            try:
                save_threat_lookup(
                    ip_address=ip_address,
                    created_at=datetime.now(timezone.utc).isoformat(),
                    source=result["source"],
                    mode=result["mode"],
                    outcome=result["outcome"],
                    result=result,
                )
            except sqlite3.Error:
                logger.exception("Could not save threat intelligence lookup history")
                history_error = "The lookup could not be saved to local history."
                error = f"{error} {history_error}" if error else history_error
            if (
                result["mode"] == "live"
                and result["outcome"] == "success"
                and result.get("risk_key") in {"high", "suspicious"}
            ):
                assessment = assess_risk(
                    attack_category="AbuseIPDB Reports",
                    model_prediction="Not run",
                    model_confidence=0,
                    source_ip=ip_address,
                    threat_intelligence=result,
                )
                alert = {
                    "alert_id": uuid.uuid4().hex,
                    "threat_name": f"{result['risk_label']} IP reputation",
                    "attack_category": "Threat Intelligence",
                    "source_ip": ip_address,
                    "risk_score": assessment["risk_score"],
                    "severity": assessment["severity"],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "detection_reason": assessment["detection_reason"],
                    "risk_components": assessment["score_components"],
                    "limited_information": assessment["limited_information"],
                    "threat_intelligence": result,
                    "recommended_action": assessment["recommended_action"],
                }
                try:
                    save_security_alert(alert)
                except sqlite3.Error:
                    logger.exception("Could not save threat intelligence security alert")
                    error = (
                        f"{error} The alert could not be saved."
                        if error
                        else "The reputation result was returned, but its alert "
                        "could not be saved."
                    )

    return render_template(
        "intelligence.html",
        api_mode=mode,
        searched_ip=searched_ip,
        result=result,
        error=error,
        history=recent_threat_lookups(20),
    )


@main.get("/alerts")
def alerts():
    search = request.args.get("q", "").strip()[:100]
    severity = request.args.get("severity", "")
    if severity not in {"Low", "Medium", "High"}:
        severity = ""
    status = request.args.get("status", "")
    if status not in {"new", "reviewed", "resolved"}:
        status = ""
    sort_order = request.args.get("sort", "desc")
    if sort_order not in {"asc", "desc"}:
        sort_order = "desc"
    alert_rows, total = query_security_alerts(
        search=search,
        severity=severity,
        status=status,
        sort_order=sort_order,
    )
    return render_template(
        "alerts.html",
        alerts=alert_rows,
        total=total,
        filters={
            "q": search,
            "severity": severity,
            "status": status,
            "sort": sort_order,
        },
    )


@main.get("/alerts/<alert_id>")
def alert_detail(alert_id: str):
    alert = get_security_alert(alert_id)
    if alert is None:
        return render_template("error.html", message="Security alert not found."), 404
    return render_template("alert_detail.html", alert=alert)


@main.post("/alerts/<alert_id>/status")
def update_alert_status(alert_id: str):
    status = request.form.get("status", "")
    if status not in {"reviewed", "resolved"}:
        return render_template(
            "error.html", message="Choose a valid alert status."
        ), 400
    if not update_security_alert_status(
        alert_id, status, datetime.now(timezone.utc).isoformat()
    ):
        return render_template("error.html", message="Security alert not found."), 404
    return redirect(url_for("main.alert_detail", alert_id=alert_id))


def _render_reports(filters=None, error=None, status_code=200):
    return (
        render_template(
            "reports.html",
            reports=recent_report_records(50),
            categories=report_category_options(),
            filters=filters
            or {
                "start_date": "",
                "end_date": "",
                "category": "",
                "severity": "",
                "status": "",
            },
            error=error,
        ),
        status_code,
    )


@main.get("/reports")
def reports():
    try:
        filters = _parse_report_filters(request.args)
    except ValueError as error:
        return _render_reports(error=str(error))
    return _render_reports(filters=filters)


@main.post("/reports/generate")
def generate_report():
    try:
        filters = _parse_report_filters(request.form)
        report_data = _build_report_data(filters)
    except ValueError as error:
        return _render_reports(
            filters={
                key: (request.form.get(key, "") or "").strip()
                for key in ("start_date", "end_date", "category", "severity", "status")
            },
            error=str(error),
            status_code=400,
        )

    report_id = uuid.uuid4().hex
    filename = f"security-report-{report_id}.pdf"
    report_path = Path(current_app.config["REPORTS_DIR"]) / filename
    report_data["report_id"] = report_id
    report_data["filename"] = filename
    report_metadata = {
        "report_id": report_id,
        "generated_at": report_data["generated_at"],
        "report_type": report_data["report_type"],
        "is_demo": report_data["is_demo"],
        "filename": filename,
        "filters": filters,
        "summary": {
            **report_data["summary"],
            "attack_distribution": report_data["attack_distribution"],
            "severity_distribution": report_data["severity_distribution"],
            "analysis_files": report_data["analysis_files"],
            "scope_description": report_data["scope_description"],
        },
    }
    try:
        generate_security_pdf(report_path, report_data)
        save_report_record(report_metadata)
    except (OSError, sqlite3.Error, ValueError) as report_error:
        report_path.unlink(missing_ok=True)
        logger.exception("Could not generate or save security report")
        return _render_reports(
            filters=filters,
            error=f"The PDF report could not be saved: {report_error}",
            status_code=500,
        )
    return redirect(url_for("main.report_details", report_id=report_id))


@main.get("/reports/<report_id>")
def report_details(report_id: str):
    try:
        canonical_id = uuid.UUID(hex=report_id).hex
    except ValueError:
        return render_template("error.html", message="Security report not found."), 404
    report = get_report_record(canonical_id)
    if report is None:
        return render_template("error.html", message="Security report not found."), 404
    return render_template("report_detail.html", report=report)


@main.get("/reports/<report_id>/download")
def download_report(report_id: str):
    try:
        canonical_id = uuid.UUID(hex=report_id).hex
    except ValueError:
        return render_template("error.html", message="Security report not found."), 404
    report = get_report_record(canonical_id)
    if report is None or report["filename"] != f"security-report-{canonical_id}.pdf":
        return render_template("error.html", message="Security report not found."), 404
    report_path = Path(current_app.config["REPORTS_DIR"]) / report["filename"]
    if not report_path.is_file():
        return render_template(
            "error.html", message="The saved PDF file is no longer available."
        ), 404
    return send_file(
        report_path,
        as_attachment=True,
        download_name=report["filename"],
        mimetype="application/pdf",
    )
