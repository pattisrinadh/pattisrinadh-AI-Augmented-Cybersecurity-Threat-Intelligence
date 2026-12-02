import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import pandas as pd
import requests

from app import create_app
from app.ml_pipeline import predict_frame, train_model
from app.preprocessing import build_preprocessor, clean_frame, load_training_csv
from app.risk_assessment import assess_risk
from app.threat_intelligence import (
    ThreatIntelligenceError,
    lookup_abuseipdb,
    validate_public_ip,
)


def labeled_traffic_frame():
    rows = []
    for index in range(80):
        malicious = index % 2 == 1
        rows.append(
            {
                "Flow ID": f"flow-{index}",
                "Source IP": f"192.0.2.{index % 250 + 1}",
                "duration": float(index % 7) if malicious else float(index % 3),
                "protocol": "TCP" if malicious else "UDP",
                "optional_note": None if index % 4 == 0 else "seen",
                "Label": "DDoS" if malicious else "BENIGN",
            }
        )
    return pd.DataFrame(rows)


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        temp_path = Path(self.temporary_directory.name)
        self.model_path = temp_path / "models" / "traffic_model.joblib"
        self.metrics_path = temp_path / "models" / "metrics.json"
        self.results_path = temp_path / "results"
        self.reports_path = temp_path / "reports"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key",
                "DATABASE": str(temp_path / "test.sqlite3"),
                "MODEL_PATH": str(self.model_path),
                "METRICS_PATH": str(self.metrics_path),
                "RESULTS_DIR": str(self.results_path),
                "REPORTS_DIR": str(self.reports_path),
                "MAX_UPLOAD_SIZE": 1024,
                "MAX_CONTENT_LENGTH": 4096,
                "MAX_UPLOAD_ROWS": 100,
                "MAX_UPLOAD_COLUMNS": 20,
                "ABUSEIPDB_API_KEY": "",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_homepage_and_health_endpoint(self):
        homepage = self.client.get("/")
        health = self.client.get("/health")
        demo_page = self.client.get("/demo")

        self.assertEqual(homepage.status_code, 200)
        self.assertIn(b"AI-Augmented Cybersecurity", homepage.data)
        self.assertIn(b"SAMPLE DATA", homepage.data)
        self.assertIn(b"Dashboard overview", homepage.data)
        self.assertIn(b"Generate PDF report", homepage.data)
        self.assertIn(b"Run simulated demo", homepage.data)
        self.assertEqual(demo_page.status_code, 200)
        self.assertIn(b"SIMULATED DATA ONLY", demo_page.data)
        self.assertIn(b"No PDF reports have been generated yet", self.client.get("/reports").data)
        self.assertEqual(health.status_code, 200)
        self.assertEqual(
            health.get_json(),
            {"status": "ok", "application": "AI-Augmented Cybersecurity"},
        )

    def test_simulated_demo_generates_predictions_and_pdf_without_live_records(self):
        from app.database import get_db, get_report_record

        with self.app.app_context():
            connection = get_db()
            initial_counts = {
                table: connection.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]
                for table in (
                    "analysis_runs",
                    "security_alerts",
                    "threat_lookups",
                    "security_reports",
                )
            }

        with patch("app.routes.lookup_abuseipdb") as live_lookup:
            response = self.client.post("/demo")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"NOT REAL TRAFFIC", response.data)
        self.assertIn(b"Example threat intelligence", response.data)
        self.assertIn(b"not AbuseIPDB", response.data)
        self.assertIn(b"Port Scan", response.data)
        self.assertIn(b"Brute Force", response.data)
        self.assertIn(b"Download sample PDF", response.data)
        live_lookup.assert_not_called()
        self.assertFalse(self.model_path.exists())
        self.assertFalse(self.metrics_path.exists())

        with self.app.app_context():
            connection = get_db()
            counts = {
                table: connection.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]
                for table in initial_counts
            }
            self.assertEqual(counts["analysis_runs"], initial_counts["analysis_runs"])
            self.assertEqual(counts["security_alerts"], initial_counts["security_alerts"])
            self.assertEqual(counts["threat_lookups"], initial_counts["threat_lookups"])
            self.assertEqual(
                counts["security_reports"], initial_counts["security_reports"] + 1
            )
            report_id = connection.execute(
                "SELECT report_id FROM security_reports ORDER BY generated_at DESC LIMIT 1"
            ).fetchone()["report_id"]
            report = get_report_record(report_id)

        self.assertTrue(report["is_demo"])
        self.assertEqual(report["summary"]["total_traffic"], 8)
        self.assertGreater(report["summary"]["normal_traffic"], 0)
        self.assertGreater(report["summary"]["malicious_traffic"], 0)
        details = self.client.get(f"/reports/{report_id}")
        self.assertEqual(details.status_code, 200)
        self.assertIn(b"simulated", details.data.lower())
        download = self.client.get(f"/reports/{report_id}/download")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.mimetype, "application/pdf")
        self.assertTrue(download.data.startswith(b"%PDF-"))
        download.close()

    def test_csv_upload_shows_filename_dimensions_and_preview(self):
        response = self.client.post(
            "/upload",
            data={
                "file": (
                    io.BytesIO(b"duration,protocol\n1.5,TCP\n2.5,UDP\n"),
                    "traffic.csv",
                )
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"traffic.csv", response.data)
        self.assertIn(b"2</strong> rows", response.data)
        self.assertIn(b"duration", response.data)
        self.assertIn(b"TCP", response.data)

    def test_upload_rejects_non_csv_and_malformed_files(self):
        wrong_extension = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(b"a,b\n1,2\n"), "traffic.txt")},
            content_type="multipart/form-data",
        )
        malformed = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(b""), "empty.csv")},
            content_type="multipart/form-data",
        )

        self.assertEqual(wrong_extension.status_code, 400)
        self.assertIn(b"Only files with a .csv extension", wrong_extension.data)
        self.assertEqual(malformed.status_code, 400)
        self.assertIn(b"CSV is empty", malformed.data)

    def test_upload_rejects_oversized_csv(self):
        response = self.client.post(
            "/upload",
            data={
                "file": (
                    io.BytesIO(b"value\n" + b"x" * 1100),
                    "large.csv",
                )
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Maximum upload size", response.data)

    def test_request_body_limit_returns_a_clear_413_page(self):
        response = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(b"value\n" + b"x" * 5000), "large.csv")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 413)
        self.assertIn(b"request is too large", response.data)

    def test_ip_validation_accepts_public_ip_and_rejects_private_or_invalid(self):
        self.assertEqual(validate_public_ip(" 8.8.8.8 "), "8.8.8.8")
        self.assertEqual(validate_public_ip("2001:4860:4860::8888"), "2001:4860:4860::8888")
        for value in ("not-an-ip", "127.0.0.1", "192.168.1.1"):
            with self.subTest(value=value), self.assertRaises(ThreatIntelligenceError):
                validate_public_ip(value)

    def test_demo_lookup_is_explicit_and_saved_to_search_history(self):
        response = self.client.post(
            "/intelligence",
            data={"ip_address": "8.8.8.8"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"DEMO MODE", response.data)
        self.assertIn(b"Demo only", response.data)
        self.assertIn(b"Not available in demo mode", response.data)
        self.assertNotIn(b"Abuse confidence</p><p class=\"metric-value\">0", response.data)
        self.assertIn(b"8.8.8.8", response.data)
        alert_page = self.client.get("/alerts")
        self.assertIn(b"No alerts match these filters", alert_page.data)

    def test_invalid_ip_is_rejected_without_calling_api_or_saving_history(self):
        with patch("app.threat_intelligence.requests.get") as api_request:
            response = self.client.post(
                "/intelligence",
                data={"ip_address": "127.0.0.1"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Only globally routable public IP", response.data)
        api_request.assert_not_called()
        self.assertIn(b"No IP lookups yet", response.data)

    def test_live_abuseipdb_response_is_normalized_and_uses_server_key(self):
        payload = {
            "data": {
                "ipAddress": "8.8.8.8",
                "abuseConfidenceScore": 82,
                "countryName": "United States",
                "isp": "Example ISP",
                "totalReports": 7,
                "lastReportedAt": "2026-11-30T12:00:00+00:00",
                "reports": [{"categories": [18, 22]}],
            }
        }
        api_response = Mock(status_code=200)
        api_response.json.return_value = payload
        self.app.config["ABUSEIPDB_API_KEY"] = "test-api-key"

        with patch(
            "app.threat_intelligence.requests.get", return_value=api_response
        ) as api_request:
            response = self.client.post(
                "/intelligence",
                data={"ip_address": "8.8.8.8"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"High Risk", response.data)
        self.assertIn(b"82", response.data)
        self.assertIn(b"United States", response.data)
        self.assertIn(b"7", response.data)
        self.assertIn(b"2026-11-30T12:00:00", response.data)
        self.assertIn(b"Brute-Force", response.data)
        self.assertNotIn(b"test-api-key", response.data)
        self.assertEqual(api_request.call_args.kwargs["headers"]["Key"], "test-api-key")
        self.assertEqual(
            api_request.call_args.kwargs["params"]["ipAddress"],
            "8.8.8.8",
        )
        alert_page = self.client.get("/alerts")
        self.assertIn(b"High Risk IP reputation", alert_page.data)
        self.assertIn(b"8.8.8.8", alert_page.data)
        self.assertIn(b"Medium", alert_page.data)

    def test_rate_limit_and_network_failures_are_reported(self):
        limited_response = Mock(status_code=429)
        with patch(
            "app.threat_intelligence.requests.get", return_value=limited_response
        ):
            with self.assertRaises(ThreatIntelligenceError) as limited:
                lookup_abuseipdb("8.8.8.8", "test-api-key")
        self.assertEqual(limited.exception.outcome, "rate_limited")

        with patch(
            "app.threat_intelligence.requests.get",
            side_effect=requests.Timeout,
        ):
            with self.assertRaises(ThreatIntelligenceError) as network:
                lookup_abuseipdb("8.8.8.8", "test-api-key")
        self.assertEqual(network.exception.outcome, "network_error")

        rejected_response = Mock(status_code=401)
        with patch(
            "app.threat_intelligence.requests.get",
            return_value=rejected_response,
        ):
            with self.assertRaises(ThreatIntelligenceError) as rejected:
                lookup_abuseipdb("8.8.8.8", "invalid-test-key")
        self.assertEqual(rejected.exception.outcome, "credentials_error")

    def test_preprocessing_handles_missing_and_infinite_values(self):
        frame = pd.DataFrame(
            {
                "number": [1.0, float("inf"), None],
                "category": ["tcp", None, "udp"],
            }
        )
        cleaned = clean_frame(frame)
        transformer = build_preprocessor(cleaned)
        transformed = transformer.fit_transform(cleaned)

        self.assertTrue(cleaned["number"].isna().sum() >= 2)
        self.assertEqual(transformed.shape[0], 3)
        self.assertGreater(transformed.shape[1], 0)

    def test_risk_score_is_explainable_and_combines_multiple_signals(self):
        benign = assess_risk(
            attack_category="BENIGN",
            model_prediction="BENIGN",
            model_confidence=0.99,
        )
        self.assertEqual(benign["risk_score"], 0)
        self.assertEqual(benign["severity"], "Low")
        self.assertTrue(benign["limited_information"])

        repeated_attack = assess_risk(
            attack_category="DDoS",
            model_prediction="DDoS",
            model_confidence=0.8,
            suspicious_event_count=4,
        )
        self.assertEqual(repeated_attack["risk_score"], 72)
        self.assertEqual(repeated_attack["severity"], "High")
        self.assertEqual(
            repeated_attack["score_components"]["repeated_suspicious_events"],
            9,
        )
        self.assertTrue(repeated_attack["limited_information"])

        enriched_attack = assess_risk(
            attack_category="DDoS",
            model_prediction="DDoS",
            model_confidence=0.8,
            suspicious_event_count=4,
            threat_intelligence={
                "mode": "live",
                "outcome": "success",
                "score": 80,
                "total_reports": 7,
            },
        )
        self.assertEqual(enriched_attack["risk_score"], 100)
        self.assertEqual(enriched_attack["severity"], "High")
        self.assertFalse(enriched_attack["limited_information"])

    def test_chunked_training_loader_keeps_a_stratified_bounded_sample(self):
        csv_path = Path(self.temporary_directory.name) / "labeled.csv"
        labeled_traffic_frame().to_csv(csv_path, index=False)

        sampled, label_column = load_training_csv(
            csv_path,
            label_column="Label",
            max_rows=20,
            chunk_size=13,
        )

        self.assertEqual(label_column, "Label")
        self.assertLessEqual(len(sampled), 20)
        self.assertEqual(sampled["Label"].value_counts().to_dict(), {"BENIGN": 10, "DDoS": 10})

    def test_training_saves_pipeline_and_real_held_out_metrics(self):
        frame = labeled_traffic_frame()
        frame = pd.concat([frame, frame.iloc[[0]]], ignore_index=True)
        metrics = train_model(
            frame,
            label_column="Label",
            model_path=self.model_path,
            metrics_path=self.metrics_path,
        )

        self.assertTrue(self.model_path.is_file())
        self.assertTrue(self.metrics_path.is_file())
        self.assertEqual(metrics["dataset_rows"], 80)
        self.assertGreater(metrics["train_rows"], 0)
        self.assertGreater(metrics["test_rows"], 0)
        for key in ("accuracy", "precision_macro", "recall_macro", "f1_macro"):
            self.assertGreaterEqual(metrics[key], 0.0)
            self.assertLessEqual(metrics[key], 1.0)
        saved = json.loads(self.metrics_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["test_rows"], metrics["test_rows"])

    def test_prediction_and_dashboard_use_real_analysis(self):
        training_frame = labeled_traffic_frame()
        train_model(
            training_frame,
            label_column="Label",
            model_path=self.model_path,
            metrics_path=self.metrics_path,
        )
        traffic = training_frame.drop(columns=["Label"]).head(8)
        csv_content = traffic.to_csv(index=False).encode("utf-8")

        with self.app.app_context():
            import joblib

            artifact = joblib.load(self.model_path)
            prediction_frame, _ = predict_frame(traffic, artifact)
        self.assertIn("Predicted Category", prediction_frame.columns)
        self.assertIn("Risk Level", prediction_frame.columns)
        self.assertNotIn("Label", artifact["feature_columns"])
        self.assertNotIn("Source IP", artifact["feature_columns"])
        self.assertNotIn("Flow ID", artifact["feature_columns"])

        response = self.client.post(
            "/detect",
            data={"file": (io.BytesIO(csv_content), "traffic.csv")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Analysis results", response.data)
        self.assertIn(b"REAL MODEL PREDICTIONS", response.data)
        self.assertIn(b"Download results CSV", response.data)
        self.assertIn(b"Risk Score", response.data)
        self.assertIn(b"High-risk alerts", response.data)
        homepage = self.client.get("/")
        self.assertIn(b"REAL ANALYSIS", homepage.data)
        self.assertNotIn(b"SAMPLE DATA", homepage.data)
        self.assertIn(b"Risk severity", homepage.data)

        with self.app.app_context():
            from app.database import latest_analysis, query_security_alerts

            analysis = latest_analysis()
            alerts, total = query_security_alerts(search="192.0.2.2")
        self.assertGreater(total, 0)
        self.assertEqual(alerts[0]["analysis_run_id"], analysis["run_id"])
        self.assertEqual(alerts[0]["severity"], "Medium")
        self.assertTrue(alerts[0]["limited_information"])
        self.assertIn(b"192.0.2.2", self.client.get("/alerts?q=192.0.2.2").data)

        alert_id = alerts[0]["alert_id"]
        detail = self.client.get(f"/alerts/{alert_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Risk score components", detail.data)
        reviewed = self.client.post(
            f"/alerts/{alert_id}/status", data={"status": "reviewed"}
        )
        self.assertEqual(reviewed.status_code, 302)
        resolved = self.client.post(
            f"/alerts/{alert_id}/status", data={"status": "resolved"}
        )
        self.assertEqual(resolved.status_code, 302)
        filtered = self.client.get("/alerts?status=resolved&severity=Medium")
        self.assertIn(b"Resolved", filtered.data)
        self.assertEqual(
            self.client.post(
                f"/alerts/{alert_id}/status", data={"status": "invalid"}
            ).status_code,
            400,
        )

    def test_results_csv_download_and_missing_model_message(self):
        unavailable = self.client.post(
            "/detect",
            data={"file": (io.BytesIO(b"number\n1\n"), "traffic.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(unavailable.status_code, 200)
        self.assertIn(b"No trained model is available", unavailable.data)
        self.assertIn(b"No trained model or measured metrics", self.client.get("/detect").data)

        train_model(
            labeled_traffic_frame(),
            label_column="Label",
            model_path=self.model_path,
            metrics_path=self.metrics_path,
        )
        response = self.client.post(
            "/detect",
            data={
                "file": (
                    io.BytesIO(labeled_traffic_frame().drop(columns=["Label"]).head(6).to_csv(index=False).encode()),
                    "traffic.csv",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            from app.database import latest_analysis

            analysis = latest_analysis()
        download = self.client.get(f"/detections/{analysis['run_id']}/download")
        self.assertEqual(download.status_code, 200)
        self.assertIn(b"Predicted Category", download.data)
        download.close()

    def test_empty_project_generates_explicit_demo_pdf_report(self):
        response = self.client.post("/reports/generate")

        self.assertEqual(response.status_code, 302)
        detail = self.client.get(response.headers["Location"])
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"DEMO / SAMPLE REPORT", detail.data)
        self.assertIn(b"not real traffic analysis", detail.data)

        report_id = response.headers["Location"].rsplit("/", 1)[-1]
        download = self.client.get(f"/reports/{report_id}/download")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.mimetype, "application/pdf")
        self.assertTrue(download.data.startswith(b"%PDF-"))
        self.assertTrue((self.reports_path / f"security-report-{report_id}.pdf").is_file())
        download.close()
        history = self.client.get("/reports")
        self.assertIn(b"Demo / Sample Security Report", history.data)
        self.assertIn(b"Download PDF", history.data)

    def test_filtered_report_uses_saved_analysis_and_rejects_empty_date_scope(self):
        train_model(
            labeled_traffic_frame(),
            label_column="Label",
            model_path=self.model_path,
            metrics_path=self.metrics_path,
        )
        traffic = labeled_traffic_frame().drop(columns=["Label"]).head(8)
        detection = self.client.post(
            "/detect",
            data={
                "file": (
                    io.BytesIO(traffic.to_csv(index=False).encode("utf-8")),
                    "traffic.csv",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(detection.status_code, 200)
        today = datetime.now(timezone.utc).date().isoformat()

        response = self.client.post(
            "/reports/generate",
            data={
                "start_date": today,
                "end_date": today,
                "category": "DDoS",
                "severity": "Medium",
                "status": "new",
            },
        )
        self.assertEqual(response.status_code, 302)
        report_id = response.headers["Location"].rsplit("/", 1)[-1]
        details = self.client.get(response.headers["Location"])
        self.assertEqual(details.status_code, 200)
        self.assertIn(b"Filtered Security Report", details.data)
        self.assertIn(b"Category", details.data)
        self.assertNotIn(b"DEMO / SAMPLE REPORT", details.data)

        with self.app.app_context():
            from app.database import get_report_record

            report = get_report_record(report_id)
        self.assertFalse(report["is_demo"])
        self.assertEqual(report["filters"]["category"], "DDoS")
        self.assertGreater(report["summary"]["analysis_count"], 0)
        self.assertGreater(report["summary"]["alert_count"], 0)

        pdf = self.client.get(f"/reports/{report_id}/download")
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.data.startswith(b"%PDF-"))
        pdf.close()
        no_match = self.client.post(
            "/reports/generate",
            data={"start_date": "2010-01-01", "end_date": "2010-01-02"},
        )
        self.assertEqual(no_match.status_code, 400)
        self.assertIn(b"No stored analysis or live findings match", no_match.data)


if __name__ == "__main__":
    unittest.main()
