from __future__ import annotations

import ipaddress
from typing import Any

import requests

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_MAX_AGE_DAYS = 90
REQUEST_TIMEOUT = (3.05, 8)

CATEGORY_NAMES = {
    3: "Fraud Orders",
    4: "DDoS Attack",
    5: "FTP Brute-Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VoIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}


class ThreatIntelligenceError(Exception):
    def __init__(self, outcome: str, message: str):
        super().__init__(message)
        self.outcome = outcome
        self.message = message


def validate_public_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as error:
        raise ThreatIntelligenceError(
            "invalid_ip", "Enter a valid IPv4 or IPv6 address."
        ) from error
    if not address.is_global:
        raise ThreatIntelligenceError(
            "invalid_ip",
            "Only globally routable public IP addresses can be checked.",
        )
    return str(address)


def risk_for_score(score: int) -> tuple[str, str]:
    if score >= 75:
        return "High Risk", "high"
    if score >= 25:
        return "Suspicious", "suspicious"
    return "Low Risk", "low"


def demo_result(ip_address: str) -> dict[str, Any]:
    return {
        "ip_address": ip_address,
        "score": None,
        "country": None,
        "isp": None,
        "total_reports": None,
        "last_reported": None,
        "categories": [],
        "source": "Demo mode — no API request made",
        "risk_label": "Demo only — not assessed",
        "risk_key": "demo",
        "recommended_action": (
            "No live reputation data was checked. Configure an AbuseIPDB API key "
            "to receive a real result. Do not take action based on this demo."
        ),
        "mode": "demo",
        "outcome": "demo",
    }


def _integer_field(data: dict, key: str, default: int = 0) -> int:
    value = data.get(key, default)
    if isinstance(value, bool):
        raise ThreatIntelligenceError(
            "invalid_response", "AbuseIPDB returned an invalid response."
        )
    try:
        number = int(value)
    except (TypeError, ValueError) as error:
        raise ThreatIntelligenceError(
            "invalid_response", "AbuseIPDB returned an invalid response."
        ) from error
    return number


def _recommended_action(risk_key: str, ip_address: str) -> str:
    if risk_key == "high":
        return (
            f"Investigate {ip_address} against your own logs and confirm business "
            "context. Consider a temporary network block only after validation; "
            "do not block automatically based on reputation alone."
        )
    if risk_key == "suspicious":
        return (
            f"Correlate {ip_address} with local alerts, review affected services, "
            "and monitor for repeat activity before deciding on a block."
        )
    return (
        f"No strong abuse signal was reported for {ip_address} in this lookup "
        "window. Keep normal monitoring in place; a low score is not a guarantee "
        "that the address is safe."
    )


def lookup_abuseipdb(ip_address: str, api_key: str) -> dict[str, Any]:
    try:
        response = requests.get(
            ABUSEIPDB_CHECK_URL,
            params={
                "ipAddress": ip_address,
                "maxAgeInDays": ABUSEIPDB_MAX_AGE_DAYS,
                "verbose": "",
            },
            headers={"Accept": "application/json", "Key": api_key},
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
    except requests.Timeout as error:
        raise ThreatIntelligenceError(
            "network_error", "AbuseIPDB did not respond before the request timed out."
        ) from error
    except requests.ConnectionError as error:
        raise ThreatIntelligenceError(
            "network_error", "Could not connect to AbuseIPDB. Check your network."
        ) from error
    except requests.RequestException as error:
        raise ThreatIntelligenceError(
            "network_error", "The AbuseIPDB request could not be completed."
        ) from error

    if response.status_code == 429:
        raise ThreatIntelligenceError(
            "rate_limited", "AbuseIPDB rate limit reached. Try again later."
        )
    if response.status_code in {401, 403}:
        raise ThreatIntelligenceError(
            "credentials_error",
            "AbuseIPDB rejected the API key or this account cannot use the endpoint.",
        )
    if response.status_code == 422:
        raise ThreatIntelligenceError(
            "request_error", "AbuseIPDB could not process this IP lookup."
        )
    if response.status_code >= 500 or 300 <= response.status_code < 400:
        raise ThreatIntelligenceError(
            "service_error", "AbuseIPDB is temporarily unavailable. Try again later."
        )
    if response.status_code >= 400:
        raise ThreatIntelligenceError(
            "service_error", "AbuseIPDB returned an unexpected error."
        )

    try:
        payload = response.json()
    except (ValueError, requests.JSONDecodeError) as error:
        raise ThreatIntelligenceError(
            "invalid_response", "AbuseIPDB returned data that could not be read."
        ) from error
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise ThreatIntelligenceError(
            "invalid_response", "AbuseIPDB returned an incomplete response."
        )

    score = _integer_field(data, "abuseConfidenceScore")
    total_reports = _integer_field(data, "totalReports")
    if not 0 <= score <= 100 or total_reports < 0:
        raise ThreatIntelligenceError(
            "invalid_response", "AbuseIPDB returned out-of-range reputation data."
        )

    report_categories = set()
    reports = data.get("reports", [])
    if isinstance(reports, list):
        for report in reports:
            if not isinstance(report, dict):
                continue
            categories = report.get("categories", [])
            if isinstance(categories, list):
                for category in categories:
                    if isinstance(category, int) and not isinstance(category, bool):
                        report_categories.add(
                            CATEGORY_NAMES.get(category, f"Category {category}")
                        )

    risk_label, risk_key = risk_for_score(score)
    return {
        "ip_address": str(data.get("ipAddress") or ip_address),
        "score": score,
        "country": data.get("countryName") or data.get("countryCode") or "Not reported",
        "isp": data.get("isp") or "Not reported",
        "total_reports": total_reports,
        "last_reported": data.get("lastReportedAt") or "Never reported",
        "categories": sorted(report_categories),
        "source": "AbuseIPDB",
        "risk_label": risk_label,
        "risk_key": risk_key,
        "recommended_action": _recommended_action(risk_key, ip_address),
        "mode": "live",
        "outcome": "success",
    }
