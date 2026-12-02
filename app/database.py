import json
import sqlite3

from flask import current_app, g


def get_db() -> sqlite3.Connection:
    if "database" not in g:
        connection = sqlite3.connect(current_app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        g.database = connection
    return g.database


def close_db(_error=None) -> None:
    connection = g.pop("database", None)
    if connection is not None:
        if _error is not None:
            connection.rollback()
        connection.close()


def init_db(app) -> None:
    with app.app_context():
        connection = get_db()
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_runs (
                run_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                summary_json TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_lookups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                mode TEXT NOT NULL,
                outcome TEXT NOT NULL,
                result_json TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS security_alerts (
                alert_id TEXT PRIMARY KEY,
                analysis_run_id TEXT,
                threat_name TEXT NOT NULL,
                attack_category TEXT NOT NULL,
                source_ip TEXT,
                risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
                detected_at TEXT NOT NULL,
                detection_reason TEXT NOT NULL,
                risk_components_json TEXT NOT NULL,
                limited_information INTEGER NOT NULL DEFAULT 1,
                threat_intel_json TEXT,
                recommended_action TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new'
                    CHECK (status IN ('new', 'reviewed', 'resolved')),
                reviewed_at TEXT,
                resolved_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS security_reports (
                report_id TEXT PRIMARY KEY,
                generated_at TEXT NOT NULL,
                report_type TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                filename TEXT NOT NULL UNIQUE,
                filters_json TEXT NOT NULL,
                summary_json TEXT NOT NULL
            )
            """
        )
        alert_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(security_alerts)")
        }
        alert_migrations = {
            "risk_components_json": "TEXT NOT NULL DEFAULT '{}'",
            "limited_information": "INTEGER NOT NULL DEFAULT 1",
        }
        for column, definition in alert_migrations.items():
            if column not in alert_columns:
                connection.execute(
                    f"ALTER TABLE security_alerts ADD COLUMN {column} {definition}"
                )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS threat_lookups_created_at "
            "ON threat_lookups(created_at DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS security_alerts_detected_at "
            "ON security_alerts(detected_at DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS security_alerts_run_severity "
            "ON security_alerts(analysis_run_id, severity)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS security_alerts_status "
            "ON security_alerts(status)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS security_reports_generated_at "
            "ON security_reports(generated_at DESC)"
        )
        connection.commit()
        close_db()
    app.teardown_appcontext(close_db)


def _insert_security_alerts(connection: sqlite3.Connection, alerts: list[dict]) -> None:
    if not alerts:
        return
    connection.executemany(
        """
        INSERT INTO security_alerts (
            alert_id, analysis_run_id, threat_name, attack_category, source_ip,
            risk_score, severity, detected_at, detection_reason,
            risk_components_json, limited_information, threat_intel_json,
            recommended_action, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new')
        """,
        [
            (
                alert["alert_id"],
                alert.get("analysis_run_id"),
                alert["threat_name"],
                alert["attack_category"],
                alert.get("source_ip"),
                alert["risk_score"],
                alert["severity"],
                alert["detected_at"],
                alert["detection_reason"],
                json.dumps(alert["risk_components"]),
                int(alert["limited_information"]),
                json.dumps(alert["threat_intelligence"])
                if alert.get("threat_intelligence")
                else None,
                alert["recommended_action"],
            )
            for alert in alerts
        ],
    )


def save_analysis(
    run_id: str,
    created_at: str,
    summary: dict,
    alerts: list[dict] | None = None,
) -> list[str]:
    connection = get_db()
    try:
        connection.execute(
            "INSERT INTO analysis_runs (run_id, created_at, summary_json) VALUES (?, ?, ?)",
            (run_id, created_at, json.dumps(summary)),
        )
        _insert_security_alerts(connection, alerts or [])
        old_runs = connection.execute(
            """
            SELECT run_id FROM analysis_runs
            WHERE run_id NOT IN (
                SELECT run_id FROM analysis_runs
                ORDER BY created_at DESC LIMIT 10
            )
            """
        ).fetchall()
        expired_ids = [row["run_id"] for row in old_runs]
        if expired_ids:
            connection.executemany(
                "DELETE FROM analysis_runs WHERE run_id = ?",
                [(run_id,) for run_id in expired_ids],
            )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise
    return expired_ids


def _decode_analysis(row):
    if row is None:
        return None
    return json.loads(row["summary_json"])


def latest_analysis() -> dict | None:
    row = get_db().execute(
        "SELECT summary_json FROM analysis_runs ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    return _decode_analysis(row)


def get_analysis(run_id: str) -> dict | None:
    row = get_db().execute(
        "SELECT summary_json FROM analysis_runs WHERE run_id = ?", (run_id,)
    ).fetchone()
    return _decode_analysis(row)


def save_threat_lookup(
    ip_address: str,
    created_at: str,
    source: str,
    mode: str,
    outcome: str,
    result: dict,
) -> None:
    connection = get_db()
    try:
        connection.execute(
            """
            INSERT INTO threat_lookups
                (ip_address, created_at, source, mode, outcome, result_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                ip_address,
                created_at,
                source,
                mode,
                outcome,
                json.dumps(result),
            ),
        )
        connection.execute(
            """
            DELETE FROM threat_lookups
            WHERE id NOT IN (
                SELECT id FROM threat_lookups
                ORDER BY created_at DESC, id DESC LIMIT 50
            )
            """
        )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise


def recent_threat_lookups(limit: int = 20) -> list[dict]:
    rows = get_db().execute(
        """
        SELECT ip_address, created_at, source, mode, outcome, result_json
        FROM threat_lookups
        ORDER BY created_at DESC, id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [
        {
            "ip_address": row["ip_address"],
            "created_at": row["created_at"],
            "source": row["source"],
            "mode": row["mode"],
            "outcome": row["outcome"],
            "result": json.loads(row["result_json"]),
        }
        for row in rows
    ]


def recent_analyses(limit: int = 10) -> list[dict]:
    rows = get_db().execute(
        """
        SELECT summary_json FROM analysis_runs
        ORDER BY created_at DESC LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [_decode_analysis(row) for row in rows]


def save_security_alert(alert: dict) -> None:
    connection = get_db()
    try:
        _insert_security_alerts(connection, [alert])
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise


def _decode_security_alert(row) -> dict:
    alert = dict(row)
    threat_intel = alert.pop("threat_intel_json")
    alert["threat_intelligence"] = json.loads(threat_intel) if threat_intel else None
    alert["risk_components"] = json.loads(alert.pop("risk_components_json"))
    alert["limited_information"] = bool(alert["limited_information"])
    return alert


def query_security_alerts(
    search: str = "",
    severity: str = "",
    status: str = "",
    sort_order: str = "desc",
    limit: int = 200,
) -> tuple[list[dict], int]:
    clauses = []
    parameters: list = []
    if search:
        pattern = f"%{search.strip()}%"
        clauses.append(
            "(source_ip LIKE ? OR threat_name LIKE ? OR attack_category LIKE ?)"
        )
        parameters.extend((pattern, pattern, pattern))
    if severity in {"Low", "Medium", "High"}:
        clauses.append("severity = ?")
        parameters.append(severity)
    if status in {"new", "reviewed", "resolved"}:
        clauses.append("status = ?")
        parameters.append(status)
    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order = "ASC" if sort_order == "asc" else "DESC"
    connection = get_db()
    total = connection.execute(
        f"SELECT COUNT(*) FROM security_alerts {where_clause}", parameters
    ).fetchone()[0]
    rows = connection.execute(
        f"""
        SELECT * FROM security_alerts
        {where_clause}
        ORDER BY detected_at {order}, alert_id {order}
        LIMIT ?
        """,
        [*parameters, min(max(limit, 1), 500)],
    ).fetchall()
    return [_decode_security_alert(row) for row in rows], total


def get_security_alert(alert_id: str) -> dict | None:
    row = get_db().execute(
        "SELECT * FROM security_alerts WHERE alert_id = ?", (alert_id,)
    ).fetchone()
    return _decode_security_alert(row) if row else None


def recent_security_alerts(limit: int = 5) -> list[dict]:
    rows = get_db().execute(
        """
        SELECT * FROM security_alerts
        ORDER BY detected_at DESC, alert_id DESC
        LIMIT ?
        """,
        (min(max(limit, 1), 500),),
    ).fetchall()
    return [_decode_security_alert(row) for row in rows]


def update_security_alert_status(
    alert_id: str, status: str, updated_at: str
) -> bool:
    if status not in {"reviewed", "resolved"}:
        raise ValueError("Alert status must be reviewed or resolved.")
    if status == "reviewed":
        result = get_db().execute(
            """
            UPDATE security_alerts
            SET status = 'reviewed',
                reviewed_at = COALESCE(reviewed_at, ?),
                resolved_at = NULL
            WHERE alert_id = ?
            """,
            (updated_at, alert_id),
        )
    else:
        result = get_db().execute(
            """
            UPDATE security_alerts
            SET status = 'resolved',
                reviewed_at = COALESCE(reviewed_at, ?),
                resolved_at = ?
            WHERE alert_id = ?
            """,
            (updated_at, updated_at, alert_id),
        )
    get_db().commit()
    return result.rowcount == 1


def dashboard_alert_summary(analysis_run_id: str) -> dict:
    connection = get_db()
    total = connection.execute(
        "SELECT COUNT(*) FROM security_alerts WHERE analysis_run_id = ?",
        (analysis_run_id,),
    ).fetchone()[0]
    severity_rows = connection.execute(
        """
        SELECT severity, COUNT(*) AS count
        FROM security_alerts
        WHERE analysis_run_id = ?
        GROUP BY severity
        """,
        (analysis_run_id,),
    ).fetchall()
    severity_counts = {row["severity"]: row["count"] for row in severity_rows}
    category_rows = connection.execute(
        """
        SELECT attack_category, COUNT(*) AS count
        FROM security_alerts
        WHERE analysis_run_id = ?
        GROUP BY attack_category
        ORDER BY count DESC, attack_category ASC
        """,
        (analysis_run_id,),
    ).fetchall()
    recent_rows = connection.execute(
        """
        SELECT alert_id, threat_name, attack_category, source_ip, risk_score,
               severity, detected_at, detection_reason, risk_components_json,
               limited_information, recommended_action, status
        FROM security_alerts
        WHERE analysis_run_id = ?
        ORDER BY detected_at DESC, alert_id DESC
        LIMIT 5
        """,
        (analysis_run_id,),
    ).fetchall()
    return {
        "total": total,
        "high_risk": severity_counts.get("High", 0),
        "severity_distribution": [
            {"label": level, "count": severity_counts.get(level, 0)}
            for level in ("High", "Medium", "Low")
        ],
        "category_distribution": [
            {"label": row["attack_category"], "count": row["count"]}
            for row in category_rows
        ],
        "recent_alerts": [dict(row) for row in recent_rows],
    }


def report_analysis_runs(
    start_date: str | None = None, end_date: str | None = None
) -> list[dict]:
    clauses = []
    parameters: list[str] = []
    if start_date:
        clauses.append("date(created_at) >= ?")
        parameters.append(start_date)
    if end_date:
        clauses.append("date(created_at) <= ?")
        parameters.append(end_date)
    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = get_db().execute(
        f"""
        SELECT run_id, created_at, summary_json
        FROM analysis_runs {where_clause}
        ORDER BY created_at DESC
        """,
        parameters,
    ).fetchall()
    analyses = []
    for row in rows:
        summary = json.loads(row["summary_json"])
        summary.setdefault("run_id", row["run_id"])
        summary.setdefault("created_at", row["created_at"])
        analyses.append(summary)
    return analyses


def report_security_alerts(
    *,
    start_date: str | None = None,
    end_date: str | None = None,
    category: str = "",
    severity: str = "",
    status: str = "",
    limit: int = 501,
) -> tuple[list[dict], int]:
    clauses = []
    parameters: list[str] = []
    if start_date:
        clauses.append("date(detected_at) >= ?")
        parameters.append(start_date)
    if end_date:
        clauses.append("date(detected_at) <= ?")
        parameters.append(end_date)
    if category:
        clauses.append("attack_category = ?")
        parameters.append(category)
    if severity in {"Low", "Medium", "High"}:
        clauses.append("severity = ?")
        parameters.append(severity)
    if status in {"new", "reviewed", "resolved"}:
        clauses.append("status = ?")
        parameters.append(status)
    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    connection = get_db()
    total = connection.execute(
        f"SELECT COUNT(*) FROM security_alerts {where_clause}", parameters
    ).fetchone()[0]
    rows = connection.execute(
        f"""
        SELECT * FROM security_alerts {where_clause}
        ORDER BY detected_at DESC, alert_id DESC
        LIMIT ?
        """,
        [*parameters, min(max(limit, 1), 5000)],
    ).fetchall()
    return [_decode_security_alert(row) for row in rows], total


def report_alert_statistics(
    *,
    start_date: str | None = None,
    end_date: str | None = None,
    category: str = "",
    severity: str = "",
    status: str = "",
) -> dict:
    clauses = []
    parameters: list[str] = []
    if start_date:
        clauses.append("date(detected_at) >= ?")
        parameters.append(start_date)
    if end_date:
        clauses.append("date(detected_at) <= ?")
        parameters.append(end_date)
    if category:
        clauses.append("attack_category = ?")
        parameters.append(category)
    if severity in {"Low", "Medium", "High"}:
        clauses.append("severity = ?")
        parameters.append(severity)
    if status in {"new", "reviewed", "resolved"}:
        clauses.append("status = ?")
        parameters.append(status)
    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    connection = get_db()
    severity_rows = connection.execute(
        f"""
        SELECT severity, COUNT(*) AS count
        FROM security_alerts {where_clause}
        GROUP BY severity
        """,
        parameters,
    ).fetchall()
    category_rows = connection.execute(
        f"""
        SELECT attack_category, COUNT(*) AS count
        FROM security_alerts {where_clause}
        GROUP BY attack_category
        ORDER BY count DESC, attack_category ASC
        """,
        parameters,
    ).fetchall()
    severity_counts = {row["severity"]: row["count"] for row in severity_rows}
    return {
        "severity_distribution": [
            {"label": level, "count": severity_counts.get(level, 0)}
            for level in ("High", "Medium", "Low")
        ],
        "attack_distribution": [
            {"label": row["attack_category"], "count": row["count"]}
            for row in category_rows
        ],
    }


def report_threat_lookups(
    start_date: str | None = None, end_date: str | None = None
) -> list[dict]:
    clauses = ["mode = 'live'", "outcome = 'success'"]
    parameters: list[str] = []
    if start_date:
        clauses.append("date(created_at) >= ?")
        parameters.append(start_date)
    if end_date:
        clauses.append("date(created_at) <= ?")
        parameters.append(end_date)
    rows = get_db().execute(
        f"""
        SELECT ip_address, created_at, source, result_json
        FROM threat_lookups
        WHERE {' AND '.join(clauses)}
        ORDER BY created_at DESC, id DESC
        """,
        parameters,
    ).fetchall()
    return [
        {
            "ip_address": row["ip_address"],
            "created_at": row["created_at"],
            "source": row["source"],
            "result": json.loads(row["result_json"]),
        }
        for row in rows
    ]


def report_category_options() -> list[str]:
    categories = {
        row["attack_category"]
        for row in get_db().execute(
            "SELECT DISTINCT attack_category FROM security_alerts"
        )
    }
    rows = get_db().execute("SELECT summary_json FROM analysis_runs").fetchall()
    for row in rows:
        summary = json.loads(row["summary_json"])
        categories.update(
            item.get("label", "")
            for item in summary.get("attack_distribution", [])
            if item.get("label") and item.get("label") != "Other"
        )
    return sorted(categories, key=str.casefold)


def save_report_record(report: dict) -> None:
    connection = get_db()
    try:
        connection.execute(
            """
            INSERT INTO security_reports (
                report_id, generated_at, report_type, is_demo, filename,
                filters_json, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["report_id"],
                report["generated_at"],
                report["report_type"],
                int(report["is_demo"]),
                report["filename"],
                json.dumps(report["filters"]),
                json.dumps(report["summary"]),
            ),
        )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise


def _decode_report(row) -> dict | None:
    if row is None:
        return None
    report = dict(row)
    report["is_demo"] = bool(report["is_demo"])
    report["filters"] = json.loads(report.pop("filters_json"))
    report["summary"] = json.loads(report.pop("summary_json"))
    return report


def get_report_record(report_id: str) -> dict | None:
    row = get_db().execute(
        "SELECT * FROM security_reports WHERE report_id = ?", (report_id,)
    ).fetchone()
    return _decode_report(row)


def recent_report_records(limit: int = 50) -> list[dict]:
    rows = get_db().execute(
        """
        SELECT * FROM security_reports
        ORDER BY generated_at DESC, report_id DESC
        LIMIT ?
        """,
        (min(max(limit, 1), 500),),
    ).fetchall()
    return [_decode_report(row) for row in rows]
