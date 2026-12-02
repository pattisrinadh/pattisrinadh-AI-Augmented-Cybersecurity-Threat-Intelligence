from __future__ import annotations

import math
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

PROJECT_TITLE = "AI-Augmented Cybersecurity and Threat Intelligence"
INK = colors.HexColor("#152235")
MUTED = colors.HexColor("#52647a")
ACCENT = colors.HexColor("#087f73")
PALE = colors.HexColor("#edf4f7")
GRID = colors.HexColor("#cfdae4")


def _paragraph(value, style: ParagraphStyle) -> Paragraph:
    text = "—" if value is None or value == "" else str(value)
    return Paragraph(escape(text), style)


def _table(
    headers: list[str],
    rows: list[list],
    widths: list[float],
    body_style: ParagraphStyle,
) -> Table:
    header_style = ParagraphStyle(
        "TableHeader",
        parent=body_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )
    cells = [[_paragraph(value, header_style) for value in headers]]
    cells.extend(
        [[_paragraph(value, body_style) for value in row] for row in rows]
    )
    table = Table(cells, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), INK),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BACKGROUND", (0, 1), (-1, -1), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
                ("GRID", (0, 0), (-1, -1), 0.35, GRID),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return table


def _severity_chart(distribution: list[dict]) -> Drawing | None:
    chart_items = [
        item for item in distribution if isinstance(item.get("count"), int)
    ]
    if not chart_items or not any(item["count"] for item in chart_items):
        return None

    labels = [item["label"] for item in chart_items]
    values = [item["count"] for item in chart_items]
    maximum = max(values)
    step = max(1, math.ceil(maximum / 5))

    drawing = Drawing(480, 160)
    drawing.add(
        String(3, 145, "Security alerts by risk severity", fontName="Helvetica-Bold", fontSize=10, fillColor=INK)
    )
    chart = VerticalBarChart()
    chart.x = 48
    chart.y = 25
    chart.width = 390
    chart.height = 105
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontName = "Helvetica"
    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.boxAnchor = "n"
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(step, math.ceil(maximum / step) * step)
    chart.valueAxis.valueStep = step
    chart.valueAxis.labels.fontSize = 7
    chart.valueAxis.strokeColor = GRID
    chart.categoryAxis.strokeColor = GRID
    chart.bars[0].fillColor = ACCENT
    chart.barWidth = 34
    chart.barSpacing = 18
    drawing.add(chart)
    return drawing


def _page_chrome(canvas, document) -> None:
    canvas.saveState()
    width, height = A4
    canvas.setStrokeColor(GRID)
    canvas.setLineWidth(0.5)
    canvas.line(document.leftMargin, 16 * mm, width - document.rightMargin, 16 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(document.leftMargin, 11 * mm, PROJECT_TITLE)
    canvas.drawRightString(
        width - document.rightMargin,
        11 * mm,
        f"Page {document.page}",
    )
    canvas.restoreState()


def generate_security_pdf(destination: Path, report: dict) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    stylesheet = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=stylesheet["Title"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=25,
            textColor=INK,
            alignment=TA_CENTER,
            spaceAfter=8,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle",
            parent=stylesheet["Normal"],
            fontSize=9,
            leading=13,
            textColor=MUTED,
            alignment=TA_CENTER,
            spaceAfter=12,
        ),
        "heading": ParagraphStyle(
            "SectionHeading",
            parent=stylesheet["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=INK,
            spaceBefore=10,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "ReportBody",
            parent=stylesheet["BodyText"],
            fontSize=8,
            leading=11,
            textColor=INK,
        ),
        "small": ParagraphStyle(
            "ReportSmall",
            parent=stylesheet["BodyText"],
            fontSize=7,
            leading=9,
            textColor=MUTED,
        ),
        "demo": ParagraphStyle(
            "DemoBanner",
            parent=stylesheet["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#72520a"),
            alignment=TA_CENTER,
            backColor=colors.HexColor("#fff4d6"),
            borderColor=colors.HexColor("#e3c56b"),
            borderWidth=0.7,
            borderPadding=8,
            spaceAfter=12,
        ),
    }

    doc = SimpleDocTemplate(
        str(destination),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=17 * mm,
        bottomMargin=22 * mm,
        title=PROJECT_TITLE,
        author="Sentinel Security Lab",
        subject=report["report_type"],
    )
    story = [
        _paragraph(PROJECT_TITLE, styles["title"]),
        _paragraph(report["report_type"], styles["subtitle"]),
    ]
    if report["is_demo"]:
        story.append(
            _paragraph(
                "DEMO / SAMPLE REPORT — No real traffic analysis or threat findings "
                "are represented in the sample figures below.",
                styles["demo"],
            )
        )
    story.extend(
        [
            _paragraph(
                f"Generated: {report['generated_at']}",
                styles["subtitle"],
            ),
            _paragraph("Report scope and filters", styles["heading"]),
            _paragraph(report["scope_description"], styles["body"]),
        ]
    )

    summary = report["summary"]
    summary_rows = [
        ["Analysis runs", summary.get("analysis_count", 0)],
        ["Traffic analyzed", summary.get("total_traffic", 0)],
        ["Normal traffic", summary.get("normal_traffic", 0)],
        ["Malicious traffic", summary.get("malicious_traffic", 0)],
        ["Matching security alerts", summary.get("alert_count", 0)],
        ["High-risk alerts", summary.get("high_risk_count", 0)],
    ]
    story.extend(
        [
            _paragraph("Executive summary", styles["heading"]),
            _table(
                ["Measure", "Result"],
                summary_rows,
                [115 * mm, 59 * mm],
                styles["body"],
            ),
        ]
    )
    if report.get("analysis_files"):
        story.extend(
            [
                Spacer(1, 5),
                _paragraph(
                    "Analysis sources: " + ", ".join(report["analysis_files"]),
                    styles["small"],
                ),
            ]
        )
    category_rows = []
    for item in report.get("attack_distribution", []):
        category_rows.append(
            [
                item["label"],
                "Sample preview" if item.get("count") is None else item["count"],
                f"{item.get('percentage', 0)}%",
            ]
        )
    story.extend(
        [
            _paragraph("Detected attack categories", styles["heading"]),
            _table(
                ["Category", "Traffic count", "Share"],
                category_rows or [["No category data", "—", "—"]],
                [85 * mm, 45 * mm, 44 * mm],
                styles["body"],
            ),
        ]
    )

    severity_chart = _severity_chart(report.get("severity_distribution", []))
    if severity_chart:
        story.append(severity_chart)
    severity_rows = [
        [
            item["label"],
            "Sample preview" if item.get("count") is None else item["count"],
        ]
        for item in report.get("severity_distribution", [])
    ]
    story.extend(
        [
            _paragraph("Risk severity distribution", styles["heading"]),
            _table(
                ["Severity", "Alert count"],
                severity_rows or [["No risk-score data", "—"]],
                [85 * mm, 89 * mm],
                styles["body"],
            ),
        ]
    )

    alert_rows = []
    for alert in report.get("alerts", []):
        alert_rows.append(
            [
                alert["alert_id"][:10],
                f"{alert['threat_name']} — {alert.get('detection_reason', '')} "
                f"Detected: {alert.get('detected_at', 'Sample preview')}",
                alert["attack_category"],
                alert.get("source_ip") or "Not available",
                f"{alert['risk_score']}/100"
                if isinstance(alert.get("risk_score"), int)
                else "Sample preview",
                alert["severity"],
                alert["status"],
                alert["recommended_action"],
            ]
        )
    story.extend(
        [
            _paragraph("Security alert details and recommended actions", styles["heading"]),
            _table(
                [
                    "Alert ID",
                    "Threat",
                    "Category",
                    "Source IP",
                    "Risk",
                    "Severity",
                    "Status",
                    "Recommended defensive action",
                ],
                alert_rows or [["No matching alerts", "—", "—", "—", "—", "—", "—", "—"]],
                [17 * mm, 40 * mm, 22 * mm, 18 * mm, 13 * mm, 15 * mm, 15 * mm, 34 * mm],
                styles["small"],
            ),
        ]
    )
    if summary.get("alerts_truncated"):
        story.append(
            _paragraph(
                f"The report includes the first {len(alert_rows)} matching alerts "
                f"out of {summary['alert_count']}. Review the Security Alerts page "
                "for the full stored history.",
                styles["small"],
            )
        )

    intelligence_rows = []
    for finding in report.get("intelligence_findings", []):
        result = finding["result"]
        intelligence_rows.append(
            [
                finding["ip_address"],
                finding["source"],
                result.get("score"),
                result.get("total_reports"),
                result.get("country"),
                result.get("isp"),
                result.get("last_reported"),
                ", ".join(result.get("categories") or []),
            ]
        )
    story.extend(
        [
            _paragraph("Threat intelligence findings", styles["heading"]),
            _table(
                [
                    "IP address",
                    "Source",
                    "Score",
                    "Reports",
                    "Country",
                    "ISP",
                    "Last reported",
                    "Categories",
                ],
                intelligence_rows
                or [["No live findings", "—", "—", "—", "—", "—", "—", "—"]],
                [25 * mm, 20 * mm, 12 * mm, 14 * mm, 20 * mm, 24 * mm, 30 * mm, 29 * mm],
                styles["small"],
            ),
        ]
    )

    metrics = report.get("model_metrics")
    metric_rows = []
    if metrics:
        def display_metric(key: str) -> str:
            value = metrics.get(key)
            return f"{value:.3f}" if isinstance(value, (int, float)) else "Not available"

        metric_rows = [
            ["Accuracy", display_metric("accuracy")],
            ["Macro precision", display_metric("precision_macro")],
            ["Macro recall", display_metric("recall_macro")],
            ["Macro F1-score", display_metric("f1_macro")],
            ["Evaluation records", metrics.get("test_rows")],
        ]
    story.extend(
        [
            _paragraph("Machine-learning evaluation", styles["heading"]),
            _paragraph(
                "When shown, these metrics are measured on the associated "
                "model's held-out evaluation split, not on this report's "
                "uploaded traffic. Demo metrics refer only to synthetic "
                "training examples.",
                styles["small"],
            ),
            _table(
                ["Metric", "Measured value"],
                metric_rows or [["Evaluation metrics", "Not available"]],
                [85 * mm, 89 * mm],
                styles["body"],
            ),
            Spacer(1, 7),
            _paragraph(
                "This report is for defensive review. Model predictions and "
                "reputation results are advisory, not proof of compromise. "
                "Validate findings before taking action; no addresses are blocked "
                "automatically.",
                styles["small"],
            ),
        ]
    )
    doc.build(story, onFirstPage=_page_chrome, onLaterPages=_page_chrome)
