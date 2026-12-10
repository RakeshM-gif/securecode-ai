from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether
from reportlab.lib.enums import TA_CENTER

from scanner.recommendation_engine import build_security_assessment


SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc3545"),
    "High": colors.HexColor("#fd7e14"),
    "Medium": colors.HexColor("#f0ad4e"),
    "Low": colors.HexColor("#0dcaf0"),
    "Informational": colors.HexColor("#6c757d"),
}
SEVERITY_HEX = {
    "Critical": "#dc3545",
    "High": "#fd7e14",
    "Medium": "#f0ad4e",
    "Low": "#0dcaf0",
    "Informational": "#6c757d",
}


def _safe(text):
    if text is None:
        return ""
    # Escape first, then convert newlines to <br/> for ReportLab Paragraph.
    escaped = (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return escaped.replace("\n", "<br/>")


def _val(row, key, default=""):
    """Safe access for sqlite3.Row or dict."""
    try:
        if row is None:
            return default
        if hasattr(row, "keys") and key in row.keys():
            value = row[key]
            return default if value is None else value
        if isinstance(row, dict):
            return row.get(key, default)
        return row[key]
    except Exception:
        return default


def generate_pdf_report(scan, findings, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"SecureCode AI Scan Report #{_val(scan, 'id', '')}",
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontSize=20, leading=24, alignment=TA_CENTER, textColor=colors.HexColor("#142D49"), spaceAfter=6))
    styles.add(ParagraphStyle(name="Subtle", parent=styles["Normal"], fontSize=9, leading=12, textColor=colors.HexColor("#555555"), spaceAfter=8))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=12, leading=14, textColor=colors.HexColor("#142D49"), spaceBefore=6, spaceAfter=6))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["Normal"], fontSize=9, leading=12, spaceAfter=4))
    styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=8.5, leading=10.5))
    styles.add(ParagraphStyle(name="CellSmall", parent=styles["Normal"], fontSize=8, leading=10))

    story = []
    story.append(Paragraph("SecureCode AI", styles["ReportTitle"]))
    story.append(Paragraph("Intelligent Source Code Vulnerability Detection and Recommendation Report", styles["Subtle"]))

    scan_date = _val(scan, "scan_date", "")
    try:
        # stored as ISO UTC string
        scan_date = datetime.fromisoformat(str(scan_date)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        pass

    meta_data = [
        ["Project Name", "SecureCode AI"],
        ["Scan ID", str(_val(scan, "id", "-"))],
        ["Scan Date", str(scan_date)],
        ["Uploaded Filename", str(_val(scan, "filename", "-"))],
        ["Scan Status", str(_val(scan, "scan_status", "-"))],
        ["Total Vulnerabilities", str(_val(scan, "total_vulnerabilities", 0))],
    ]
    meta_table = Table(meta_data, colWidths=[45 * mm, 125 * mm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef4f8")),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#1f2d3d")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#fbfdff")]),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#b9cad6")),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d6e2ea")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 4 * mm))

    # Severity summary
    story.append(Paragraph("Severity Summary", styles["Section"]))
    summary_data = [
        ["Critical", "High", "Medium", "Low", "Informational", "Risk Score"],
        [
            str(_val(scan, "critical_count", 0)),
            str(_val(scan, "high_count", 0)),
            str(_val(scan, "medium_count", 0)),
            str(_val(scan, "low_count", 0)),
            str(_val(scan, "info_count", 0)),
            str(_val(scan, "risk_score", 0)),
        ],
    ]
    summary_table = Table(summary_data, colWidths=[28 * mm, 22 * mm, 28 * mm, 22 * mm, 35 * mm, 35 * mm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142D49")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#b9cad6")),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d6e2ea")),
        ("TEXTCOLOR", (0, 1), (0, 1), SEVERITY_COLORS["Critical"]),
        ("TEXTCOLOR", (1, 1), (1, 1), SEVERITY_COLORS["High"]),
        ("TEXTCOLOR", (2, 1), (2, 1), colors.HexColor("#b8860b")),
        ("TEXTCOLOR", (3, 1), (3, 1), colors.HexColor("#0a8aa8")),
        ("TEXTCOLOR", (4, 1), (4, 1), SEVERITY_COLORS["Informational"]),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 4 * mm))

    # Assessment
    story.append(Paragraph("Final Security Assessment", styles["Section"]))
    assessment = build_security_assessment({
        "total": int(_val(scan, "total_vulnerabilities", 0) or 0),
        "critical": int(_val(scan, "critical_count", 0) or 0),
        "high": int(_val(scan, "high_count", 0) or 0),
        "medium": int(_val(scan, "medium_count", 0) or 0),
        "low": int(_val(scan, "low_count", 0) or 0),
        "info": int(_val(scan, "info_count", 0) or 0),
        "risk_score": int(_val(scan, "risk_score", 0) or 0),
    })
    story.append(Paragraph(_safe(assessment), styles["BodySmall"]))
    story.append(Spacer(1, 2 * mm))

    # Findings
    story.append(Paragraph("Detailed Vulnerability Findings", styles["Section"]))
    if not findings:
        story.append(Paragraph(
            "No vulnerabilities were detected by the configured static rules and Bandit checks. "
            "This does not guarantee complete security. Manual review and additional testing are recommended.",
            styles["BodySmall"],
        ))
    else:
        for idx, f in enumerate(findings, start=1):
            sev = str(_val(f, "severity", "Low"))
            sev_color = SEVERITY_HEX.get(sev, "#333333")
            header = Paragraph(
                f"<b>{idx}. {_safe(_val(f, 'vulnerability_name', 'Security Issue'))}</b> "
                f"(<font color='{sev_color}'><b>{_safe(sev)}</b></font>)",
                styles["BodySmall"],
            )
            details = [
                ["File", _safe(_val(scan, "filename", "-"))],
                ["Line", str(_val(f, "line_number", "-"))],
                ["Detected By", _safe(_val(f, "source_tool", "Scanner"))],
                ["Vulnerable Code", _safe(_val(f, "code_snippet", ""))],
                ["Description", _safe(_val(f, "description", ""))],
                ["Possible Impact", _safe(_val(f, "impact", ""))],
                ["Recommendation", _safe(_val(f, "recommendation", ""))],
                ["Secure Example", _safe(_val(f, "secure_example", ""))],
            ]
            tbl = Table(
                [[Paragraph("<b>" + k + "</b>", styles["Cell"]), Paragraph(v, styles["CellSmall"])] for k, v in details],
                colWidths=[32 * mm, 138 * mm]
            )
            tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f5f8fa")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#ccd8e1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dbe5ec")),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ]))
            story.append(KeepTogether([header, Spacer(1, 1.5 * mm), tbl, Spacer(1, 3 * mm)]))

    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(
        "<i>Note: This report is based on static analysis (Bandit + custom AST rules). Static analysis can miss runtime/context-specific issues and may produce false positives. "
        "Use this report as part of a broader secure development process.</i>",
        styles["CellSmall"],
    ))

    doc.build(story)
    return str(output_path)
