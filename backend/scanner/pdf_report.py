from io import BytesIO
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_assessment_pdf(data: Dict[str, Any]) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f'WebShield Security Report - {data["target_url"]}',
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "WSTitle", parent=styles["Heading1"], fontSize=18, textColor=colors.HexColor("#0A1628"), spaceAfter=4
    )
    subtitle_style = ParagraphStyle(
        "WSSubtitle", parent=styles["Normal"], fontSize=9.5, textColor=colors.HexColor("#475569"), spaceAfter=12
    )
    section_style = ParagraphStyle(
        "WSSection", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#0F172A"), spaceBefore=10, spaceAfter=6
    )
    body_style = ParagraphStyle(
        "WSBody", parent=styles["Normal"], fontSize=9.5, leading=13, textColor=colors.HexColor("#334155")
    )

    elements: List[Any] = []
    elements.append(Paragraph("WEBSHIELD — Security Risk Assessment Report", title_style))
    elements.append(
        Paragraph(
            f'Assess. Identify. Improve. &nbsp;|&nbsp; Report Ref: {data["report_reference"]}',
            subtitle_style,
        )
    )

    summary_rows = [
        ["Assessment ID", f'#{data["assessment_id"]}', "Security Score", f'{data["security_score"]} / 100'],
        ["Target URL", data["target_url"], "Risk Level", data["risk_level"]],
        ["Resolved IP", data["resolved_ip"] or "Unavailable", "Total Findings", str(data["total_findings"])],
        ["Date & Time", str(data["assessed_at"]), "Assessed By", data["assessed_by"]],
    ]
    summary_table = Table(summary_rows, colWidths=[30 * mm, 74 * mm, 30 * mm, 40 * mm])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (2, 0), (2, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Severity Classification Summary", section_style))
    sev_rows = [
        ["Critical (-25 pts)", "High (-15 pts)", "Medium (-8 pts)", "Low (-3 pts)"],
        [
            str(data["critical_count"]),
            str(data["high_count"]),
            str(data["medium_count"]),
            str(data["low_count"]),
        ],
    ]
    sev_table = Table(sev_rows, colWidths=[43.5 * mm] * 4)
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(sev_table)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Detailed Findings & Recommended Solutions", section_style))
    findings = data.get("findings", [])
    if not findings:
        elements.append(Paragraph("No open security configuration findings were identified.", body_style))
    else:
        for idx, finding in enumerate(findings, start=1):
            elements.append(
                Paragraph(
                    f'<b>{idx}. [{finding["severity"].upper()}] {finding["title"]}</b> ({finding["category"]})',
                    body_style,
                )
            )
            elements.append(Paragraph(finding["description"], body_style))
            elements.append(Paragraph(f'<b>Evidence:</b> {finding.get("evidence") or "N/A"}', body_style))
            elements.append(Paragraph(f'<b>Recommended Fix:</b> {finding["recommendation"]}', body_style))
            elements.append(Spacer(1, 6))

    elements.append(Paragraph("Scoring Methodology & Assessment Limitations", section_style))
    elements.append(
        Paragraph(
            f'{data["scoring_note"]} WebShield conducts passive, non-destructive configuration checks only and does not perform exploitation or authenticated application testing.',
            body_style,
        )
    )

    doc.build(elements)
    return buffer.getvalue()
