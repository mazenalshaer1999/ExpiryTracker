
import pandas as pd
from io import BytesIO
from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize_formula(value):
    """Stop spreadsheets from running text that looks like a formula."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value

    return value


def generate_csv_report(dataframe):
    safe = dataframe.copy()

    for column in safe.columns:
        series = safe[column]

        # Text columns only; numbers and dates cannot hold formulas
        if not (
            pd.api.types.is_numeric_dtype(series)
            or pd.api.types.is_datetime64_any_dtype(series)
        ):
            safe[column] = series.map(neutralize_formula)

    return safe.to_csv(
        index=False
    ).encode("utf-8-sig")


def generate_pdf_report(dataframe, alerts=None, scan_result=None):
    alerts = alerts or []

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=25,
        leftMargin=25,
        topMargin=30,
        bottomMargin=30
    )

    styles = getSampleStyleSheet()
    elements = []

    def cell(value):
        return Paragraph(
            escape(str(value if value is not None else "N/A")),
            styles["BodyText"]
        )

    elements.append(
        Paragraph(
            "ExpiryTracker - Certificate Security Report",
            styles["Title"]
        )
    )

    elements.append(Spacer(1, 12))

    # Certificate Summary
    total = len(dataframe)

    if not dataframe.empty and "status" in dataframe.columns:
        valid = int((dataframe["status"] == "Valid").sum())
        expiring = int(
            (dataframe["status"] == "Expiring Soon").sum()
        )
        expired = int(
            (dataframe["status"] == "Expired").sum()
        )
    else:
        valid = expiring = expired = 0

    elements.append(
        Paragraph("1. Certificate Summary", styles["Heading2"])
    )

    summary_data = [
        ["Total Certificates", "Valid", "Expiring Soon", "Expired"],
        [str(total), str(valid), str(expiring), str(expired)]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[140, 140, 140, 140]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 18))

    # Certificate Inventory
    elements.append(
        Paragraph("2. Certificate Inventory", styles["Heading2"])
    )

    columns = [
        "domain",
        "issuer",
        "expiry_date",
        "days_remaining",
        "status",
        "tls_version"
    ]

    available_columns = [
        column for column in columns
        if column in dataframe.columns
    ]

    if dataframe.empty:
        elements.append(
            Paragraph("No certificates available.", styles["BodyText"])
        )
    else:
        report_df = dataframe[available_columns].copy()

        if "expiry_date" in report_df.columns:
            report_df["expiry_date"] = pd.to_datetime(
                report_df["expiry_date"],
                utc=True,
                errors="coerce"
            ).dt.strftime("%Y-%m-%d")

        headers = {
            "domain": "Domain",
            "issuer": "Issuer",
            "expiry_date": "Expiry Date",
            "days_remaining": "Days Left",
            "status": "Status",
            "tls_version": "TLS"
        }

        table_data = [[headers[column] for column in available_columns]]

        for _, row in report_df.iterrows():
            table_data.append([
                cell(row[column])
                for column in available_columns
            ])

        certificate_table = Table(
            table_data,
            repeatRows=1
        )

        certificate_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))

        elements.append(certificate_table)

    elements.append(Spacer(1, 18))

    # Alert Summary
    elements.append(
        Paragraph("3. Monitoring Alerts", styles["Heading2"])
    )

    unread = sum(1 for alert in alerts if int(alert[6]) == 0)
    read = len(alerts) - unread

    elements.append(
        Paragraph(
            f"Total Alerts: {len(alerts)} | "
            f"Unread: {unread} | Read: {read}",
            styles["BodyText"]
        )
    )

    elements.append(Spacer(1, 8))

    if alerts:
        alert_data = [[
            "Domain",
            "Type",
            "Message",
            "Expiry Date",
            "Read Status"
        ]]

        for alert in alerts:
            alert_data.append([
                cell(alert[1]),
                cell(alert[2]),
                cell(alert[3]),
                cell(alert[4]),
                cell("Read" if int(alert[6]) else "Unread")
            ])

        alert_table = Table(
            alert_data,
            colWidths=[100, 65, 330, 85, 75],
            repeatRows=1
        )

        alert_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))

        elements.append(alert_table)
    else:
        elements.append(
            Paragraph("No monitoring alerts available.", styles["BodyText"])
        )

    elements.append(Spacer(1, 18))

    # Latest Scan Risk Assessment
    elements.append(
        Paragraph("4. Latest Scan Risk Assessment", styles["Heading2"])
    )

    if scan_result:
        risk_data = [
            ["Domain", "Risk Level", "Risk Score"],
            [
                cell(scan_result.get("domain", "N/A")),
                cell(scan_result.get("risk_level", "N/A")),
                cell(f"{scan_result.get('risk_score', 'N/A')}/100")
            ]
        ]

        risk_table = Table(risk_data)

        risk_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("PADDING", (0, 0), (-1, -1), 7),
        ]))

        elements.append(risk_table)

        findings = scan_result.get("risk_findings", [])

        elements.append(Spacer(1, 8))
        elements.append(
            Paragraph("Risk Findings:", styles["Heading3"])
        )

        if findings:
            for finding in findings:
                elements.append(
                    Paragraph(f"- {escape(str(finding))}", styles["BodyText"])
                )
        else:
            elements.append(
                Paragraph("No risk findings.", styles["BodyText"])
            )

    else:
        elements.append(
            Paragraph(
                "No domain scan risk assessment is available in this session.",
                styles["BodyText"]
            )
        )

    document.build(elements)

    buffer.seek(0)
    return buffer.getvalue()
