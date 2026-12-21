import pandas as pd
from io import BytesIO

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
def generate_csv_report(dataframe):

    csv_data = dataframe.to_csv(index=False)

    return csv_data.encode("utf-8-sig")
def generate_pdf_report(dataframe):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4)
    )

    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph(
            "ExpiryTracker - Certificate Security Report",
            styles["Title"]
        )
    )

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            f"Total Certificates: {len(dataframe)}",
            styles["Heading2"]
        )
    )

    if dataframe.empty:

        elements.append(
            Paragraph(
                "No certificates available.",
                styles["Normal"]
            )
        )

    else:

        report_df = dataframe.copy()

        columns = [
            "domain",
            "issuer",
            "expiry_date",
            "days_remaining",
            "status",
            "tls_version"
        ]

        report_df = report_df[columns]

        report_df["expiry_date"] = (
            pd.to_datetime(
                report_df["expiry_date"],
                utc=True
            ).dt.strftime("%Y-%m-%d")
        )

        table_data = [
            [
                "Domain",
                "Issuer",
                "Expiry Date",
                "Days Left",
                "Status",
                "TLS"
            ]
        ]

        for _, row in report_df.iterrows():

            table_data.append([
                str(row["domain"]),
                str(row["issuer"]),
                str(row["expiry_date"]),
                str(row["days_remaining"]),
                str(row["status"]),
                str(row["tls_version"])
            ])

        table = Table(
            table_data,
            repeatRows=1
        )

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
        ]))

        elements.append(table)

    document.build(elements)

    buffer.seek(0)

    return buffer.getvalue()