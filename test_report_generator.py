
import pandas as pd

from report_generator import (
    generate_csv_report,
    generate_pdf_report
)


def test_csv_report_contains_certificate_data():
    dataframe = pd.DataFrame([{
        "domain": "example.com",
        "status": "Valid"
    }])

    result = generate_csv_report(dataframe)

    assert result.startswith(b"\xef\xbb\xbf")
    assert b"example.com" in result
    assert b"Valid" in result


def test_pdf_report_generates_with_alerts_and_risk():
    dataframe = pd.DataFrame([{
        "domain": "example.com",
        "issuer": "Test CA",
        "expiry_date": "2027-03-01T00:00:00+00:00",
        "days_remaining": 70,
        "status": "Valid",
        "tls_version": "TLSv1.3"
    }])

    alerts = [
        (
            1,
            "example.com",
            "Warning",
            "Certificate expires soon.",
            "2027-03-01",
            "2026-12-21",
            0
        )
    ]

    scan_result = {
        "domain": "example.com",
        "risk_level": "Low",
        "risk_score": 0,
        "risk_findings": []
    }

    result = generate_pdf_report(
        dataframe,
        alerts,
        scan_result
    )

    assert result.startswith(b"%PDF")
    assert len(result) > 500


def test_pdf_report_handles_empty_data():
    result = generate_pdf_report(pd.DataFrame())

    assert result.startswith(b"%PDF")


def test_csv_report_neutralizes_spreadsheet_formulas():
    dataframe = pd.DataFrame([{
        "domain": '=HYPERLINK("http://evil.example")',
        "issuer": "+cmd",
        "status": "Valid"
    }])

    result = generate_csv_report(dataframe)

    assert b"'=HYPERLINK" in result
    assert b"'+cmd" in result
    assert b"Valid" in result
