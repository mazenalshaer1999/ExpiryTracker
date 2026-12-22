# 🔐 ExpiryTracker
### Digital Certificate Lifecycle Management System

ExpiryTracker is a Python application for managing, monitoring, and analyzing X.509 digital certificates throughout their lifecycle.

It provides a web dashboard for certificate inventory, live SSL/TLS domain scanning, security analysis with risk scoring, expiration alerts, and downloadable reports.

## ⚡ Quick Start

```bash
git clone https://github.com/mazenalshaer1999/ExpiryTracker.git
cd ExpiryTracker
python -m venv .venv
```

Activate the virtual environment:

```powershell
# Windows
.venv\Scripts\activate
```

```bash
# Linux / macOS
source .venv/bin/activate
```

Install and run:

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

Requires Python 3.11 or later. The SQLite database is created automatically on first run.

## 🔍 Try It Yourself

1. **Scan a healthy site.** Enter `google.com` in the SSL/TLS Domain Scanner. You get the certificate details, SAN list, TLS version, cipher, key and signature analysis, and a risk score.
2. **Scan broken certificates.** These public test sites from [badssl.com](https://badssl.com) show how invalid certificates are handled:
   - `expired.badssl.com` (expired certificate)
   - `self-signed.badssl.com` (self-signed certificate)
   - `wrong.host.badssl.com` (hostname does not match the certificate)

   Each one is read for analysis and reported as high risk, with the verification error shown in the findings.
3. **Upload a certificate.** Run `python generate_certificate.py` to create a test `certificate.pem`, then upload it from the dashboard. It is analyzed and added to the inventory.
4. **Check alerts and reports.** Scanned and uploaded certificates feed the alerts panel. Download the CSV or PDF report from the dashboard.
5. **Run the tests.**

   ```bash
   python -m pytest -q
   ```

## 🚀 Features

### Certificate Management
- Upload and parse X.509 certificates in PEM format.
- Extract Subject, Issuer, Serial Number, and Expiration Date.
- Store certificate records in SQLite and prevent duplicate records.
- Upload size limited to 1 MB to reduce resource consumption.

### SSL/TLS Domain Scanner
- Connect to remote HTTPS servers and inspect their certificates.
- Extract SAN, SHA-256 fingerprint, TLS version, and cipher suite.
- Analyze expired, self-signed, and otherwise untrusted certificates. When verification fails, the certificate is read without verification for analysis only, no data is sent over that connection, and the failure is reported as high risk.
- Save and update scan results.

### Certificate Security Analyzer
- Public key type and size analysis.
- Signature algorithm and hash analysis, including RSA-PSS.
- Basic Constraints, Key Usage, and Extended Key Usage inspection.
- SAN analysis with RFC-style wildcard matching: `*.example.com` covers one label, so `a.b.example.com` does not match.
- Expiry check, risk score, risk level, and itemized findings.

### Lifecycle Monitoring & Alerts
- Identify expired and soon-to-expire certificates.
- Generate Expired, Critical (1 day or less), Urgent (7 days or less), and Warning (30 days or less) alerts.
- Track read and unread alerts and prevent duplicates.

### Reporting
- Export the certificate inventory as CSV.
- Generate PDF security reports with status summary, alerts, and the latest scan's risk assessment.

## 🔒 Security Design

- **SSRF protection:** the scanner resolves the hostname, rejects private, loopback, and other non-public IP addresses, and connects directly to the validated address to reduce DNS rebinding risk.
- **Restricted ports:** only HTTPS ports 443 and 8443 can be scanned, so the tool cannot be used to probe other services.
- **URL validation:** only HTTPS URLs are accepted, and URLs containing credentials are rejected.
- **CSV injection protection:** exported cells that start with `=`, `+`, `-`, or `@` are neutralized so spreadsheets do not execute them.
- **PDF output escaping:** certificate fields are HTML-escaped before they are written to the PDF.
- **Parameterized SQL queries** throughout.
- **Upload limits:** uploaded files are capped at 1 MB and must parse as a valid PEM certificate.

## ⚠️ Known Limitations

- A verification failure is reported as high risk. Its cause can be an expired or self-signed certificate, a hostname mismatch, or an incomplete chain (a server that does not send its intermediate certificate, or a root missing from the local trust store). The error message in the findings shows which one it was.
- Alert thresholds are fixed (30, 7, and 1 days). Certificate lifetimes are getting shorter, so thresholds based on each certificate's lifetime would be a better fit.
- Detailed risk analysis is shown for uploaded certificates and the latest scan only. Historical risk results are not stored.
- Monitoring runs when the dashboard loads, not as a background service.
- The application uses a local single-user SQLite database. It does not renew certificates and is not a replacement for a full PKI management platform or a professional security audit.

## 🛠️ Technologies

| Technology | Purpose |
|---|---|
| Python | Application logic |
| Streamlit | Web dashboard |
| SQLite | Data storage |
| Pandas | Data processing |
| Cryptography | X.509 parsing and analysis |
| ssl / socket | TLS scanning |
| ReportLab | PDF generation |
| Pytest | Automated testing |
| GitHub Actions | Continuous Integration |

## 📁 Project Structure

```text
ExpiryTracker/
├── .github/
│   └── workflows/
│       └── tests.yml
├── .streamlit/
│   └── config.toml
├── app.py                      # Streamlit dashboard
├── database.py                 # Schema creation and migration
├── scanner.py                  # TLS scanner and SSRF protection
├── security_analyzer.py        # Certificate analysis and risk scoring
├── monitor.py                  # Expiry alerts
├── report_generator.py         # CSV and PDF reports
├── generate_certificate.py     # Creates a test certificate
├── test_database.py
├── test_scanner.py
├── test_security_analyzer.py
├── test_monitor.py
├── test_report_generator.py
├── requirements.txt
├── .gitignore
└── README.md
```

## 🧪 Testing and CI

```bash
python -m pytest -q
```

The tests cover certificate analysis, database initialization, scanning, alerts, and report generation. Scanner tests use mocked certificate responses and do not need internet access.

GitHub Actions runs the test suite on every push and pull request, on Python 3.11 and 3.12.

## 🎯 Skills Demonstrated

- Public Key Infrastructure (PKI) and X.509 certificates
- SSL/TLS protocol analysis
- Certificate lifecycle management
- Secure coding: SSRF mitigation, input validation, output escaping
- Python development and SQLite
- Automated testing and Continuous Integration

## 🔮 Future Improvements

- Classify verification errors by cause (incomplete chain versus expired or untrusted) for more accurate risk levels.
- Warning thresholds based on certificate lifetime, for short-lived certificates.
- Email notifications and scheduled background monitoring.
- Persistent history of security analysis results.
- Certificate chain validation and visualization.

## 👨‍💻 Author

**Mazen Alshaer**, Computer Communication Engineer (Informatics Engineering, Homs University, 2026).

Built as a cybersecurity-focused project on digital certificate management, SSL/TLS security, and PKI.

[GitHub](https://github.com/mazenalshaer1999)
<!-- Add your LinkedIn or professional email here -->
