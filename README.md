
# 🔐 ExpiryTracker
### Digital Certificate Lifecycle Management System

ExpiryTracker is a Python-based application for managing, monitoring, and analyzing digital certificates throughout their lifecycle.

It provides a centralized dashboard for X.509 certificate management, SSL/TLS domain scanning, security analysis, expiration monitoring, alerts, and downloadable reports.

## 🚀 Features

### Certificate Management
- Upload and parse X.509 certificates in PEM format.
- Extract Subject, Issuer, Serial Number, and Expiration Date.
- Store certificate records in SQLite.
- Prevent duplicate certificate records.
- Secure File Upload: Restricts uploaded certificate files to a maximum size of 1 MB to reduce excessive resource consumption.
### SSL/TLS Domain Scanner
- Establish TLS connections to remote domains.
- Retrieve and inspect server certificates.
- Extract SAN, SHA-256 fingerprint, TLS version, and cipher suite.
- Detect certificate verification failures for security analysis.
- Save and update scan results.
- **SSRF Protection:** Validates resolved IP addresses before establishing TLS connections, blocks     private and non-public IP addresses, and connects directly to validated IP addresses to reduce DNS    rebinding risks. 

### Certificate Security Analyzer
- Public key type and size analysis.
- Signature algorithm and hash analysis.
- Basic Constraints and Key Usage inspection.
- Extended Key Usage inspection.
- SAN and domain-name matching.
- Risk score, risk level, and security findings.

### Lifecycle Monitoring & Alerts
- Identify expired and soon-to-expire certificates.
- Generate Expired, Critical, Urgent, and Warning alerts.
- Track read and unread alerts.
- Prevent duplicate alerts.

### Reporting
- Export certificate inventory as CSV.
- Generate PDF security reports.
- Include certificate status summaries and alert information.
- Include the latest scan's risk assessment when available.

## 🛠️ Technologies

| Technology | Purpose |
|---|---|
| Python | Application logic |
| Streamlit | Web dashboard |
| SQLite | Data storage |
| Pandas | Data processing |
| Cryptography | X.509 parsing and analysis |
| SSL/TLS | Domain scanning |
| ReportLab | PDF generation |
| Pytest | Automated testing |
| GitHub Actions | Continuous Integration |

## 📁 Project Structure

```text
ExpiryTracker/
│
├── .github/
│   └── workflows/
│       └── tests.yml
│
├── app.py
├── database.py
├── scanner.py
├── security_analyzer.py
├── monitor.py
├── report_generator.py
│
├── generate_certificate.py
├
├
│
├── test_security_analyzer.py
├── test_database.py
├── test_scanner.py
├── test_monitor.py
├── test_report_generator.py
│
├── requirements.txt
├── .gitignore
└── README.md
├── .streamlit/
│   └── config.toml
```

The SQLite database is generated locally when the application runs and is not included in the repository.

## ⚙️ Installation

### Requirements
- Python 3.10 or later
- Git
- Internet connection for live domain scanning

### 1. Clone the repository

```bash
git clone https://github.com/mazenalshaer1999/ExpiryTracker.git
cd ExpiryTracker
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Windows:

```powershell
.venv\Scripts\activate
```

Linux / macOS:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Run the application

```bash
streamlit run app.py
```

## 🧪 Running Tests

Run the automated test suite:

```bash
python -m pytest -q
```

Tests cover certificate security analysis, database initialization, SSL/TLS scanning, monitoring alerts, and report generation.

Scanner tests use mocked certificate responses and do not require live internet access.

## 🔄 Continuous Integration

GitHub Actions automatically runs the test suite on pushes and pull requests.

The workflow checks the project against supported Python versions.

## 🔒 Security Considerations

ExpiryTracker is an educational and portfolio project demonstrating certificate inspection and monitoring.

- It does not automatically renew certificates.
- Monitoring checks stored certificate expiration dates when the monitoring process runs.
- Detailed risk analysis is currently displayed for uploaded certificates and the latest domain scan; historical risk results are not persisted.
- PDF reports include the latest scan's risk assessment when available.
- The application is not a replacement for a complete PKI management platform or professional security audit.
### SSRF Protection

The domain scanner validates DNS-resolved IP addresses before connecting to a target. It rejects private, loopback, and other non-public IP addresses, and establishes connections directly to validated IP addresses to reduce Server-Side Request Forgery (SSRF) and DNS rebinding risks.
## 🎯 Skills Demonstrated

- Public Key Infrastructure (PKI)
- X.509 Digital Certificates
- SSL/TLS Protocols
- Certificate Lifecycle Management
- Python Development
- Security Analysis
- SQLite Database Management
- Automated Testing
- Continuous Integration

## 🔮 Future Improvements

- Automated email notifications.
- Certificate renewal workflows.
- Scheduled background monitoring.
- Persistent historical security analysis.
- Advanced PKI inventory and reporting.

## 👨‍💻 Author

Developed as a cybersecurity-focused Python project exploring digital certificate management, SSL/TLS security, and PKI concepts.
