# 🔐 ExpiryTracker – Digital Certificate Lifecycle Management System

ExpiryTracker is a Python-based application designed to manage, monitor, and analyze digital certificates throughout their lifecycle.

The system provides a centralized dashboard for certificate inventory, SSL/TLS domain scanning, X.509 certificate analysis, expiration monitoring, security alerts, and report generation.

It aims to help identify certificate expiration risks and potential security weaknesses before they affect services.

## 🚀 Key Features

### 1. Certificate Management
- Upload and parse X.509 certificates in PEM format.
- Extract certificate information:
  - Subject
  - Issuer
  - Serial Number
  - Expiration Date
- Store certificate records in an SQLite database.
- Prevent duplicate certificate records.

### 2. SSL/TLS Domain Scanner
- Scan domains using secure SSL/TLS connections.
- Retrieve certificates directly from remote servers.
- Extract:
  - Certificate Subject and Issuer
  - Serial Number
  - Expiration Date
  - Subject Alternative Names (SAN)
  - SHA-256 Fingerprint
  - TLS Version
  - Cipher Suite
- Save and update scan results in the database.

### 3. Certificate Security Analyzer
Analyze certificate configurations and identify potential security risks.

The analyzer checks:
- Public Key Type and Size
- Signature Algorithm and Hash Algorithm
- Basic Constraints
- Key Usage
- Extended Key Usage
- Subject Alternative Names (SAN)
- Domain Name Matching
- Security Risk Assessment

### 4. Certificate Lifecycle Monitoring & Alerts
- Monitor certificate expiration dates.
- Identify expired and soon-to-expire certificates.
- Categorize alerts by severity:
  - Expired
  - Critical
  - Urgent
  - Warning
- Track read and unread alerts.
- Mark alerts as read.
- Prevent duplicate alerts.

### 5. Certificate Reporting & Export
- Export certificate inventory to CSV.
- Generate PDF certificate reports.
- Review certificate information in downloadable reports.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Streamlit | Interactive web dashboard |
| SQLite | Certificate and alert storage |
| Pandas | Data processing and analysis |
| Cryptography | X.509 certificate parsing and analysis |
| SSL / TLS | Secure domain certificate scanning |
| ReportLab | PDF report generation |

## 📁 Project Structure

```text
ExpiryTracker/
│
├── app.py
├── scanner.py
├── monitor.py
├── report_generator.py
├── certificates.db
├── requirements.txt
├── README.md
│
└── .gitignore
```

**Main files:**

- `app.py`: Main Streamlit dashboard and application interface.
- `scanner.py`: SSL/TLS domain scanning and certificate collection.
- `monitor.py`: Certificate expiration monitoring and alert management.
- `report_generator.py`: CSV and PDF report generation.
- `certificates.db`: SQLite database used to store certificate records and alerts.
- `requirements.txt`: Python dependencies.

## ⚙️ Installation & Setup

### Prerequisites

- Python 3.10 or later.
- Git.
- Internet connection for SSL/TLS domain scanning.

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/ExpiryTracker.git
```

```bash
cd ExpiryTracker
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it:

**Windows:**

```powershell
.venv\Scripts\activate
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Application

```bash
streamlit run app.py
```

The application will open in your browser.

## 🖥️ Application Workflow

1. Open the dashboard to review the certificate inventory.
2. Upload an existing X.509 certificate or scan a domain.
3. Review extracted certificate information.
4. Analyze certificate security configurations.
5. Monitor expiration dates and review generated alerts.
6. Export certificate reports in CSV or PDF format.

## 🔒 Security Considerations

ExpiryTracker provides certificate inspection and monitoring capabilities to help identify potential certificate-related risks.

The application does not replace a complete PKI management platform or a comprehensive security audit.

Expiration alerts are generated when the monitoring process runs. The current monitoring implementation checks stored certificate expiration dates and does not automatically renew certificates or send email notifications.

## 🎯 Project Goals

This project demonstrates practical knowledge and skills in:

- Public Key Infrastructure (PKI).
- X.509 Digital Certificates.
- SSL/TLS Protocols.
- Certificate Lifecycle Management.
- Python Development.
- Security Analysis.
- Database Management.
- Interactive Dashboard Development.

## 🔮 Future Improvements

Potential future enhancements include:

- Automated email notifications.
- Certificate renewal reminders and workflows.
- Scheduled background monitoring.
- Persistent storage of detailed security analysis results.
- Advanced PKI inventory and reporting capabilities.

## 👨‍💻 Author

Developed as a cybersecurity-focused Python project to explore digital certificate management, SSL/TLS security, and PKI concepts.
