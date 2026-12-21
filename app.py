import streamlit as st
from database import init_db
import sqlite3
from datetime import datetime, timezone
from cryptography import x509
from scanner import scan_domain, save_certificate, save_uploaded_certificate
from security_analyzer import analyze_certificate_security
import pandas as pd
from datetime import datetime, timezone
from monitor import monitor_certificates, get_alerts, mark_alert_as_read
from report_generator import generate_csv_report, generate_pdf_report
from urllib.parse import urlsplit


def get_certificates():

    connection = sqlite3.connect("certificates.db")

    query = """
    SELECT
        domain,
        subject,
        issuer,
        serial_number,
        expiry_date,
        fingerprint,
        tls_version,
        cipher,
        last_scanned
    FROM certificates
    WHERE domain IS NOT NULL
    """

    dataframe = pd.read_sql_query(query, connection)

    connection.close()

    return dataframe

# Page configuration
st.set_page_config(
    page_title="ExpiryTracker",
    page_icon="🔐",
    layout="wide"
)

init_db()

# Dashboard title
st.title("🔐 ExpiryTracker")
st.write("Digital Certificate Management System")

# Certificate Monitoring & Alerts
st.divider()

st.subheader("🔔 Certificate Monitoring & Alerts")
alerts = []
try:
    new_alerts = monitor_certificates()
    alerts = get_alerts()

    unread_alerts = [
        alert for alert in alerts if alert[6] == 0
    ]

    alert_col1, alert_col2 = st.columns(2)

    alert_col1.metric("Total Alerts", len(alerts))
    alert_col2.metric("Unread Alerts", len(unread_alerts))

    if new_alerts > 0:
        st.success(f"{new_alerts} new alert(s) generated.")

    if alerts:

        for alert in alerts:

            alert_id = alert[0]
            domain = alert[1]
            alert_type = alert[2]
            message = alert[3]
            expiry_date = alert[4]
            created_at = alert[5]
            is_read = alert[6]

            with st.container(border=True):

                st.write(f"**Domain:** {domain}")
                st.write(f"**Expiry Date:** {expiry_date}")
                st.write(f"**Alert:** {message}")

                if alert_type == "Expired":
                    st.error("Expired Certificate")

                elif alert_type == "Critical":
                    st.error("Critical Alert")

                elif alert_type == "Urgent":
                    st.warning("Urgent Alert")

                else:
                    st.info("Expiration Warning")

                if is_read == 0:

                    if st.button(
                        "Mark as Read",
                        key=f"read_{alert_id}"
                    ):
                        mark_alert_as_read(alert_id)
                        st.rerun()

                else:
                    st.caption("Already read")

    else:
        st.success("No certificate expiration alerts.")

except Exception as error:
    st.error(f"Monitoring error: {error}")


# Retrieve certificates
df = get_certificates()

# Calculate current certificate status
today = datetime.now(timezone.utc)

if not df.empty:

    df["expiry_date"] = pd.to_datetime(
        df["expiry_date"],
        utc=True
    )

    df["days_remaining"] = (
        df["expiry_date"] - today
    ).dt.days

    def get_status(days):

        if days < 0:
            return "Expired"

        elif days <= 30:
            return "Expiring Soon"

        else:
            return "Valid"

    df["status"] = df["days_remaining"].apply(get_status)

# Calculate statistics
total = len(df)

if not df.empty:

    valid = (df["status"] == "Valid").sum()

    expiring = (
        df["status"] == "Expiring Soon"
    ).sum()

    expired = (
        df["status"] == "Expired"
    ).sum()

else:
    valid = 0
    expiring = 0
    expired = 0

# Display dashboard metrics
col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Certificates", total)
col2.metric("Valid", valid)
col3.metric("Expiring Soon", expiring)
col4.metric("Expired", expired)

st.divider()
# Certificate Inventory
st.subheader("Certificate Inventory")

# Filter by certificate status
selected_status = st.selectbox(
    "Filter by Status",
    ["All", "Valid", "Expiring Soon", "Expired"]
)



# Apply filters
filtered_df = df.copy()

if not filtered_df.empty and selected_status != "All":
    filtered_df = filtered_df[
        filtered_df["status"] == selected_status
    ]

# Display inventory
if not filtered_df.empty:

    display_df = filtered_df[
        [
            "domain",
            "subject",
            "issuer",
            "expiry_date",
            "days_remaining",
            "status",
            "tls_version",
            "last_scanned"
        ]
    ].copy()

    display_df["expiry_date"] = (
        display_df["expiry_date"].dt.strftime("%Y-%m-%d")
    )

    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True
    )

else:
    st.info("No certificates found.")

# Upload certificate
st.subheader("Upload New Certificate")

uploaded_file = st.file_uploader(
    "Choose a certificate file",
    type=["pem", "crt"]
)
# Certificate Reports
st.divider()

st.subheader("📊 Certificate Reports")

report_col1, report_col2 = st.columns(2)

with report_col1:

    csv_report = generate_csv_report(df)

    st.download_button(
        label="📥 Download CSV Report",
        data=csv_report,
        file_name="certificate_report.csv",
        mime="text/csv"
    )

with report_col2:

    pdf_report = generate_pdf_report(
    df,
    alerts,
    st.session_state.get("scan_result")
)

    st.download_button(
        label="📄 Download PDF Report",
        data=pdf_report,
        file_name="certificate_security_report.pdf",
        mime="application/pdf"
    )

MAX_CERTIFICATE_SIZE = 1 * 1024 * 1024  # 1 MB

if uploaded_file is not None:

    if uploaded_file.size > MAX_CERTIFICATE_SIZE:

        st.error(
            "File is too large. Maximum allowed size is 1 MB."
        )

    else:

        try:
            certificate = x509.load_pem_x509_certificate(
                uploaded_file.getvalue()
            )

        except ValueError:
            st.error("Invalid or unsupported PEM certificate.")

        else:
            # Refresh the dashboard only when a new record is added
            if save_uploaded_certificate(certificate):
                st.rerun()

            analysis = analyze_certificate_security(certificate)

            st.success("Certificate is saved in the inventory.")
            st.write("**Subject:**", certificate.subject.rfc4514_string())
            st.write("**Issuer:**", certificate.issuer.rfc4514_string())
            st.write("**Expiry Date:**", certificate.not_valid_after_utc.date())
            st.write(
                "**Public Key:**",
                analysis["public_key_type"],
                analysis["public_key_size"] or ""
            )
            st.write("**Signature:**", analysis["signature_algorithm"])
            st.write(
                "**Risk Level:**",
                f"{analysis['risk_level']} ({analysis['risk_score']}/100)"
            )

            for finding in analysis["risk_findings"]:
                st.write(f"- ⚠️ {finding}")


st.divider()

st.subheader("🌐 SSL/TLS Domain Scanner")

website_url = st.text_input(
    "Enter Website URL",
    placeholder="https://www.example.com"
)

if st.button("Scan Domain", key="scan_domain_button"):

    st.session_state.pop("scan_result", None)

    if not website_url.strip():
        st.warning("Please enter a website URL.")

    else:
        try:
            url = website_url.strip()

            # Add HTTPS if no scheme is provided
            if "://" not in url:
                url = "https://" + url

            parsed_url = urlsplit(url)

            if parsed_url.scheme.lower() != "https":
                raise ValueError("Please enter an HTTPS URL.")

            if not parsed_url.hostname:
                raise ValueError("Invalid website URL.")

            if parsed_url.username or parsed_url.password:
                raise ValueError("URLs containing credentials are not allowed.")

            domain = parsed_url.hostname
            port = parsed_url.port or 443

            with st.spinner("Scanning and analyzing certificate..."):

                result = scan_domain(domain, port)

                save_certificate(result)

                st.session_state["scan_result"] = result

            st.rerun()

        except Exception as error:
            st.error(f"Scan failed: {error}")


# Display scan results
if st.session_state.get("scan_result"):

    result = st.session_state["scan_result"]

    st.success("Domain scanned successfully!")

    st.divider()

    st.subheader("📋 Certificate Information")

    col1, col2 = st.columns(2)

    with col1:
        st.write("**Domain:**", result["domain"])
        st.write("**Subject:**", result["subject"])
        st.write("**Issuer:**", result["issuer"])
        st.write("**TLS Version:**", result["tls_version"])

    with col2:
        st.write("**Expiry Date:**", result["expiry_date"])
        st.write("**Days Remaining:**", result["days_remaining"])
        st.write("**Cipher:**", result["cipher"])

    st.write("**SHA-256 Fingerprint:**")
    st.code(result["fingerprint"])

    st.write("**Subject Alternative Names:**")
    st.write(result["san_domains"])

    # Security Analysis
    st.divider()
    st.subheader("🛡️ Certificate Security Analysis")

    # Public Key and Signature
    st.markdown("### 🔑 Public Key & Signature")

    key_col1, key_col2 = st.columns(2)

    with key_col1:
        st.metric("Public Key Type", result["public_key_type"])

        key_size = result["public_key_size"]

        st.metric(
            "Public Key Size",
            f"{key_size} bits" if key_size is not None else "N/A"
        )

    with key_col2:
        st.metric("Signature Algorithm", result["signature_algorithm"])
        st.metric("Signature Hash", result["signature_hash"])

    st.divider()

    # Certificate Extensions
    st.markdown("### 📜 Certificate Extensions")

    basic = result["basic_constraints"]

    if basic["ca"] is None:
        st.write("**Basic Constraints:** Not Present")
    else:
        st.write("**Is CA:**", basic["ca"])
        st.write("**Path Length:**", basic["path_length"])

    st.write("**Key Usage:**")
    if result["key_usage"]:
        for usage in result["key_usage"]:
            st.write(f"- {usage}")
    else:
        st.write("Not Present")

    st.write("**Extended Key Usage:**")
    if result["extended_key_usage"]:
        for usage in result["extended_key_usage"]:
            st.write(f"- {usage}")
    else:
        st.write("Not Present")

    st.divider()

    # SAN Analysis
    st.markdown("### 🌐 Subject Alternative Name (SAN)")

    san = result["san_analysis"]

    st.write("**DNS Names:**")
    if san["dns_names"]:
        st.write(san["dns_names"])
    else:
        st.write("No DNS names found.")

    st.write("**IP Addresses:**")
    if san["ip_addresses"]:
        st.write(san["ip_addresses"])
    else:
        st.write("No IP addresses found.")

    if san["domain_match"] is True:
        st.success("Scanned domain matches the certificate SAN.")
    elif san["domain_match"] is False:
        st.error("Scanned domain does not match the certificate SAN.")
    else:
        st.info("Domain matching was not performed.")

    st.divider()

    # Risk Assessment
    st.markdown("### ⚠️ Security Risk Assessment")

    risk_level = result["risk_level"]

    st.metric(
        "Risk Level",
        risk_level,
        delta=f"Risk Score: {result['risk_score']}/100"
    )

    if risk_level == "High":
        st.error("High risk detected!")
    elif risk_level == "Medium":
        st.warning("Some security concerns were detected.")
    else:
        st.success("No issues detected by the configured security checks.")

    st.write("**Risk Findings:**")

    if result["risk_findings"]:
        for finding in result["risk_findings"]:
            st.write(f"- ⚠️ {finding}")
    else:
        st.write("No risk findings.")
