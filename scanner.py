import socket
import ssl
import sqlite3
import json
import ipaddress
from datetime import datetime, timezone
from database import init_db
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from security_analyzer import analyze_certificate_security




ALLOWED_PORTS = (443, 8443)


def fetch_certificate(domain, port, context):
    port = int(port)

    # Only standard HTTPS ports, so the scanner cannot be used
    # to probe arbitrary services on other hosts
    if port not in ALLOWED_PORTS:
        raise ValueError(
            "Only HTTPS ports 443 and 8443 can be scanned."
        )

    # Resolve the hostname before connecting
    try:
        addresses = socket.getaddrinfo(
            domain,
            port,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror as error:
        raise ValueError(f"Unable to resolve domain: {error}")

    if not addresses:
        raise ValueError("No IP addresses found for this domain.")

    # Reject the domain if any resolved IP is not public
    for address_info in addresses:
        ip = ipaddress.ip_address(
            address_info[4][0].split("%")[0]
        )

        if not ip.is_global:
            raise ValueError(
                "Scanning private or non-public IP addresses is not allowed."
            )

    # Connect directly to the validated IP addresses
    last_error = None

    for family, socktype, proto, _, sockaddr in addresses:
        try:
            with socket.socket(family, socktype, proto) as connection:
                connection.settimeout(10)
                connection.connect(sockaddr)

                with context.wrap_socket(
                    connection,
                    server_hostname=domain
                ) as tls_connection:
                    return (
                        tls_connection.getpeercert(binary_form=True),
                        tls_connection.version(),
                        tls_connection.cipher()
                    )

        except OSError as error:
            last_error = error

    if last_error:
        raise last_error

    raise ValueError("Unable to establish a TLS connection.")



def scan_domain(domain, port=443):
    verification_error = None

    try:
        # First try a fully verified connection
        certificate_data, tls_version, cipher = fetch_certificate(
            domain, port, ssl.create_default_context()
        )

    except ssl.SSLCertVerificationError as error:
        verification_error = error.verify_message

        # Verification is disabled ONLY to read the bad certificate
        # for analysis. No data is sent over this connection.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        certificate_data, tls_version, cipher = fetch_certificate(
            domain, port, context
        )

    # Load the certificate
    certificate = x509.load_der_x509_certificate(certificate_data)

    # Analyze certificate security
    security_analysis = analyze_certificate_security(
        certificate, domain
    )

    # Extract certificate information
    subject = certificate.subject.rfc4514_string()
    issuer = certificate.issuer.rfc4514_string()

    serial_number = str(certificate.serial_number)

    expiry_date = certificate.not_valid_after_utc
    today = datetime.now(timezone.utc)

    days_remaining = (expiry_date - today).days

    # Extract Subject Alternative Names
    try:
        san_extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        san_domains = san_extension.value.get_values_for_type(
            x509.DNSName
        )

    except x509.ExtensionNotFound:
        san_domains = []

    # Calculate SHA-256 fingerprint
    fingerprint = certificate.fingerprint(
        hashes.SHA256()
    ).hex()

    if verification_error:
        security_analysis["risk_findings"].insert(
            0, f"Certificate verification failed: {verification_error}."
        )
        security_analysis["risk_score"] = min(
            security_analysis["risk_score"] + 50, 100
        )
        security_analysis["risk_level"] = "High"

    return {
        "domain": domain,
        "subject": subject,
        "issuer": issuer,
        "serial_number": serial_number,
        "expiry_date": expiry_date.isoformat(),
        "days_remaining": days_remaining,
        "san_domains": san_domains,
        "fingerprint": fingerprint,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else "Unknown",
        "public_key_type": security_analysis["public_key_type"],
        "public_key_size": security_analysis["public_key_size"],
        "signature_algorithm": security_analysis["signature_algorithm"],
        "signature_hash": security_analysis["signature_hash"],

        "basic_constraints": security_analysis["basic_constraints"],
        "key_usage": security_analysis["key_usage"],
        "extended_key_usage": security_analysis["extended_key_usage"],

        "san_analysis": security_analysis["san_analysis"],

        "risk_score": security_analysis["risk_score"],
        "risk_level": security_analysis["risk_level"],
        "risk_findings": security_analysis["risk_findings"],
    }


def save_certificate(result):

    init_db()
    connection = sqlite3.connect("certificates.db")
    cursor = connection.cursor()

    # Determine certificate status
    days = result["days_remaining"]

    if days < 0:
        status = "Expired"
    elif days <= 30:
        status = "Expiring Soon"
    else:
        status = "Valid"

    # Save or update certificate
    cursor.execute("""
        INSERT INTO certificates (
            subject, issuer, serial_number,
            expiry_date, days_remaining, status,
            domain, san_domains, fingerprint,
            tls_version, cipher, last_scanned
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        ON CONFLICT(serial_number) DO UPDATE SET
            subject = excluded.subject,
            issuer = excluded.issuer,
            expiry_date = excluded.expiry_date,
            days_remaining = excluded.days_remaining,
            status = excluded.status,
            domain = excluded.domain,
            san_domains = excluded.san_domains,
            fingerprint = excluded.fingerprint,
            tls_version = excluded.tls_version,
            cipher = excluded.cipher,
            last_scanned = excluded.last_scanned
    """, (
        result["subject"],
        result["issuer"],
        result["serial_number"],
        result["expiry_date"],
        days,
        status,
        result["domain"],
        json.dumps(result["san_domains"]),
        result["fingerprint"],
        result["tls_version"],
        result["cipher"],
        datetime.now(timezone.utc).isoformat()
    ))

    connection.commit()
    connection.close()


def save_uploaded_certificate(certificate):
    """Save an uploaded certificate. Never overwrites an existing record."""
    try:
        san = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []

    common_names = certificate.subject.get_attributes_for_oid(
        x509.NameOID.COMMON_NAME
    )
    subject = certificate.subject.rfc4514_string()

    if san:
        name = san[0]
    elif common_names:
        name = common_names[0].value
    else:
        name = subject or "Unknown"

    expiry_date = certificate.not_valid_after_utc
    days = (expiry_date - datetime.now(timezone.utc)).days

    if days < 0:
        status = "Expired"
    elif days <= 30:
        status = "Expiring Soon"
    else:
        status = "Valid"

    init_db()
    connection = sqlite3.connect("certificates.db")

    with connection:
        cursor = connection.execute("""
            INSERT OR IGNORE INTO certificates (
                subject, issuer, serial_number,
                expiry_date, days_remaining, status,
                domain, san_domains, fingerprint,
                tls_version, cipher, last_scanned
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            subject,
            certificate.issuer.rfc4514_string(),
            str(certificate.serial_number),
            expiry_date.isoformat(),
            days,
            status,
            name,
            json.dumps(san),
            certificate.fingerprint(hashes.SHA256()).hex(),
            "N/A (uploaded)",
            "N/A (uploaded)",
            datetime.now(timezone.utc).isoformat()
        ))
        added = cursor.rowcount > 0

    connection.close()

    return added


# Run scanner directly
if __name__ == "__main__":

    domain = input("Enter domain (example: google.com): ").strip()

    try:
        result = scan_domain(domain)

        print("\n--- Certificate Information ---")

        for key, value in result.items():
            print(f"{key}: {value}")

        # Save scan result
        save_certificate(result)
        print("\nCertificate saved to database successfully!")

    except (OSError, ssl.SSLError, ValueError) as error:
        print("Scan failed:", error)
