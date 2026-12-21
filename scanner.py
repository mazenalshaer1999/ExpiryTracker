import socket
import ssl
import sqlite3
import json

from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from security_analyzer import analyze_certificate_security



def scan_domain(domain):

    # Create a secure TLS context
    context = ssl.create_default_context()

    # Connect to the domain on port 443
    with socket.create_connection((domain, 443), timeout=10) as connection:
        

        # Start TLS handshake
        with context.wrap_socket(
            connection,
            server_hostname=domain
        ) as tls_connection:

            # Get the server certificate in DER format
            certificate_data = tls_connection.getpeercert(
                binary_form=True
            )

            # Load the certificate
            certificate = x509.load_der_x509_certificate(
                certificate_data
                
            )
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

            # Get TLS connection information
            tls_version = tls_connection.version()
            cipher = tls_connection.cipher()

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

    connection = sqlite3.connect("certificates.db")
    cursor = connection.cursor()

    # Check existing database columns
    cursor.execute("PRAGMA table_info(certificates)")
    existing_columns = [
        column[1] for column in cursor.fetchall()
    ]

    # Add new columns if they do not exist
    new_columns = {
        "domain": "TEXT",
        "san_domains": "TEXT",
        "fingerprint": "TEXT",
        "tls_version": "TEXT",
        "cipher": "TEXT",
        "last_scanned": "TEXT"
    }

    for column, data_type in new_columns.items():
        if column not in existing_columns:
            cursor.execute(
                f"ALTER TABLE certificates ADD COLUMN {column} {data_type}"
            )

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

    print("Certificate saved to database successfully!")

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
        

    except (OSError, ssl.SSLError, ValueError) as error:
        print("Scan failed:", error)