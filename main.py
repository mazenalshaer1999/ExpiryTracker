import sqlite3
from datetime import datetime, timezone
from cryptography import x509

# Connect to database
connection = sqlite3.connect("certificates.db")
cursor = connection.cursor()

# Create table if it does not exist
cursor.execute("""
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    serial_number TEXT UNIQUE NOT NULL,
    expiry_date TEXT NOT NULL,
    days_remaining INTEGER NOT NULL,
    status TEXT NOT NULL
)
""")

# Read certificate
with open("certificate.pem", "rb") as file:
    certificate_data = file.read()

certificate = x509.load_pem_x509_certificate(certificate_data)

# Extract information
subject = certificate.subject.rfc4514_string()
issuer = certificate.issuer.rfc4514_string()
serial_number = str(certificate.serial_number)

expiry_date = certificate.not_valid_after_utc
today = datetime.now(timezone.utc)

days_remaining = (expiry_date - today).days

# Determine certificate status
if days_remaining < 0:
    status = "Expired"
elif days_remaining <= 30:
    status = "Expiring Soon"
else:
    status = "Valid"

# Insert certificate into database
try:
    cursor.execute("""
    INSERT INTO certificates
    (subject, issuer, serial_number, expiry_date, days_remaining, status)
    VALUES (?, ?, ?, ?, ?, ?)
    """, (
        subject,
        issuer,
        serial_number,
        expiry_date.isoformat(),
        days_remaining,
        status
    ))

    connection.commit()
    print("Certificate saved successfully!")

except sqlite3.IntegrityError:
    print("Certificate already exists in database!")

connection.close()