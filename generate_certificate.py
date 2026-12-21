from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding

# Generate a private key
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

# Define certificate information
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "ExpiryTracker Test")
])

# Create the certificate
certificate = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(private_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.now(timezone.utc))
    .not_valid_after(datetime.now(timezone.utc) + timedelta(days=90))
    .sign(private_key, hashes.SHA256())
)

# Save certificate as PEM file
with open("certificate.pem", "wb") as file:
    file.write(certificate.public_bytes(Encoding.PEM))

print("Certificate created successfully!")