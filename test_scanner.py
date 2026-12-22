
import ssl

import pytest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import scanner


def create_test_certificate(domain):
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, domain)
    ])

    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(domain)
            ]),
            critical=False
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH
            ]),
            critical=False
        )
        .sign(key, hashes.SHA256())
    )

    return certificate


def test_scan_domain_with_mocked_tls(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    domain = "example.com"
    certificate = create_test_certificate(domain)

    certificate_data = certificate.public_bytes(
       Encoding.DER
    )

    monkeypatch.setattr(
    scanner,
    "fetch_certificate",
    lambda domain, port, context: (
        certificate_data,
        "TLSv1.3",
        ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    )
)
    result = scanner.scan_domain(domain)

    assert result["domain"] == domain
    assert result["tls_version"] == "TLSv1.3"
    assert result["san_analysis"]["domain_match"] is True
    assert result["risk_score"] < 100

    scanner.save_certificate(result)

    saved = scanner.sqlite3.connect("certificates.db")
    row = saved.execute(
        "SELECT domain FROM certificates WHERE serial_number = ?",
        (result["serial_number"],)
    ).fetchone()
    saved.close()

    assert row == (domain,)


def test_fetch_certificate_rejects_non_https_ports():
    for port in (22, 3306, 6379):
        with pytest.raises(ValueError):
            scanner.fetch_certificate(
                "example.com", port, ssl.create_default_context()
            )
