from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from security_analyzer import analyze_certificate_security, dns_name_matches


def test_exact_match():
    assert dns_name_matches("Example.com", "example.com")


def test_wildcard_covers_one_label():
    assert dns_name_matches("www.example.com", "*.example.com")
    assert not dns_name_matches("a.b.example.com", "*.example.com")
    assert not dns_name_matches("example.com", "*.example.com")


def test_rsa_pss_is_recognized():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "pss")])
    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .sign(
            key,
            hashes.SHA256(),
            rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()), 32)
        )
    )

    result = analyze_certificate_security(certificate)
    assert result["signature_algorithm"] == "RSASSA-PSS"
