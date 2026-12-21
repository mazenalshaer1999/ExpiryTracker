from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    dsa,
    ed25519,
    ed448
)
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm


def dns_name_matches(domain, pattern):
    """A wildcard covers exactly one label, and only the leftmost one."""
    domain = domain.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")

    if pattern.startswith("*."):
        label, _, parent = domain.partition(".")
        return bool(label) and parent == pattern[2:]

    return domain == pattern


def analyze_certificate_security(certificate, domain=None):

    # 1. Public Key Analysis
    public_key = certificate.public_key()

    if isinstance(public_key, rsa.RSAPublicKey):
        key_type = "RSA"
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_type = "ECC"
    elif isinstance(public_key, dsa.DSAPublicKey):
        key_type = "DSA"
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        key_type = "Ed25519"
    elif isinstance(public_key, ed448.Ed448PublicKey):
        key_type = "Ed448"
    else:
        key_type = "Unknown"

    key_size = getattr(public_key, "key_size", None)

    # 2. Signature Analysis
    signature_oid = certificate.signature_algorithm_oid.dotted_string

    signature_algorithms = {
        "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.2.840.113549.1.1.11": "SHA256withRSA",
        "1.2.840.113549.1.1.12": "SHA384withRSA",
        "1.2.840.113549.1.1.13": "SHA512withRSA",
        "1.2.840.10045.4.3.2": "ECDSAwithSHA256",
        "1.2.840.10045.4.3.3": "ECDSAwithSHA384",
        "1.2.840.10045.4.3.4": "ECDSAwithSHA512",
        "1.3.101.112": "Ed25519",
        "1.3.101.113": "Ed448"
    }

    signature_algorithm = signature_algorithms.get(
        signature_oid, f"Unknown ({signature_oid})"
    )

    try:
        hash_algorithm = certificate.signature_hash_algorithm
        hash_name = (
            hash_algorithm.name.upper()
            if hash_algorithm else "N/A"
        )
    except UnsupportedAlgorithm:
        hash_name = "Unsupported"

    # 3. Basic Constraints
    try:
        basic = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value

        basic_constraints = {
            "ca": basic.ca,
            "path_length": basic.path_length
        }

    except x509.ExtensionNotFound:
        basic_constraints = {
            "ca": None,
            "path_length": None
        }

    # 4. Key Usage
    try:
        usage = certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value

        key_usage = []

        usage_fields = {
            "Digital Signature": usage.digital_signature,
            "Content Commitment": usage.content_commitment,
            "Key Encipherment": usage.key_encipherment,
            "Data Encipherment": usage.data_encipherment,
            "Key Agreement": usage.key_agreement,
            "Certificate Signing": usage.key_cert_sign,
            "CRL Signing": usage.crl_sign
        }

        for name, enabled in usage_fields.items():
            if enabled:
                key_usage.append(name)

        if usage.key_agreement:
            if usage.encipher_only:
                key_usage.append("Encipher Only")
            if usage.decipher_only:
                key_usage.append("Decipher Only")

    except x509.ExtensionNotFound:
        key_usage = []

    # 5. Extended Key Usage
    try:
        eku = certificate.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value

        eku_names = {
            x509.oid.ExtendedKeyUsageOID.SERVER_AUTH: "Server Authentication",
            x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH: "Client Authentication",
            x509.oid.ExtendedKeyUsageOID.CODE_SIGNING: "Code Signing",
            x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION: "Email Protection",
            x509.oid.ExtendedKeyUsageOID.TIME_STAMPING: "Time Stamping",
            x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING: "OCSP Signing"
        }

        extended_key_usage = [
            eku_names.get(oid, oid.dotted_string)
            for oid in eku
        ]

    except x509.ExtensionNotFound:
        extended_key_usage = []

    # 6. SAN Analysis
    try:
        san = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value

        san_domains = san.get_values_for_type(x509.DNSName)
        san_ips = [
            str(ip) for ip in san.get_values_for_type(x509.IPAddress)
        ]

    except x509.ExtensionNotFound:
        san_domains = []
        san_ips = []

    san_analysis = {
        "dns_names": san_domains,
        "ip_addresses": san_ips,
        "domain_match": None
    }

    if domain:
        import ipaddress

        try:
            ipaddress.ip_address(domain)
            san_analysis["domain_match"] = domain in san_ips
        except ValueError:
            san_analysis["domain_match"] = any(
                dns_name_matches(domain, name)
                for name in san_domains
            )

    # 7. Risk Assessment
    risk_findings = []
    risk_score = 0

    if certificate.not_valid_after_utc < datetime.now(timezone.utc):
        risk_findings.append("Certificate has expired.")
        risk_score += 50

    if key_type == "RSA" and key_size is not None and key_size < 2048:
        risk_findings.append("RSA key size is below 2048 bits.")
        risk_score += 40

    elif key_type == "ECC" and key_size is not None and key_size < 256:
        risk_findings.append("ECC key size is below 256 bits.")
        risk_score += 40

    elif key_type == "DSA" and key_size is not None and key_size < 2048:
        risk_findings.append("DSA key size is below 2048 bits.")
        risk_score += 40

    if hash_name in ["MD5", "SHA1"]:
        risk_findings.append(f"Weak signature hash algorithm: {hash_name}.")
        risk_score += 40

    if signature_algorithm.startswith("Unknown"):
        risk_findings.append("Unknown signature algorithm.")
        risk_score += 30

    if not san_domains and not san_ips:
        risk_findings.append("Certificate has no Subject Alternative Name.")
        risk_score += 20

    if san_analysis["domain_match"] is False:
        risk_findings.append("Scanned domain does not match certificate SAN.")
        risk_score += 50

    if extended_key_usage and (
        x509.oid.ExtendedKeyUsageOID.SERVER_AUTH not in eku
    ):
        risk_findings.append(
            "Server Authentication is not included in Extended Key Usage."
        )
        risk_score += 30

    if risk_score >= 50:
        risk_level = "High"
    elif risk_score >= 20:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "public_key_type": key_type,
        "public_key_size": key_size,
        "signature_algorithm": signature_algorithm,
        "signature_hash": hash_name,
        "basic_constraints": basic_constraints,
        "key_usage": key_usage,
        "extended_key_usage": extended_key_usage,
        "san_analysis": san_analysis,
        "risk_score": min(risk_score, 100),
        "risk_level": risk_level,
        "risk_findings": risk_findings
    }