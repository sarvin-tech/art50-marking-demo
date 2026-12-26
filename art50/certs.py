"""PUBLIC TEST credentials for the demo. NOT TRUSTED. NOT FOR PRODUCTION.

The keys below are derived from fixed, published seeds, so anybody can
recreate them and sign with them. That is on purpose: it keeps the demo
reproducible and makes it obvious that a signature from this demo proves
nothing about *who* produced a file. A real deployment uses a signing
certificate issued by a certificate authority the client buys from, with the
private key kept in a KMS/HSM.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
from dataclasses import dataclass
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_NAME = "Art50 Marking Demo TEST Root CA (NOT TRUSTED)"
SIGNER_NAME = "Art50 Marking Demo TEST Signer (NOT TRUSTED)"
_NOT_BEFORE = _dt.datetime(2026, 1, 1, tzinfo=_dt.timezone.utc)
_NOT_AFTER = _dt.datetime(2036, 1, 1, tzinfo=_dt.timezone.utc)


def _derive_key(seed: str) -> ec.EllipticCurvePrivateKey:
    n = int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big")
    # keep the scalar inside the P-256 group order
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return ec.derive_private_key((n % (order - 1)) + 1, ec.SECP256R1())


@dataclass(frozen=True)
class TestCredentials:
    ca_key: ec.EllipticCurvePrivateKey
    ca_cert: x509.Certificate
    signer_key: ec.EllipticCurvePrivateKey
    signer_cert: x509.Certificate

    @property
    def chain_pem(self) -> bytes:
        """Signer cert followed by the CA cert, as C2PA expects."""
        return self.signer_cert.public_bytes(serialization.Encoding.PEM) + self.ca_cert.public_bytes(
            serialization.Encoding.PEM
        )

    @property
    def signer_key_pem(self) -> bytes:
        return self.signer_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @property
    def ca_public_fingerprint(self) -> str:
        return public_key_fingerprint(self.ca_cert.public_key())


def public_key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


@lru_cache(maxsize=1)
def test_credentials() -> TestCredentials:
    ca_key = _derive_key("art50-marking-demo/test-ca/v1")
    signer_key = _derive_key("art50-marking-demo/test-signer/v1")

    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Art50 Marking Demo (test only)"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(0x50A1)
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    signer_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, SIGNER_NAME),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Art50 Marking Demo (test only)"),
        ]
    )
    signer_cert = (
        x509.CertificateBuilder()
        .subject_name(signer_subject)
        .issuer_name(ca_subject)
        .public_key(signer_key.public_key())
        .serial_number(0x50A2)
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(signer_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return TestCredentials(ca_key, ca_cert, signer_key, signer_cert)
