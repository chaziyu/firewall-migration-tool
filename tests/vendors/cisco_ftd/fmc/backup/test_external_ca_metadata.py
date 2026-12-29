from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import _external_ca_metadata


def test_external_ca_projects_public_metadata_without_key_or_certificate_bodies():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example CA")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(42)
            .not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii"))
    result = _external_ca_metadata({"cert": cert, "public_key": "excluded",
                                    "modulus": "excluded", "serial_number": "00 2A"})
    assert result["certificate_metadata"]["is_ca"] is True
    assert result["certificate_metadata"]["serial_hex"] == "2A"
    assert result["serial_number"] == "00 2A"
    assert result["certificate_metadata"]["subject"] == "CN=Example CA"
    assert "excluded" not in repr(result) and "BEGIN CERTIFICATE" not in repr(result)


def test_external_ca_rejects_mixed_or_malformed_pem():
    for cert in ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                 "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                 "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"):
        assert "certificate_metadata" not in _external_ca_metadata({"cert": cert})
