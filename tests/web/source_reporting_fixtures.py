"""Shared synthetic fixtures for route regressions."""
import io

PALO_SOURCE = '<config><shared><address><entry name="web"><ip-netmask>203.0.113.10</ip-netmask><future-password>palo-web-secret</future-password></entry></address></shared></config>'
FORTIGATE_SOURCE = """config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "web"
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action accept
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
    next
end
"""

FORTIGATE_IPV6_POLICY_SOURCE = """config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall address6
    edit "SRC-V6"
        set ip6 2001:db8:1::/64
    next
    edit "DST-V6"
        set ip6 2001:db8:2::/64
    next
end
config firewall policy
    edit 60
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr6 "SRC-V6"
        set dstaddr6 "DST-V6"
        set service "ALL"
        set schedule always
        set action accept
    next
end
"""


EXCEL_SOURCE_CASES = (
    ("fortigate", FORTIGATE_SOURCE), ("palo_alto", PALO_SOURCE),
)
ALL_VENDOR_SOURCE_CASES = (
    ("fortigate", "fg.conf", FORTIGATE_SOURCE),
    ("palo_alto", "pan.xml", PALO_SOURCE),
    ("checkpoint", "cp.json", '{"format": "checkpoint-export-v1", "responses": []}'),
    ("cisco_asa", "asa.cfg", "hostname asa-gw\ninterface GigabitEthernet0/0\n nameif inside\n"),
    ("cisco_ftd", "ftd.json", '{"format": "cisco-fdm-rest-export-v1", "responses": []}'),
    ("juniper_srx", "srx.txt", "set system host-name srx-gw\nset security zones security-zone trust\n"),
)

def _post(client, path, **fields):
    data = {"source_vendor": "fortigate", **fields}
    if path == "/api/preview" or "file" not in data:
        data["file"] = (io.BytesIO(FORTIGATE_SOURCE.encode()), "source.conf")
    return client.post(path, data=data, content_type="multipart/form-data")

def _test_cert_pem(*, cn: str, days_before: int, days_after: int) -> str:
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_before))
        .not_valid_after(now + timedelta(days=days_after))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{cn}.example.test")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()
