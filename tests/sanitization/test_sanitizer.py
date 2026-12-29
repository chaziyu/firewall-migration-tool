import pytest

pytestmark = pytest.mark.fallback

from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.sanitization.config_anonymizer import SanitizeOptions, sanitize_config


from tests.support.analysis import SAMPLE_FG_RAW, SAMPLE_PA_RAW


def test_fortigate_secrets_only_preserves_topology_and_scrubs_secrets():
    res = sanitize_config(
        SAMPLE_FG_RAW,
        SanitizeOptions(mode="secrets_only"),
        filename="fg.conf",
    )
    assert res.parser_valid is True
    assert res.warnings == []
    assert res.vendor == "fortigate"

    assert "SH2abcdef1234567890abcdef1234567890" not in res.sanitized_text
    assert "ZZ9911223344556677889900aabbccdd" not in res.sanitized_text
    assert "AAAAbbbbCCCCddddEEEEffff11112222" not in res.sanitized_text
    assert "MIIEowIBAAKCAQEAsecretkeydata12345" not in res.sanitized_text
    assert "SecretSnmpStr!" not in res.sanitized_text
    assert "-----REDACTED PEM-----" in res.sanitized_text
    assert res.counts["secrets"] >= 4
    assert res.counts["certificates"] == 1

    assert "203.10.20.1 255.255.255.0" in res.sanitized_text
    assert "10.20.30.1 255.255.255.0" in res.sanitized_text
    assert "AcmeCorp-HQ-FW" in res.sanitized_text
    assert "FG200FT920999888" in res.sanitized_text
    assert "Circuit ID 99123" in res.sanitized_text


def test_fortigate_full_anonymize_preserves_subnets_and_references():
    register_builtin_source_reporters()
    res = sanitize_config(
        SAMPLE_FG_RAW,
        SanitizeOptions(
            mode="full_anonymize",
            shift_private_ips=False,
            mask_comments=True,
            custom_keywords=("AcmeCorp",),
        ),
        filename="fg.conf",
    )
    assert res.parser_valid is True
    assert res.warnings == []
    assert "198.51.100.1 255.255.255.0" in res.sanitized_text
    assert "198.51.100.2" in res.sanitized_text
    assert "10.20.30.1 255.255.255.0" in res.sanitized_text
    assert 'set hostname "FW-SANITIZED-01"' in res.sanitized_text
    assert "FG200FT920999888" not in res.sanitized_text
    assert "john.doe" not in res.sanitized_text
    assert "Circuit ID 99123" not in res.sanitized_text
    assert "Internal ticket #4412" not in res.sanitized_text
    assert "service.fortiguard.net" in res.sanitized_text
    assert "app.acme.internal" not in res.sanitized_text
    assert "AcmeCorp" not in res.sanitized_text
    assert "ORG-01-App" in res.sanitized_text

    res_priv = sanitize_config(
        SAMPLE_FG_RAW,
        SanitizeOptions(mode="full_anonymize", shift_private_ips=True),
        filename="fg.conf",
    )
    assert "10.20.30.1" not in res_priv.sanitized_text
    assert "255.255.255.0" in res_priv.sanitized_text

    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(res.sanitized_text)
    fg_addrs = {addr.name: addr for addr in analysis.extracted.config.objects.addresses}
    assert fg_addrs["ORG-01-App"].fqdn == "host-01.corp.example.invalid"


def test_fortigate_full_anonymize_rewrites_only_scoped_local_user_references():
    register_builtin_source_reporters()
    source = '''config firewall policy
    edit 1
        set users "alice" "missing-user"
        set groups "staff-group"
    next
end
config firewall proxy-policy
    edit 2
        set users alice
    next
end
config firewall auth-policy
    edit 3
        set users "alice"
    next
end
config user group
    edit staff-group
        set member "alice" "remote-user"
    next
end
config user local
    edit "alice"
        set type password
        set passwd ENC ABCDEF0123456789ABCDEF0123456789
    next
end
config vdom
    edit tenant-a
        config user local
            edit "bob"
            next
        end
        config firewall policy
            edit 4
                set users "alice" "bob"
            next
        end
    next
end
'''
    secrets_only = sanitize_config(source, SanitizeOptions(mode="secrets_only"), vendor="fortigate")
    assert 'set users "alice" "missing-user"' in secrets_only.sanitized_text
    assert "ABCDEF0123456789ABCDEF0123456789" not in secrets_only.sanitized_text

    anonymized = sanitize_config(source, SanitizeOptions(mode="full_anonymize"), vendor="fortigate")
    assert anonymized.parser_valid is True
    assert anonymized.warnings == []
    assert 'edit "user-01"' in anonymized.sanitized_text
    assert 'set users "user-01" "missing-user"' in anonymized.sanitized_text
    assert 'set groups "staff-group"' in anonymized.sanitized_text
    assert 'set member "user-01" "remote-user"' in anonymized.sanitized_text
    assert 'set users "user-01"' in anonymized.sanitized_text
    assert 'set users "alice" "user-02"' in anonymized.sanitized_text

    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(anonymized.sanitized_text)
    assert any(item.reference == "missing-user" for item in analysis.derived.broken_references)


def test_paloalto_secrets_only_and_metadata_preservation():
    res = sanitize_config(
        SAMPLE_PA_RAW,
        SanitizeOptions(mode="secrets_only"),
        filename="pa.xml",
    )
    assert res.parser_valid is True
    assert res.warnings == []
    assert res.vendor == "palo_alto"

    for secret in (
        "$5$supersecrethashvalue123456",
        "SuperSecretIKEKey",
        "PrivateCommString",
        "LdapBindSecret99",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
    ):
        assert secret not in res.sanitized_text

    # PAN-OS 11.1 non-secret metadata stays intact
    assert "<password-label>PIN</password-label>" in res.sanitized_text
    assert "<public-key>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A</public-key>" in res.sanitized_text
    assert "203.10.20.10/29" in res.sanitized_text
    assert "AcmeCorp-PA820" in res.sanitized_text


def test_paloalto_full_anonymize_and_xxe_rejection():
    register_builtin_source_reporters()
    res = sanitize_config(
        SAMPLE_PA_RAW,
        SanitizeOptions(
            mode="full_anonymize",
            mask_comments=True,
            custom_keywords=("AcmeCorp",),
        ),
        filename="pa.xml",
    )
    assert res.parser_valid is True
    assert res.warnings == []
    assert "198.51.100.10/29" in res.sanitized_text
    assert "255.255.255.248" in res.sanitized_text
    assert "<hostname>FW-SANITIZED-01</hostname>" in res.sanitized_text
    assert "012801099887" not in res.sanitized_text
    assert "netops.jane" not in res.sanitized_text
    assert "CHG-7788" not in res.sanitized_text
    assert "ldap.acme.internal" not in res.sanitized_text
    assert "AcmeCorp" not in res.sanitized_text

    reporter = source_reporters.get("palo_alto")
    analysis = reporter.analyze_source(res.sanitized_text)
    assert any(addr.name == "ORG-01-Server" for addr in analysis.config.addresses)

    with pytest.raises(ValueError, match="DTD/entity"):
        sanitize_config(
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><config/>',
            SanitizeOptions(mode="secrets_only"),
            filename="bad.xml",
        )


@pytest.mark.parametrize(
    ("vendor", "filename", "source", "public_ip", "private_ip", "name", "comment"),
    [
        ("fortigate", "fg.conf", SAMPLE_FG_RAW, "203.10.20.1", "10.20.30.1", "AcmeCorp-HQ-FW", "Circuit ID 99123"),
        ("palo_alto", "pa.xml", SAMPLE_PA_RAW, "203.10.20.10", "255.255.255.248", "AcmeCorp-PA820", "CHG-7788"),
        ("cisco_asa", "asa.cfg", "hostname AcmeCorp-ASA\ninterface GigabitEthernet0/0\n nameif outside\n ip address 8.8.4.4 255.255.255.0\n description Customer ticket\n!\nroute outside 10.20.30.0 255.255.255.0 8.8.4.1\n", "8.8.4.4", "10.20.30.0", "AcmeCorp-ASA", "Customer ticket"),
    ],
)
def test_identity_mode_preserves_ips_and_redacts_supported_identifiers(vendor, filename, source, public_ip, private_ip, name, comment):
    result = sanitize_config(
        source,
        SanitizeOptions(mode="identifiers_only", shift_private_ips=True, mask_comments=False, custom_keywords=("AcmeCorp",)),
        filename=filename,
        vendor=vendor,
    )
    assert result.mode == "identifiers_only"
    assert result.parser_valid
    assert result.counts["public_ips"] == result.counts["private_ips"] == 0
    assert "public_ips" not in result.mapping and "private_ips" not in result.mapping
    assert public_ip in result.sanitized_text
    assert private_ip in result.sanitized_text
    assert name not in result.sanitized_text
    assert comment not in result.sanitized_text


def test_identity_numeric_keyword_does_not_rewrite_ipv4_literals():
    source = 'config system interface\n edit "port1"\n set ip 10.20.30.1 255.255.255.0\n next\nend\n'
    result = sanitize_config(source, SanitizeOptions(mode="identifiers_only", custom_keywords=("20",)), vendor="fortigate")
    assert "10.20.30.1 255.255.255.0" in result.sanitized_text
    assert result.counts["private_ips"] == 0
