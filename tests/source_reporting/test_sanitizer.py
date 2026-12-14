import pytest

pytestmark = pytest.mark.fallback

from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.sanitization.config_anonymizer import SanitizeOptions, sanitize_config


SAMPLE_FG_RAW = """#config-version=FG200F-7.2.8-FW-build1639-240101:opmode=0:vdom=0:user=admin
#serial_number=FG200FT920999888
config system global
    set hostname "AcmeCorp-HQ-FW"
    set sn "FG200FT920999888"
end
config system admin
    edit "admin"
        set password ENC SH2abcdef1234567890abcdef1234567890
        set custom-sso-secret ENC ZZ9911223344556677889900aabbccdd
    next
    edit "john.doe"
        set password ENC SH2zyxwvuts9876543210zyxwvuts987654
    next
end
config system snmp community
    edit 1
        set name "SecretSnmpStr!"
    next
end
config system interface
    edit "wan1"
        set ip 203.10.20.1 255.255.255.0
        set allowaccess ping
        set role wan
    next
    edit "lan1"
        set ip 10.20.30.1 255.255.255.0
        set role lan
    next
end
config vpn certificate local
    edit "vpn_cert"
        set private-key "-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAsecretkeydata12345
MIIEowIBAAKCAQEAsecretkeydata67890
-----END RSA PRIVATE KEY-----"
    next
end
config vpn ipsec phase1-interface
    edit "Branch-VPN"
        set remote-gw 203.10.20.2
        set psksecret ENC AAAAbbbbCCCCddddEEEEffff11112222
    next
end
config firewall address
    edit "AcmeCorp-App"
        set type fqdn
        set fqdn "app.acme.internal"
        set comment "Circuit ID 99123
Owner: Alice"
    next
    edit "FGD-Update"
        set type fqdn
        set fqdn "service.fortiguard.net"
    next
end
config firewall policy
    edit 1
        set name "Allow-AcmeCorp-App"
        set srcintf "lan1"
        set dstintf "wan1"
        set srcaddr "AcmeCorp-App"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
        set comments "Internal ticket #4412"
    next
end
"""

SAMPLE_PA_RAW = """<?xml version="1.0"?>
<config version="11.1.0">
  <mgt-config>
    <users>
      <entry name="admin">
        <phash>$5$supersecrethashvalue123456</phash>
      </entry>
      <entry name="netops.jane">
        <phash>$5$anothersecrethash987654</phash>
      </entry>
    </users>
  </mgt-config>
  <shared>
    <certificate>
      <entry name="gw-cert">
        <public-key>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A</public-key>
        <private-key>-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw
-----END PRIVATE KEY-----</private-key>
      </entry>
    </certificate>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>AcmeCorp-PA820</hostname>
          <serial>012801099887</serial>
          <ip-address>203.10.20.10</ip-address>
          <netmask>255.255.255.248</netmask>
          <snmp-setting>
            <access-setting>
              <version>
                <v2c>
                  <snmp-community-string>
                    <community>PrivateCommString</community>
                  </snmp-community-string>
                </v2c>
              </version>
            </access-setting>
          </snmp-setting>
        </system>
      </deviceconfig>
      <network>
        <ike>
          <gateway>
            <entry name="Branch-GW">
              <authentication>
                <pre-shared-key>
                  <key>SuperSecretIKEKey</key>
                </pre-shared-key>
              </authentication>
            </entry>
          </gateway>
        </ike>
      </network>
      <vsys>
        <entry name="vsys1">
          <address>
            <entry name="AcmeCorp-Server">
              <ip-netmask>203.10.20.10/29</ip-netmask>
              <description>Hosted by AcmeCorp DC team</description>
            </entry>
            <entry name="LDAP-Srv">
              <fqdn>ldap.acme.internal</fqdn>
            </entry>
          </address>
          <server-profile>
            <ldap>
              <entry name="Corp-LDAP">
                <bind-password>LdapBindSecret99</bind-password>
              </entry>
            </ldap>
          </server-profile>
          <global-protect>
            <global-protect-portal>
              <entry name="GP-Portal">
                <portal-config>
                  <client-auth>
                    <entry name="auth1">
                      <password-label>PIN</password-label>
                    </entry>
                  </client-auth>
                </portal-config>
              </entry>
            </global-protect-portal>
          </global-protect>
          <rulebase>
            <security>
              <rules>
                <entry name="Allow-AcmeCorp">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>AcmeCorp-Server</member></source>
                  <destination><member>any</member></destination>
                  <service><member>application-default</member></service>
                  <action>allow</action>
                  <description>Change ticket CHG-7788</description>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""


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
    fg_addrs = {addr.name: addr for addr in analysis.extracted.config.addresses}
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
