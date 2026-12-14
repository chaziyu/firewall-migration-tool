"""Cached fixture loading, vendor analysis, and shared test corpus samples."""

from __future__ import annotations

from functools import lru_cache
import io
import zipfile

from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from tests.fixture_paths import (
    FIXTURES_DIR,
    FORTIGATE_FIXTURE,
    FORTIGATE_FIXTURES_DIR,
    FORTIGATE_P0_EDGE_CASES_FIXTURE,
    FORTIGATE_P0_MIGRATION_CRITICAL_FIXTURE,
    PALO_ALTO_FIXTURE,
    VENDOR_FIXTURES,
)


@lru_cache(maxsize=None)
def read_fixture(rel_path: str) -> str:
    """Read and cache a UTF-8 fixture relative to ``tests/fixtures``."""
    return (FIXTURES_DIR / rel_path).read_text(encoding="utf-8")


@lru_cache(maxsize=None)
def get_reporter(vendor: str):
    """Return a registered built-in source reporter for ``vendor``."""
    register_builtin_source_reporters()
    return source_reporters.get(vendor)


@lru_cache(maxsize=None)
def analyze_source_cached(vendor: str, source_text: str):
    """Analyze immutable ``source_text`` once per ``(vendor, source_text)``."""
    return get_reporter(vendor).analyze_source(source_text)


@lru_cache(maxsize=None)
def analyze_fixture_cached(vendor: str, rel_path: str):
    """Load and analyze an immutable fixture file once."""
    return analyze_source_cached(vendor, read_fixture(rel_path))


@lru_cache(maxsize=None)
def build_preview_cached(vendor: str, source_text: str, *, defer_details: bool = False):
    """Build and cache preview payload for immutable ``(vendor, source_text, defer_details)``."""
    analysis = analyze_source_cached(vendor, source_text)
    return get_reporter(vendor).build_preview(analysis, defer_details=defer_details)


def make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    """Build an in-memory ZIP archive from ``{rel_path: bytes}``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


SAMPLE_TSF_TECHSUPPORT = """
> show system info
hostname: PA-820-HQ
model: PA-820
sw-version: 11.1.4-h1
uptime: 10 days, 2:00:00
device-certificate-status: Valid

> show system disk-space
/dev/root  10G  8.5G  1.5G  85% /

> show system resources
Cpu(s): 20.0 us, 5.0 sy, 0.0 ni, 75.0 id
memory utilization: 82.0%

> show running resource-monitor
CPU load sampling by group:
flow_lookup: 92%

> show high-availability all
Local Information:
State: active
Running Configuration: synchronized

> show high-availability state-synchronization
State Synchronization Status: complete

> show system software status
Process pan_dhcpd stopped
"""

SAMPLE_TSF_LOG = "\n".join([
    "date=2026-12-01 time=10:00:00 level=info subtype=vpn vpntunnel=GW1 vpnstate=connected sessionid=s1 srcip=198.51.100.1 dstip=203.0.113.2 msg=\"Tunnel up\" password=supersecret",
    "date=2026-12-01 time=10:05:00 level=info subtype=vpn vpntunnel=GW1 vpnstate=disconnected sessionid=s1 msg=\"Tunnel down\"",
    "2026-12-01 10:06:00 error IKE SA: created 1/1 established 0/1 no proposal chosen",
    "2026-12-01 10:07:00 debug trace_id=t-99 in wan1 -> 192.0.2.1.443 -> 198.51.100.5.51234: tcp syn",
    "2026-12-01 10:07:01 debug 192.0.2.1.443 -> 198.51.100.5.51234: syn",
    "2026-12-01 10:07:02 debug 198.51.100.5.51234 -> 192.0.2.1.443: syn, ack",
    "2026-12-01 10:07:03 debug 192.0.2.1.443 -> 198.51.100.5.51234: ack",
    "Info(12): 12/01/26 10:08:00:123 portal status is connected",
])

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

__all__ = [
    "FIXTURES_DIR",
    "FORTIGATE_FIXTURE",
    "FORTIGATE_FIXTURES_DIR",
    "FORTIGATE_P0_EDGE_CASES_FIXTURE",
    "FORTIGATE_P0_MIGRATION_CRITICAL_FIXTURE",
    "PALO_ALTO_FIXTURE",
    "SAMPLE_FG_RAW",
    "SAMPLE_PA_RAW",
    "SAMPLE_TSF_LOG",
    "SAMPLE_TSF_TECHSUPPORT",
    "VENDOR_FIXTURES",
    "analyze_fixture_cached",
    "analyze_source_cached",
    "build_preview_cached",
    "get_reporter",
    "make_zip_bytes",
    "read_fixture",
]
