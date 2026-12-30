"""Cached fixture loading, vendor analysis, and shared test corpus samples."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import io
import zipfile

from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"

FORTIGATE_FIXTURE = FIXTURES_DIR / "example_fortigate.conf"
FORTIGATE_FIXTURES_DIR = FIXTURES_DIR / "fortigate"
FORTIGATE_P0_MIGRATION_CRITICAL_FIXTURE = (
    FORTIGATE_FIXTURES_DIR / "p0_migration_critical.conf"
)
FORTIGATE_P0_EDGE_CASES_FIXTURE = (
    FORTIGATE_FIXTURES_DIR / "p0_edge_cases.conf"
)
PALO_ALTO_FIXTURE = FIXTURES_DIR / "example_palo_alto.xml"
VENDOR_FIXTURES = {
    "fortigate": FORTIGATE_FIXTURE,
    "palo_alto": PALO_ALTO_FIXTURE,
}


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



FG_PM_PASS_CONF = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
#serial_number=FGT60FTK20000001
config system global
    set hostname "FG-PM-EDGE"
    set timezone 57
    set admin-sport 8443
    set admin-ssh-port 2222
end
config system ntp
    set ntpsync enable
    config ntpserver
        edit 1
            set server "time.cloudflare.com"
        next
    end
end
config system ha
    set mode a-p
    set group-name "PROD-HA"
    set priority 200
    set hbdev "port7" 50
end
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.0.1 255.255.255.0
        set allowaccess https ssh ping
    next
    edit "vlan10"
        set vdom "root"
        set type vlan
        set interface "internal"
        set vlanid 10
        set ip 10.10.10.1 255.255.255.0
    next
    edit "wan1"
        set vdom "root"
        set role wan
        set ip 1.1.1.2 255.255.255.0
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 1.1.1.1
        set device "wan1"
    next
end
config log setting
    set fwpolicy-implicit-log enable
end
config log disk setting
    set status enable
end
config log fortianalyzer2 setting
    set status enable
    set server "10.10.0.50"
end
config log syslogd setting
    set status enable
    set server "10.10.0.51"
end
config vpn ipsec phase1-interface
    edit "hq-vpn"
        set interface "wan1"
        set ike-version 2
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 9.9.9.9
        set psksecret ENC TEST_SECRET
    next
end
config vpn ipsec phase2-interface
    edit "hq-vpn-p2"
        set phase1name "hq-vpn"
        set proposal aes256-sha256
        set dhgrp 14
    next
end
config firewall policy
    edit 1
        set name "VPN_IN"
        set srcintf "hq-vpn"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action accept
    next
end
"""


PA_PM_PASS_XML = """<config version="11.1.0" detail-version="11.1.4">
  <shared>
    <log-settings />
    <server-profile>
      <syslog><entry name="sys1"><server><entry name="s1"><server>10.0.0.5</server></entry></server></entry></syslog>
    </server-profile>
  </shared>
  <devices><entry name="fw">
    <deviceconfig>
      <system>
        <hostname>PA-PM-PASS</hostname>
        <ip-address>10.0.0.10</ip-address>
        <netmask>255.255.255.0</netmask>
        <timezone>Asia/Singapore</timezone>
        <service><disable-http>yes</disable-http><disable-https>no</disable-https><disable-ssh>no</disable-ssh></service>
        <permitted-ip><entry name="10.0.0.0/24"/></permitted-ip>
        <ntp-servers>
          <primary-ntp-server><ntp-server-address>10.0.0.2</ntp-server-address></primary-ntp-server>
          <secondary-ntp-server><ntp-server-address>10.0.0.3</ntp-server-address></secondary-ntp-server>
        </ntp-servers>
      </system>
      <high-availability>
        <enabled>yes</enabled>
        <group>
          <group-id>10</group-id>
          <peer-ip>169.254.1.2</peer-ip>
          <mode><active-active/></mode>
        </group>
        <interface><ha1><port>ha1-a</port><ip-address>169.254.1.1</ip-address></ha1></interface>
      </high-availability>
    </deviceconfig>
    <network>
      <interface><ethernet>
        <entry name="ethernet1/1"><link-state>up</link-state><layer3><ip><entry name="1.1.1.2/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><link-state>down</link-state><layer3><ip><entry name="10.1.1.1/24"/></ip></layer3></entry>
      </ethernet></interface>
      <virtual-router><entry name="default"><interface><member>ethernet1/1</member></interface><routing-table><ip><static-route><entry name="def"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>1.1.1.1</ip-address></nexthop></entry></static-route></ip></routing-table></entry></virtual-router>
    </network>
    <vsys><entry name="vsys1">
      <zone><entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
      <log-settings><profiles><entry name="fwd-prof"/></profiles></log-settings>
    </entry></vsys>
  </entry></devices>
</config>"""


FG_WHERE_USED_SAMPLE = """config system interface
    edit "wan1"
        set vdom "root"
        set ip 203.0.113.10 255.255.255.0
        set role wan
        set status up
    next
    edit "port2"
        set vdom "root"
        set ip 10.10.1.1 255.255.255.0
        set role lan
        set status up
    next
    edit "vpn-hq"
        set vdom "root"
        set type tunnel
        set interface "wan1"
        set status up
    next
    edit "vpn-legacy"
        set vdom "root"
        set type tunnel
        set interface "wan1"
        set status disable
    next
end
config system zone
    edit "VPN-ZONE"
        set interface "vpn-hq"
    next
end
config firewall address
    edit "LAN_HOST_5"
        set subnet 10.10.1.5 255.255.255.255
    next
    edit "LAN_RANGE"
        set type iprange
        set start-ip 10.10.1.10
        set end-ip 10.10.1.20
    next
    edit "REMOTE_NET"
        set subnet 172.16.50.0 255.255.255.0
    next
end
config firewall addrgrp
    edit "GRP_LVL1"
        set member "LAN_HOST_5"
    next
    edit "GRP_LVL2"
        set member "GRP_LVL1"
    next
    edit "GRP_CYCLE_A"
        set member "GRP_CYCLE_B" "LAN_RANGE"
    next
    edit "GRP_CYCLE_B"
        set member "GRP_CYCLE_A"
    next
end
config firewall vip
    edit "VIP_WEB"
        set extip 203.0.113.50
        set mappedip "10.10.1.5"
        set extintf "wan1"
    next
end
config firewall ippool
    edit "SNAT_POOL"
        set startip 10.10.1.100
        set endip 10.10.1.110
    next
end
config vpn ipsec phase1-interface
    edit "vpn-hq"
        set interface "wan1"
        set ike-version 2
        set peertype any
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 198.51.100.1
        set psksecret ENC SUPER_SECRET_FG_PSK
    next
    edit "vpn-legacy"
        set interface "wan1"
        set ike-version 1
        set proposal 3des-md5
        set dhgrp 2
        set remote-gw 198.51.100.2
        set psksecret ENC LEGACY_SECRET_FG_PSK
    next
end
config vpn ipsec phase2-interface
    edit "vpn-hq-p2"
        set phase1name "vpn-hq"
        set proposal aes256-sha256
        set dhgrp 14
        set src-subnet 10.10.1.0 255.255.255.0
        set dst-subnet 172.16.50.0 255.255.255.0
    next
end
config router static
    edit 1
        set dst 172.16.50.0 255.255.255.0
        set device "vpn-hq"
    next
    edit 2
        set dst 10.20.0.0 255.255.0.0
        set gateway 10.10.1.254
        set device "port2"
    next
end
config firewall policy
    edit 10
        set name "Allow-LAN-to-HQ"
        set srcintf "port2"
        set dstintf "VPN-ZONE"
        set srcaddr "GRP_LVL2"
        set dstaddr "REMOTE_NET"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end
"""


PA_WHERE_USED_SAMPLE = """<config version="10.2.0">
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3><ip><entry name="203.0.113.10/24"/></ip></layer3>
            </entry>
          </ethernet>
          <tunnel>
            <units>
              <entry name="tunnel.1">
                <ip><entry name="169.254.1.1/30"/></ip>
              </entry>
              <entry name="tunnel.2"/>
            </units>
          </tunnel>
        </interface>
        <ike>
          <crypto-profiles>
            <ike-crypto-profiles>
              <entry name="STRONG-IKE">
                <encryption><member>aes-256-cbc</member></encryption>
                <hash><member>sha256</member></hash>
                <dh-group><member>group14</member></dh-group>
              </entry>
              <entry name="WEAK-IKE">
                <encryption><member>3des</member></encryption>
                <hash><member>sha1</member></hash>
                <dh-group><member>group2</member></dh-group>
              </entry>
            </ike-crypto-profiles>
            <ipsec-crypto-profiles>
              <entry name="STRONG-IPSEC">
                <esp><encryption><member>aes-256-gcm</member></encryption><authentication><member>sha256</member></authentication></esp>
                <dh-group>group14</dh-group>
              </entry>
              <entry name="WEAK-IPSEC">
                <esp><encryption><member>des</member></encryption><authentication><member>md5</member></authentication></esp>
                <dh-group>group5</dh-group>
              </entry>
            </ipsec-crypto-profiles>
          </crypto-profiles>
          <gateway>
            <entry name="gw-hq">
              <protocol><ikev2><ike-crypto-profile>STRONG-IKE</ike-crypto-profile></ikev2><version>ikev2</version></protocol>
              <authentication><pre-shared-key><key>PA_SECRET_ONE</key></pre-shared-key></authentication>
              <local-address><interface>ethernet1/1</interface></local-address>
              <peer-address><ip>198.51.100.10</ip></peer-address>
            </entry>
            <entry name="gw-legacy">
              <protocol><ikev1><ike-crypto-profile>WEAK-IKE</ike-crypto-profile></ikev1><version>ikev1</version></protocol>
              <authentication><pre-shared-key><key>PA_SECRET_TWO</key></pre-shared-key></authentication>
              <local-address><interface>ethernet1/1</interface></local-address>
              <peer-address><ip>198.51.100.20</ip></peer-address>
            </entry>
          </gateway>
        </ike>
        <tunnel>
          <ipsec>
            <entry name="vpn-pa-hq">
              <auto-key>
                <ike-gateway><entry name="gw-hq"/></ike-gateway>
                <ipsec-crypto-profile>STRONG-IPSEC</ipsec-crypto-profile>
                <proxy-id>
                  <entry name="proxy-1">
                    <local>10.10.1.0/24</local>
                    <remote>172.16.60.0/24</remote>
                  </entry>
                </proxy-id>
              </auto-key>
              <tunnel-interface>tunnel.1</tunnel-interface>
            </entry>
            <entry name="vpn-pa-legacy">
              <disabled>yes</disabled>
              <auto-key>
                <ike-gateway><entry name="gw-legacy"/></ike-gateway>
                <ipsec-crypto-profile>WEAK-IPSEC</ipsec-crypto-profile>
              </auto-key>
              <tunnel-interface>tunnel.2</tunnel-interface>
            </entry>
          </ipsec>
        </tunnel>
        <virtual-router>
          <entry name="default">
            <interface><member>ethernet1/1</member><member>tunnel.1</member></interface>
            <routing-table><ip><static-route>
              <entry name="to-hq">
                <destination>172.16.60.0/24</destination>
                <interface>tunnel.1</interface>
              </entry>
            </static-route></ip></routing-table>
          </entry>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <import><network><interface><member>ethernet1/1</member><member>tunnel.1</member><member>tunnel.2</member></interface></network></import>
          <zone>
            <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="vpn-z"><network><layer3><member>tunnel.1</member></layer3></network></entry>
          </zone>
          <address>
            <entry name="PA_LAN_NET"><ip-netmask>10.10.1.0/24</ip-netmask></entry>
            <entry name="PA_RANGE"><ip-range>10.10.1.50-10.10.1.60</ip-range></entry>
          </address>
          <address-group>
            <entry name="PA_GRP_1"><static><member>PA_LAN_NET</member></static></entry>
            <entry name="PA_GRP_2"><static><member>PA_GRP_1</member></static></entry>
          </address-group>
          <rulebase>
            <security><rules>
              <entry name="allow-vpn-hq">
                <from><member>trust</member></from>
                <to><member>vpn-z</member></to>
                <source><member>PA_GRP_2</member></source>
                <destination><member>any</member></destination>
                <application><member>any</member></application>
                <service><member>application-default</member></service>
                <action>allow</action>
              </entry>
            </rules></security>
            <nat><rules>
              <entry name="accidental-vpn-snat">
                <from><member>trust</member></from>
                <to><member>vpn-z</member></to>
                <source><member>PA_GRP_2</member></source>
                <destination><member>any</member></destination>
                <source-translation><dynamic-ip-and-port><interface-address><interface>tunnel.1</interface></interface-address></dynamic-ip-and-port></source-translation>
              </entry>
            </rules></nat>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>"""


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
    "FG_PM_PASS_CONF",
    "FG_WHERE_USED_SAMPLE",
    "PA_PM_PASS_XML",
    "PA_WHERE_USED_SAMPLE",
    "SAMPLE_TSF_TECHSUPPORT",
    "VENDOR_FIXTURES",
    "analyze_fixture_cached",
    "analyze_source_cached",
    "build_preview_cached",
    "get_reporter",
    "make_zip_bytes",
    "read_fixture",
]
