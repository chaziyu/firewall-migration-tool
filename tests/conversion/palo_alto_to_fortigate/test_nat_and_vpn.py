"""Tests for Palo Alto -> FortiGate IPsec VPN, tunnel routes, bidirectional 1:1 NAT, and multi-address pool SNAT."""

from fwmigrate.conversion.palo_alto_to_fortigate.options import FGMigrationOptions
from fwmigrate.conversion.palo_alto_to_fortigate.planner import PaloAltoToFortiGatePlanner
from fwmigrate.conversion.palo_alto_to_fortigate.planning.source_scope import identity
from fwmigrate.conversion.palo_alto_to_fortigate.rendering.renderer import FGCLIRenderer
from fwmigrate.source_reporting import source_reporters
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


def _analyze(xml_text: str):
    return source_reporters.get("palo_alto").analyze_source(xml_text)


def _options(analysis, *, pool_return_routing="confirmed", vip_arp_reply="disable"):
    scope = next(s for s in analysis.config.scopes if s.kind == "vsys")
    policy_settings = {
        identity(rule, "policy"): {
            "schedule": "always",
            "disabled": "no",
            "negate_source": "no",
            "negate_destination": "no",
            "category": "any",
        }
        for rule in analysis.config.firewall.security_rules
    }
    return {
        "source_scope": pan_scope_identity(scope),
        "vdom": "root",
        "interfaces": {"ethernet1/1": "port1", "ethernet1/2": "port2"},
        "zones": {"trust": "inside", "untrust": "outside", "vpn-zone": "vpn_zone"},
        "routers": {"default": 0},
        "profile": {
            "fortios_version": "7.4.6",
            "operating_mode": "nat",
            "ngfw_mode": "profile-based",
            "nat_mode": "central",
            "vdom_mode": "single",
            "traffic_baseline": "empty",
            "ports": ["port1", "port2"],
            "vip_arp_reply": vip_arp_reply,
            "pool_return_routing": pool_return_routing,
        },
        "policy_settings": policy_settings,
    }


def _vpn_xml(*, auth_type="pre-shared-key", peer_type="ip", key_type="auto-key", include_psk="super-secret-psk-999"):
    if auth_type == "pre-shared-key":
        auth_xml = f"<pre-shared-key><key>{include_psk}</key></pre-shared-key>"
    else:
        auth_xml = "<certificate><local-certificate><name>vpn-cert</name></local-certificate></certificate>"

    if peer_type == "ip":
        peer_xml = "<ip>203.0.113.50</ip>"
    else:
        peer_xml = "<fqdn>peer.example.com</fqdn>"

    if key_type == "manual-key":
        key_block = """
                  <manual-key>
                    <local-address><interface>ethernet1/2</interface><ip>198.51.100.1/24</ip></local-address>
                    <peer-address><ip>203.0.113.50</ip></peer-address>
                    <spi><local>0x100</local><remote>0x200</remote></spi>
                    <encryption><algorithm>aes-128-cbc</algorithm></encryption>
                    <authentication><algorithm>sha1</algorithm></authentication>
                  </manual-key>"""
    else:
        key_block = """
                  <auto-key>
                    <ike-gateway><entry name="gw-branch"/></ike-gateway>
                    <ipsec-crypto-profile>ipsec-prof-1</ipsec-crypto-profile>
                    <proxy-id>
                      <entry name="px-lan">
                        <local>10.1.0.0/24</local>
                        <remote>10.2.0.0/24</remote>
                        <protocol><any/></protocol>
                      </entry>
                    </proxy-id>
                  </auto-key>"""

    return f"""<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1"><layer3><ip><entry name="10.1.0.1/24"/></ip></layer3></entry>
            <entry name="ethernet1/2"><layer3><ip><entry name="198.51.100.1/24"/></ip></layer3></entry>
          </ethernet>
          <tunnel><units><entry name="tunnel.1"/></units></tunnel>
        </interface>
        <ike>
          <crypto-profiles>
            <ike-crypto-profiles>
              <entry name="ike-prof-1">
                <encryption><member>aes-256-cbc</member></encryption>
                <hash><member>sha256</member></hash>
                <dh-group><member>group14</member></dh-group>
                <lifetime><seconds>28800</seconds></lifetime>
              </entry>
            </ike-crypto-profiles>
            <ipsec-crypto-profiles>
              <entry name="ipsec-prof-1">
                <esp>
                  <encryption><member>aes-256-cbc</member></encryption>
                  <authentication><member>sha256</member></authentication>
                </esp>
                <dh-group>group14</dh-group>
                <lifetime><seconds>3600</seconds></lifetime>
              </entry>
            </ipsec-crypto-profiles>
          </crypto-profiles>
          <gateway>
            <entry name="gw-branch">
              <protocol>
                <ikev2>
                  <dpd><enable>yes</enable></dpd>
                  <ike-crypto-profile>ike-prof-1</ike-crypto-profile>
                </ikev2>
                <version>ikev2</version>
              </protocol>
              <protocol-common><nat-traversal><enable>yes</enable></nat-traversal></protocol-common>
              <authentication>{auth_xml}</authentication>
              <local-address><interface>ethernet1/2</interface><ip>198.51.100.1/24</ip></local-address>
              <peer-address>{peer_xml}</peer-address>
            </entry>
          </gateway>
        </ike>
        <tunnel>
          <ipsec>
            <entry name="branch-vpn">
              {key_block}
              <tunnel-interface>tunnel.1</tunnel-interface>
            </entry>
          </ipsec>
        </tunnel>
        <virtual-router>
          <entry name="default">
            <interface><member>ethernet1/1</member><member>ethernet1/2</member><member>tunnel.1</member></interface>
            <routing-table><ip><static-route>
              <entry name="to-branch">
                <destination>10.2.0.0/24</destination>
                <interface>tunnel.1</interface>
                <admin-dist>10</admin-dist>
              </entry>
            </static-route></ip></routing-table>
          </entry>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <import><network><interface>
            <member>ethernet1/1</member>
            <member>ethernet1/2</member>
            <member>tunnel.1</member>
          </interface></network></import>
          <zone>
            <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
            <entry name="vpn-zone"><network><layer3><member>tunnel.1</member></layer3></network></entry>
          </zone>
          <address>
            <entry name="LAN_10_1"><ip-netmask>10.1.0.0/24</ip-netmask></entry>
            <entry name="Remote_10_2"><ip-netmask>10.2.0.0/24</ip-netmask></entry>
          </address>
          <rulebase>
            <security>
              <rules>
                <entry name="Allow_VPN">
                  <from><member>trust</member></from>
                  <to><member>vpn-zone</member></to>
                  <source><member>LAN_10_1</member></source>
                  <destination><member>Remote_10_2</member></destination>
                  <application><member>any</member></application>
                  <service><member>any</member></service>
                  <action>allow</action>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>"""


def test_palo_alto_ipsec_vpn_phase1_phase2_zone_route_and_no_secret_leak():
    xml = _vpn_xml()
    analysis = _analyze(xml)
    opts = _options(analysis)
    plan = PaloAltoToFortiGatePlanner().plan(analysis.config, analysis.derived, opts)
    rendered_obj = FGCLIRenderer().render(plan, FGMigrationOptions(**opts))
    rendered = rendered_obj.text

    assert "config vpn ipsec phase1-interface" in rendered
    assert 'edit "branch-vpn"' in rendered
    assert 'set interface "port2"' in rendered
    assert 'set ike-version "2"' in rendered
    assert 'set proposal "aes256-sha256"' in rendered
    assert 'set keylife "28800"' in rendered
    assert 'set keylifeseconds "3600"' in rendered
    assert 'set local-gw "198.51.100.1"' in rendered
    assert 'set remote-gw "203.0.113.50"' in rendered
    assert "config vpn ipsec phase2-interface" in rendered
    assert 'set phase1name "branch-vpn"' in rendered
    assert 'set src-subnet "10.1.0.0" "255.255.255.0"' in rendered
    assert 'set dst-subnet "10.2.0.0" "255.255.255.0"' in rendered
    assert "config system zone" in rendered
    assert 'set interface "branch-vpn"' in rendered
    assert "config router static" in rendered
    assert 'set device "branch-vpn"' in rendered
    assert "config firewall policy" in rendered
    assert "super-secret-psk-999" not in rendered

    p1 = [i for i in plan.items if i.section == "vpn ipsec phase1-interface"]
    p2 = [i for i in plan.items if i.section == "vpn ipsec phase2-interface"]
    assert p1 and not p1[0].reasons
    assert p2 and not p2[0].reasons


def test_palo_alto_ipsec_vpn_fail_closed_cases():
    for kwargs in (
        {"auth_type": "certificate"},
        {"peer_type": "fqdn"},
        {"key_type": "manual-key"},
    ):
        analysis = _analyze(_vpn_xml(**kwargs))
        opts = _options(analysis)
        plan = PaloAltoToFortiGatePlanner().plan(analysis.config, analysis.derived, opts)
        rendered_obj = FGCLIRenderer().render(plan, FGMigrationOptions(**opts))
        p1 = [i for i in plan.items if i.section == "vpn ipsec phase1-interface"]
        assert p1 and p1[0].reasons, kwargs
        p1_rows = [r for r in rendered_obj.report["items"] if r["key"] == p1[0].key]
        assert p1_rows and p1_rows[0]["render_disposition"] == "BLOCK", kwargs


def test_palo_alto_bidirectional_static_nat_and_multi_address_pool_snat():
    xml = """<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <interface><ethernet>
          <entry name="ethernet1/1"><layer3><ip><entry name="10.1.0.1/24"/></ip></layer3></entry>
          <entry name="ethernet1/2"><layer3><ip><entry name="198.51.100.1/24"/></ip></layer3></entry>
        </ethernet></interface>
      </network>
      <vsys>
        <entry name="vsys1">
          <import><network><interface>
            <member>ethernet1/1</member>
            <member>ethernet1/2</member>
          </interface></network></import>
          <zone>
            <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
          </zone>
          <address>
            <entry name="Internal_Web"><ip-netmask>10.1.0.50/32</ip-netmask></entry>
            <entry name="Public_Web"><ip-netmask>198.51.100.50/32</ip-netmask></entry>
            <entry name="LAN_Users"><ip-netmask>10.1.0.0/24</ip-netmask></entry>
            <entry name="SNAT_IP_1"><ip-netmask>198.51.100.60/32</ip-netmask></entry>
            <entry name="SNAT_Range_2"><ip-range>198.51.100.70-198.51.100.75</ip-range></entry>
          </address>
          <rulebase>
            <nat>
              <rules>
                <entry name="BiDir_Web_NAT">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>Internal_Web</member></source>
                  <destination><member>any</member></destination>
                  <service>any</service>
                  <disabled>no</disabled>
                  <source-translation>
                    <static-ip>
                      <translated-address>Public_Web</translated-address>
                      <bi-directional>yes</bi-directional>
                    </static-ip>
                  </source-translation>
                </entry>
                <entry name="Multi_Pool_SNAT">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>LAN_Users</member></source>
                  <destination><member>any</member></destination>
                  <service>any</service>
                  <disabled>no</disabled>
                  <source-translation>
                    <dynamic-ip-and-port>
                      <translated-address>
                        <member>SNAT_IP_1</member>
                        <member>SNAT_Range_2</member>
                      </translated-address>
                    </dynamic-ip-and-port>
                  </source-translation>
                </entry>
              </rules>
            </nat>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _options(analysis)
    plan = PaloAltoToFortiGatePlanner().plan(analysis.config, analysis.derived, opts)
    rendered = FGCLIRenderer().render(plan, FGMigrationOptions(**opts)).text

    # Bidirectional 1:1 static NAT -> one VIP + one one-to-one ippool + one central-snat-map
    assert "config firewall vip" in rendered
    assert 'set extip "198.51.100.50"' in rendered
    assert 'set mappedip "10.1.0.50"' in rendered
    assert 'set type "one-to-one"' in rendered

    # Multi-address dynamic-ip-and-port SNAT -> two overload ippools referenced in central-snat-map
    assert 'set type "overload"' in rendered
    assert 'set startip "198.51.100.60"' in rendered
    assert 'set startip "198.51.100.70"' in rendered
    assert 'set endip "198.51.100.75"' in rendered
    assert "_p0" in rendered and "_p1" in rendered
    assert "config firewall central-snat-map" in rendered

    # Missing pool_return_routing fails closed
    no_ret_opts = _options(analysis, pool_return_routing="unconfirmed")
    no_ret_plan = PaloAltoToFortiGatePlanner().plan(
        analysis.config,
        analysis.derived,
        no_ret_opts,
    )
    nat_items = [i for i in no_ret_plan.items if i.family == "nat"]
    assert nat_items and all(i.reasons for i in nat_items)
    no_ret_report = FGCLIRenderer().render(no_ret_plan, FGMigrationOptions(**no_ret_opts)).report
    nat_rows = [r for r in no_ret_report["items"] if r["family"] == "nat"]
    assert nat_rows and all(r["render_disposition"] == "BLOCK" for r in nat_rows)


def test_vip_overlaps_block_both_rules_and_preserve_disjoint_protocol():
    from fwmigrate.conversion.palo_alto_to_fortigate.models import FGPlannedItem
    from fwmigrate.conversion.palo_alto_to_fortigate.planning.nat import _block_overlapping_vips

    def vip(key, port, protocol):
        return FGPlannedItem(key, "nat", "scope", key, "nat", key, "root", "firewall vip",
            (("extip", ("198.51.100.10",)), ("extintf", ("port2",)), ("portforward", ("enable",)),
             ("protocol", (protocol,)), ("extport", (port,))))

    result = _block_overlapping_vips([vip("a", "80-90", "tcp"), vip("b", "90-100", "tcp"), vip("c", "90-100", "udp")])
    assert result[0].reasons and result[1].reasons
    assert not result[2].reasons


def test_pan_crypto_lifetime_conversion_rejects_out_of_range():
    from types import SimpleNamespace
    from fwmigrate.conversion.palo_alto_to_fortigate.planning.vpn import _lifetime_seconds
    reasons = []
    assert _lifetime_seconds(SimpleNamespace(lifetime_value="8", lifetime_unit="hours"), reasons, "IKE") == 28800
    assert not reasons
    assert _lifetime_seconds(SimpleNamespace(lifetime_value="3", lifetime_unit="days"), reasons, "IKE") is None
    assert reasons
