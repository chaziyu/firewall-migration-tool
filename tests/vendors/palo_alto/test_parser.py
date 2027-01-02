from __future__ import annotations

from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


_PA_PARITY_XML = """<config version="11.1.0" detail-version="11.1.4">
  <devices><entry name="fw">
    <deviceconfig>
      <system>
        <hostname>PA-PARITY</hostname>
        <ip-address>10.1.1.10</ip-address>
        <netmask>255.255.255.0</netmask>
        <speed-duplex>auto</speed-duplex>
        <ipv6-link-local-address>fe80::1/64</ipv6-link-local-address>
        <route>
          <entry name="default"><nexthop><ip-address>10.1.1.1</ip-address></nexthop></entry>
        </route>
      </system>
      <setting>
        <advanced-routing><enable>yes</enable></advanced-routing>
        <management><enable-duplicate-mac-detect>yes</enable-duplicate-mac-detect></management>
      </setting>
      <high-availability>
        <enabled>yes</enabled>
        <group>
          <group-id>5</group-id>
          <peer-ip>169.254.0.2</peer-ip>
          <mode><active-passive/></mode>
        </group>
        <interface><ha1><port>ha1-a</port><ip-address>169.254.0.1</ip-address></ha1></interface>
        <monitoring><link-monitoring><enabled>yes</enabled></link-monitoring></monitoring>
      </high-availability>
    </deviceconfig>
  </entry></devices>
</config>"""

_SECRET_PRESENCE_SOURCE = """<config><shared>
<profiles><vulnerability><entry name='v'><rules><entry name='r'><threat-name>t</threat-name></entry></rules></entry></vulnerability></profiles>
<admin-role><entry name='role'><permissions><entry><channel>web</channel><permission-path>x</permission-path></entry></permissions></entry></admin-role>
<administrators><entry name='admin'><custom-admin-role>role</custom-admin-role><password>secret</password></entry></administrators>
<network><ike><gateway><entry name='gw'><ikev1-crypto-profile>ikec</ikev1-crypto-profile><pre-shared-key>secret</pre-shared-key></entry></gateway>
<crypto-profiles><ike-crypto-profiles><entry name='ikec'><encryption><member>aes</member></encryption></entry></ike-crypto-profiles><ipsec-crypto-profiles><entry name='ipsec-c'><protocol>esp</protocol></entry></ipsec-crypto-profiles></crypto-profiles></ike>
<ipsec>
<entry name='t'><auto-key><ike-gateway><member>gw</member></ike-gateway></auto-key><ipsec-crypto-profile>ipsec-c</ipsec-crypto-profile><manual-key><key>secret</key></manual-key></entry></ipsec></network>
</shared></config>"""


def _analyze(xml: str):
    register_builtin_source_reporters()
    return source_reporters.get("palo_alto").analyze_source(xml)


def test_paloalto_phase2_parity_system_ha_and_device_setup_fields():
    cfg = build_panos_config(_PA_PARITY_XML)

    assert len(cfg.system.system_settings) == 1
    sys_cfg = cfg.system.system_settings[0]
    assert sys_cfg.speed_duplex == "auto"
    assert sys_cfg.ipv6_link_local_address == "fe80::1/64"
    assert sys_cfg.route is not None

    assert len(cfg.system.device_setup_settings) == 1
    setup = cfg.system.device_setup_settings[0]
    assert setup.advanced_routing == {"enable": "yes"}
    assert setup.management is not None

    assert len(cfg.system.ha_configs) == 1
    ha = cfg.system.ha_configs[0]
    assert ha.enabled == "yes"
    assert ha.group is not None and ha.group.get("group-id") == "5"
    assert ha.monitoring == {"link-monitoring": {"enabled": "yes"}}


def test_virtual_router_empty_admin_dists_and_bgp_ospf_accounting():
    xml = """<config><devices><entry name='fw'><network><virtual-router><entry name='default'>
      <admin-dists/><ecmp/>
      <protocol>
        <bgp><enable>yes</enable><routing-options><graceful-restart><enable>yes</enable></graceful-restart></routing-options>
          <redist-rules><entry name='0.0.0.0/0'><enable>yes</enable></entry></redist-rules>
          <peer-group><entry name='pg1'><enable>yes</enable><peer><entry name='p1'><enable>yes</enable></entry></peer></entry></peer-group>
          <policy><import><rules><entry name='r1'><enable>yes</enable><action><allow/></action></entry></rules></import></policy>
        </bgp>
        <ospf><enable>yes</enable>
          <area><entry name='0.0.0.0'><type><normal/></type><interface><entry name='ethernet1/1'/></interface><range><entry name='10.0.0.0/8'><advertise>yes</advertise></entry></range></entry></area>
          <export-rules><entry name='exp1'><new-path-type><ext-2/></new-path-type></entry></export-rules>
        </ospf>
      </protocol>
    </entry></virtual-router></network></entry></devices></config>"""
    res = _analyze(xml)
    assert res.config.extraction_issues == []
    vr = res.config.routing.virtual_routers[0]
    assert vr.admin_dists == {}
    assert vr.ecmp == {}
    assert vr.bgp.routing_options == {"graceful-restart": {"enable": "yes"}}
    assert "routing-options" not in vr.bgp.raw_extra
    for rec in res.config.source_inventory:
        if rec.source_path != "config/devices/entry":
            assert res.accounting.inventory_status(rec) != "SOURCE_ONLY", f"Unexpected SOURCE_ONLY: {rec.source_path}"


def test_ike_gateway_and_rules_and_interfaces_promote_raw_extra():
    xml = """<config><devices><entry name='fw'>
      <network>
        <interface>
          <ethernet><entry name='ethernet1/1'><layer3>
            <adjust-tcp-mss><enable>yes</enable><ipv4-mss-adjustment>1360</ipv4-mss-adjustment></adjust-tcp-mss>
            <units><entry name='ethernet1/1.10'><comment>dmz</comment><adjust-tcp-mss><enable>no</enable></adjust-tcp-mss></entry></units>
          </layer3></entry></ethernet>
          <loopback><units><entry name='loopback.1'><ip><entry name='10.1.1.1/32'/></ip></entry></units></loopback>
        </interface>
        <ike><gateway><entry name='gw1'>
          <disabled>yes</disabled>
          <local-address><interface>ethernet1/1</interface><ip>192.0.2.1/24</ip></local-address>
          <protocol><version>ikev2</version><ikev2><ike-crypto-profile>p1</ike-crypto-profile><dpd><enable>yes</enable></dpd></ikev2></protocol>
          <protocol-common><nat-traversal><enable>yes</enable></nat-traversal><fragmentation><enable>no</enable></fragmentation></protocol-common>
        </entry></gateway></ike>
      </network>
      <vsys><entry name='vsys1'><rulebase>
        <security><rules><entry name='s1' uuid='u1'><hip-profiles><member>any</member></hip-profiles><action>allow</action></entry></rules></security>
        <nat><rules><entry name='n1' uuid='u2'><group-tag>gt1</group-tag></entry></rules></nat>
        <application-override><rules><entry name='a1' uuid='u3'><application>app1</application></entry></rules></application-override>
      </rulebase></entry></vsys>
    </entry></devices></config>"""
    res = _analyze(xml)
    gw = res.config.vpn.ike_gateways[0]
    assert gw.disabled == "yes"
    assert gw.ike_version == "ikev2"
    assert gw.raw_extra == {}
    unit = res.config.network.interface_units[0]
    assert unit.comment == "dmz"
    assert unit.adjust_tcp_mss == {"enable": "no"}
    assert unit.raw_extra == {}
    assert res.config.firewall.security_rules[0].hip_profiles == ["any"]
    assert res.config.nat.rules[0].group_tag == "gt1"
    app_rec = next(r for r in res.config.source_inventory if r.name == "a1")
    assert res.accounting.inventory_status(app_rec) == "EXTRACTED"
    lb_ip = next(r for r in res.config.source_inventory if r.name == "10.1.1.1/32")
    assert res.accounting.inventory_status(lb_ip) == "EXTRACTED"


def test_ssl_decrypt_cert_profile_gp_app_crypto_and_ha_active_active():
    xml = """<config>
      <shared>
        <ssl-decrypt><forward-trust-certificate><rsa>trust-ca</rsa></forward-trust-certificate><trusted-root-CA><member>root1</member></trusted-root-CA><ssl-exclude-cert><entry name='ex1'><exclude>yes</exclude></entry></ssl-exclude-cert></ssl-decrypt>
        <certificate-profile><entry name='cp1'><use-ocsp>yes</use-ocsp><CA><entry name='ca1'><name>ca1</name></entry></CA></entry></certificate-profile>
      </shared>
      <devices><entry name='fw'>
        <network><ike><crypto-profiles><global-protect-app-crypto-profiles><entry name='gp-crypto'><encryption><member>aes-256-cbc</member></encryption><authentication><member>sha256</member></authentication></entry></global-protect-app-crypto-profiles></crypto-profiles></ike></network>
        <deviceconfig><high-availability><group><mode><active-active><virtual-address><entry name='ethernet1/1'><ip><entry name='10.0.0.1/24'/></ip></entry></virtual-address></active-active></mode></group></high-availability></deviceconfig>
      </entry></devices>
    </config>"""
    res = _analyze(xml)
    assert len(res.config.security.ssl_decrypt_settings) == 1
    assert res.config.security.ssl_decrypt_settings[0].trusted_root_ca == ["root1"]
    assert len(res.config.certificates.certificate_profiles) == 1
    assert len(res.config.vpn.globalprotect_app_crypto_profiles) == 1
    for rec in res.config.source_inventory:
        if rec.source_path != "config/devices/entry":
            assert res.accounting.inventory_status(rec) in {"EXTRACTED", "PARTIAL"}, f"{rec.source_path}: {res.accounting.inventory_status(rec)}"


def test_phase1_extracts_typed_references_and_secret_presence_only():
    config = build_panos_config(_SECRET_PRESENCE_SOURCE)
    derived = build_semantic_test_view(config)
    assert not config.unknown_paths
    assert config.system.administrators[0].password_configured is True
    assert config.vpn.ike_gateways[0].pre_shared_key_configured is True
    assert config.vpn.ipsec_tunnels[0].manual_key_configured is True
    assert "secret" not in config.model_dump_json()
    assert {item.status for item in derived.reference_resolutions} == {"RESOLVED"}

    result = PaloAltoSourceReporter().analyze_source(_SECRET_PRESENCE_SOURCE)
    output = BytesIO()
    PaloAltoSourceReporter().export_excel(result, output)
    workbook = load_workbook(BytesIO(output.getvalue()), data_only=True)
    admin_headers = {cell.value: cell.column for cell in workbook["Administrators"][3]}
    assert workbook["Administrators"].cell(4, admin_headers["Password Configured"]).value is True
    assert not any("unresolved PAN-OS reference" in str(cell.value) for row in workbook["Config Findings"] for cell in row)
    coverage = workbook["Extraction Coverage"]
    assert any("ike_crypto_profile" in str(cell.value) for row in coverage for cell in row)
    assert any("ipsec_crypto_profile" in str(cell.value) for row in coverage for cell in row)


def test_server_profile_compat_paths_extract_to_typed_collections():
    xml = """<config><shared>
      <server-profile>
        <syslog><entry name='sys-1'><server><entry name='s1'><server>192.0.2.10</server><port>514</port></entry></server></entry></syslog>
        <email><entry name='mail-1'><server><entry name='m1'><gateway>192.0.2.20</gateway></entry></server></entry></email>
        <snmptrap><entry name='snmp-1'><version><v2c><server><entry name='t1'><manager>192.0.2.30</manager></entry></server></v2c></version></entry></snmptrap>
        <http><entry name='http-1'><server><entry name='h1'><address>192.0.2.40</address></entry></server></entry></http>
      </server-profile>
    </shared></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(xml)
    config = analysis.config
    assert [x.name for x in config.logging.syslog_server_profiles] == ["sys-1"]
    assert [x.name for x in config.logging.email_server_profiles] == ["mail-1"]
    assert [x.name for x in config.logging.snmp_trap_server_profiles] == ["snmp-1"]
    assert [x.name for x in config.logging.http_server_profiles] == ["http-1"]
    assert analysis.accounting.source_domains["syslog_server_profile_compat"] == 1
    assert analysis.accounting.extracted_domains["syslog_server_profile_compat"] == 1


def test_external_zone_and_sctp_service_are_extracted():
    xml = """<config><shared>
      <zone><entry name='ext-zone'><network><external><member>ethernet1/1</member></external></network></entry></zone>
      <service><entry name='diam'><protocol><sctp><port>3868</port><source-port>1024-65535</source-port></sctp></protocol></entry></service>
    </shared></config>"""
    config = build_panos_config(xml)
    zone = config.network.zones[0]
    assert zone.network_type == "external"
    assert zone.members == ["ethernet1/1"]
    assert {"network_type", "members"} <= zone.explicit_fields

    svc = config.objects.services[0]
    assert svc.sctp is not None
    assert svc.sctp.port == "3868"
    assert svc.sctp.source_port == "1024-65535"
    assert "sctp" in svc.explicit_fields


def test_qos_action_class_and_dos_nested_from_to_and_interface_mgmt_fallback():
    xml = """<config><devices><entry name='fw'>
      <network>
        <profiles><interface-management-profile><entry name='mgmt-https'><https>yes</https></entry></interface-management-profile></profiles>
        <interface>
          <ethernet>
            <entry name='ethernet1/1'>
              <link-state>up</link-state>
              <layer3>
                <interface-management-profile>mgmt-https</interface-management-profile>
                <ip><entry name='198.51.100.1/24'/></ip>
                <units><entry name='ethernet1/1.10'><ip><entry name='10.10.10.1/24'/></ip></entry></units>
              </layer3>
            </entry>
            <entry name='ethernet1/2'><interface-management-profile>mgmt-https</interface-management-profile></entry>
          </ethernet>
        </interface>
      </network>
      <vsys><entry name='vsys1'>
        <zone><entry name='untrust'><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
        <rulebase>
          <qos><rules><entry name='qos-action'><action><class>5</class></action></entry></rules></qos>
          <dos><rules><entry name='dos-nested'>
            <from><zone><member>untrust</member></zone><interface><member>ethernet1/1</member></interface></from>
            <to><interface><member>ethernet1/2</member></interface></to>
          </entry></rules></dos>
          <nat><rules><entry name='disabled-nat'><disabled>yes</disabled><from><member>untrust</member></from><to><member>untrust</member></to></entry></rules></nat>
        </rulebase>
      </entry></vsys>
    </entry></devices></config>"""
    config = build_panos_config(xml)
    derived = build_semantic_test_view(config)

    assert config.firewall.qos_rules[0].qos_class == "5"
    assert "qos_class" in config.firewall.qos_rules[0].explicit_fields

    dos = config.firewall.dos_rules[0]
    assert dos.from_zones == ["untrust"]
    assert dos.from_interfaces == ["ethernet1/1"]
    assert dos.to_interfaces == ["ethernet1/2"]
    assert dos.to_zones is None
    assert "to_zones" not in dos.explicit_fields

    eth2 = next(i for i in config.network.interfaces if i.name == "ethernet1/2")
    assert eth2.management_profile == "mgmt-https"
    assert "management_profile" in eth2.explicit_fields

    topo = {item.interface: item for item in derived.interface_topology}
    assert topo["ethernet1/1"].ipv4_addresses == ("198.51.100.1/24",)
    assert topo["ethernet1/1"].link_state == "up"
    assert topo["ethernet1/1"].management_profile == "mgmt-https"
    assert topo["ethernet1/1.10"].ipv4_addresses == ("10.10.10.1/24",)
    assert topo["ethernet1/1.10"].link_state is None
    assert topo["ethernet1/1.10"].parent_link_state == "up"

    assert derived.nat[0].disabled == "yes"
