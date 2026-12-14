from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.source_reporting import source_reporters


def _analyze(xml: str):
    register_builtin_source_reporters()
    return source_reporters.get("palo_alto").analyze_source(xml)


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
    vr = res.config.virtual_routers[0]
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
    gw = res.config.ike_gateways[0]
    assert gw.disabled == "yes"
    assert gw.ike_version == "ikev2"
    assert gw.raw_extra == {}
    unit = res.config.interface_units[0]
    assert unit.comment == "dmz"
    assert unit.adjust_tcp_mss == {"enable": "no"}
    assert unit.raw_extra == {}
    assert res.config.security_rules[0].hip_profiles == ["any"]
    assert res.config.nat_rules[0].group_tag == "gt1"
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
    assert len(res.config.ssl_decrypt_settings) == 1
    assert res.config.ssl_decrypt_settings[0].trusted_root_ca == ["root1"]
    assert len(res.config.certificate_profiles) == 1
    assert len(res.config.gp_app_crypto_profiles) == 1
    for rec in res.config.source_inventory:
        if rec.source_path != "config/devices/entry":
            assert res.accounting.inventory_status(rec) in {"EXTRACTED", "PARTIAL"}, f"{rec.source_path}: {res.accounting.inventory_status(rec)}"
