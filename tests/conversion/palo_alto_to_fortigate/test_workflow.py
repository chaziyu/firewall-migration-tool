"""Regression tests for PAN-OS -> FortiGate topology, policy, UTM, and NAT semantics (unified ConversionEngine)."""

from __future__ import annotations

import pytest

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.palo_alto_to_fortigate.planning.source_scope import identity
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


@pytest.fixture(scope="module", autouse=True)
def _register():
    register_builtin_conversion_pairs()
    register_builtin_source_reporters()


def _analyze(xml: str):
    return source_reporters.get("palo_alto").analyze_source(xml)


def _base_options(analysis, **overrides) -> dict:
    scope = next(s for s in analysis.config.scopes if s.kind == "vsys")
    policy_settings = {
        identity(rule, "policy"): {"schedule": "always"}
        for rule in analysis.config.firewall.security_rules
    }
    opts = {
        "source_scope": pan_scope_identity(scope),
        "vdom": "root",
        "interfaces": {"ethernet1/1": "port1", "ethernet1/2": "port2"},
        "zones": {"trust": "inside", "untrust": "outside"},
        "profile": {
            "fortios_version": "7.4.6",
            "operating_mode": "nat",
            "ngfw_mode": "profile-based",
            "nat_mode": "central",
            "vdom_mode": "single",
            "ports": ["port1", "port2"],
        },
        "policy_settings": policy_settings,
    }
    for key, value in overrides.items():
        if key == "profile":
            opts["profile"].update(value)
        else:
            opts[key] = value
    return opts


def _convert(analysis, opts: dict, digest: str = "pan-wf"):
    entry = AnalysisResult(
        evidence_id=f"ev-{digest}",
        source_digest=digest,
        source_name="pan.xml",
        source_vendor="palo_alto",
        analysis=analysis,
    )
    return ConversionEngine(cache=ConversionCache()).convert(
        entry,
        pair_id="palo_alto_to_fortigate",
        scope="full",
        options=opts,
    )


def test_aggregate_vlan_and_loopback_proposals_and_route_nexthop_validation():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1"><aggregate-group>ae1</aggregate-group></entry>
            <entry name="ethernet1/2"><aggregate-group>ae1</aggregate-group></entry>
            <entry name="ethernet1/3"><layer3><ip><entry name="198.51.100.1/24"/></ip></layer3></entry>
          </ethernet>
          <aggregate-ethernet>
            <entry name="ae1">
              <layer3>
                <units>
                  <entry name="ae1.100">
                    <tag>100</tag>
                    <ip><entry name="10.100.0.1/24"/></ip>
                  </entry>
                </units>
              </layer3>
            </entry>
          </aggregate-ethernet>
          <loopback>
            <units>
              <entry name="loopback.1"><ip><entry name="10.255.0.1/32"/></ip></entry>
            </units>
          </loopback>
        </interface>
        <virtual-router>
          <entry name="vr1">
            <interface><member>ae1.100</member><member>ethernet1/3</member><member>loopback.1</member></interface>
            <routing-table><ip><static-route>
              <entry name="valid-default"><destination>0.0.0.0/0</destination><nexthop><ip-address>198.51.100.254</ip-address></nexthop><interface>ethernet1/3</interface><admin-dist>10</admin-dist></entry>
              <entry name="unreachable-nh"><destination>172.16.0.0/16</destination><nexthop><ip-address>203.0.113.254</ip-address></nexthop><interface>ethernet1/3</interface><admin-dist>10</admin-dist></entry>
            </static-route></ip></routing-table>
          </entry>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <import><network>
            <interface><member>ae1.100</member><member>ethernet1/3</member><member>loopback.1</member></interface>
            <virtual-router><member>vr1</member></virtual-router>
          </network></import>
          <zone>
            <entry name="lan"><network><layer3><member>ae1.100</member><member>loopback.1</member></layer3></network></entry>
            <entry name="wan"><network><layer3><member>ethernet1/3</member></layer3></network></entry>
          </zone>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    proposed = _convert(analysis, {}, "digest-topo")
    mappings = {field["key"]: field for field in proposed.result["mappings"]}
    assert mappings["interfaces:ethernet1/3"]["status"] == "resolved"
    assert mappings["interfaces:ethernet1/3"]["value"] == "port3"
    assert mappings["interfaces:ethernet1/3"]["provenance"] == "assumption"
    session = _convert(analysis, {
        "interfaces": {"ethernet1/1": "port1", "ethernet1/2": "port2", "ae1": "agg1", "ae1.100": "agg1.100", "ethernet1/3": "port3", "loopback.1": "loop1"},
        "profile": {"ports": ["port1", "port2", "port3"]},
        "routers": {"vr1": 0},
    }, "digest-topo")
    rows = {(i["family"], i["source_name"]): i for i in session.result["items"]}
    assert rows[("interface", "ae1")]["status"] == "converted"
    assert rows[("interface", "ae1.100")]["status"] == "converted"
    assert rows[("interface", "loopback.1")]["status"] == "converted"
    assert rows[("static_route", "valid-default")]["status"] == "converted"
    assert rows[("static_route", "unreachable-nh")]["status"] == "blocked"
    assert "not within a directly connected subnet" in (rows[("static_route", "unreachable-nh")]["reason"] or "")


def test_disjoint_policy_converts_after_blocked_policy_and_intrazone_fallback():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><layer3><ip><entry name="192.0.2.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
        <address>
          <entry name="net_a"><ip-netmask>10.1.0.0/24</ip-netmask></entry>
          <entry name="net_b"><ip-netmask>10.2.0.0/24</ip-netmask></entry>
        </address>
        <service>
          <entry name="svc_ssh"><protocol><tcp><port>22</port></tcp></protocol></entry>
        </service>
        <zone>
          <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
          <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
        </zone>
        <rulebase>
          <security><rules>
            <entry name="blocked_rule_a">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_a</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>web-browsing</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>interzone</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
            <entry name="disjoint_rule_b">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_b</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>svc_ssh</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>interzone</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
            <entry name="overlapping_rule_a">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_a</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>svc_ssh</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
          </rules></security>
        </rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _base_options(analysis, profile={"intrazone_fallback": "generate"})
    session = _convert(analysis, opts, "digest-disjoint")
    policies = {i["source_name"]: i for i in session.result["items"] if i["family"] == "policy"}
    assert policies["blocked_rule_a"]["status"] == "blocked"
    assert policies["disjoint_rule_b"]["status"] == "converted"
    assert policies["overlapping_rule_a"]["status"] == "blocked"
    assert (policies["overlapping_rule_a"]["reason"] or "").startswith("Blocked dependency:")
    assert policies["PAN-Default-trust-Intrazone"]["status"] == "converted"
    assert policies["PAN-Default-untrust-Intrazone"]["status"] == "converted"


def test_intrazone_fallback_blocks_when_preceding_same_zone_rule_is_blocked():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member></interface></network></import>
        <zone><entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
        <rulebase><security><rules>
          <entry name="intra_deny_app">
            <from><member>trust</member></from><to><member>trust</member></to>
            <source><member>any</member></source><destination><member>any</member></destination>
            <source-user><member>any</member></source-user><application><member>ssh</member></application>
            <service><member>any</member></service><category><member>any</member></category>
            <action>drop</action><rule-type>intrazone</rule-type>
            <negate-source>no</negate-source><negate-destination>no</negate-destination>
            <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
          </entry>
        </rules></security></rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _base_options(
        analysis,
        interfaces={"ethernet1/1": "port1"},
        zones={"trust": "inside"},
        profile={"ports": ["port1"], "intrazone_fallback": "generate"},
    )
    session = _convert(analysis, opts, "digest-intra")
    policies = {i["source_name"]: i for i in session.result["items"] if i["family"] == "policy"}
    assert policies["intra_deny_app"]["status"] == "blocked"
    assert policies["PAN-Default-trust-Intrazone"]["status"] == "blocked"
    assert (policies["PAN-Default-trust-Intrazone"]["reason"] or "").startswith("Blocked dependency:")


def test_security_profile_group_decisions_and_utm_rendering():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><layer3><ip><entry name="192.0.2.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
        <zone>
          <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
          <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
        </zone>
        <profiles>
          <virus><entry name="Corp-AV"/></virus>
          <vulnerability><entry name="Corp-Vuln"/></vulnerability>
          <url-filtering><entry name="Corp-URL"/></url-filtering>
        </profiles>
        <profile-group>
          <entry name="Corp-Sec">
            <virus><member>Corp-AV</member></virus>
            <vulnerability><member>Corp-Vuln</member></vulnerability>
            <url-filtering><member>Corp-URL</member></url-filtering>
          </entry>
        </profile-group>
        <rulebase><security><rules>
          <entry name="allow-utm">
            <from><member>trust</member></from><to><member>untrust</member></to>
            <source><member>any</member></source><destination><member>any</member></destination>
            <source-user><member>any</member></source-user><application><member>any</member></application>
            <service><member>any</member></service><category><member>any</member></category>
            <action>allow</action><rule-type>universal</rule-type>
            <negate-source>no</negate-source><negate-destination>no</negate-destination>
            <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            <profile-setting><group><member>Corp-Sec</member></group></profile-setting>
          </entry>
        </rules></security></rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    unmapped = _convert(analysis, _base_options(analysis), "digest-utm-1")
    pol_unmapped = next(i for i in unmapped.result["items"] if i["family"] == "policy")
    assert pol_unmapped["status"] in {"blocked", "needs_input"}

    mapped_opts = _base_options(
        analysis,
        security_profiles={
            "antivirus:Corp-AV": "FG-Corp-AV",
            "vulnerability:Corp-Vuln": "FG-Corp-IPS",
            "url-filtering:Corp-URL": "FG-Corp-Web",
        },
    )
    mapped = _convert(analysis, mapped_opts, "digest-utm-2")
    pol_mapped = next(i for i in mapped.result["items"] if i["family"] == "policy")
    assert pol_mapped["status"] == "converted"
    text = "\n".join(mapped.output.commands)
    assert 'set utm-status "enable"' in text
    assert 'set av-profile "FG-Corp-AV"' in text
    assert 'set ips-sensor "FG-Corp-IPS"' in text
    assert 'set webfilter-profile "FG-Corp-Web"' in text


def test_conflicting_ips_profile_mappings_block_policy():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><layer3><ip><entry name="192.0.2.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
        <zone>
          <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
          <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
        </zone>
        <profile-group>
          <entry name="Corp-Sec">
            <vulnerability><member>Vuln-1</member></vulnerability>
            <spyware><member>Spy-1</member></spyware>
          </entry>
        </profile-group>
        <rulebase><security><rules>
          <entry name="allow-utm">
            <from><member>trust</member></from><to><member>untrust</member></to>
            <source><member>any</member></source><destination><member>any</member></destination>
            <source-user><member>any</member></source-user><application><member>any</member></application>
            <service><member>any</member></service><category><member>any</member></category>
            <action>allow</action><rule-type>universal</rule-type>
            <negate-source>no</negate-source><negate-destination>no</negate-destination>
            <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            <profile-setting><group><member>Corp-Sec</member></group></profile-setting>
          </entry>
        </rules></security></rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _base_options(
        analysis,
        security_profiles={
            "vulnerability:Vuln-1": "IPS-A",
            "anti-spyware:Spy-1": "IPS-B",
        },
    )
    session = _convert(analysis, opts, "digest-ips-conflict")
    pol = next(i for i in session.result["items"] if i["family"] == "policy")
    assert pol["status"] == "blocked"
    assert "Conflicting FortiGate ips-sensor mappings" in (pol["reason"] or "")


def test_unrelated_blocked_snat_does_not_block_disjoint_policy_and_named_pool_converts():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><layer3><ip><entry name="198.51.100.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
        <address>
          <entry name="net_a"><ip-netmask>10.1.0.0/24</ip-netmask></entry>
          <entry name="net_b"><ip-netmask>10.2.0.0/24</ip-netmask></entry>
          <entry name="snat_pool_obj"><ip-netmask>198.51.100.50/32</ip-netmask></entry>
        </address>
        <zone>
          <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
          <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
        </zone>
        <rulebase>
          <nat><rules>
            <entry name="broken-snat-a">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_a</member></source><destination><member>any</member></destination>
              <service>any</service><disabled>no</disabled>
              <source-translation><dynamic-ip><translated-address><member>198.51.100.10</member></translated-address></dynamic-ip></source-translation>
            </entry>
            <entry name="good-snat-b">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_b</member></source><destination><member>any</member></destination>
              <service>any</service><disabled>no</disabled>
              <source-translation><dynamic-ip-and-port><translated-address><member>snat_pool_obj</member></translated-address></dynamic-ip-and-port></source-translation>
            </entry>
          </rules></nat>
          <security><rules>
            <entry name="allow-a">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_a</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
            <entry name="allow-b">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_b</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
          </rules></security>
        </rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _base_options(analysis, profile={"pool_return_routing": "confirmed"})
    session = _convert(analysis, opts, "digest-snat")
    by_name = {(i["family"], i["source_name"]): i for i in session.result["items"]}
    assert by_name[("nat", "broken-snat-a")]["status"] == "blocked"
    assert by_name[("policy", "allow-a")]["status"] == "blocked"
    assert by_name[("nat", "good-snat-b")]["status"] == "converted"
    assert by_name[("ip_pool", "good-snat-b")]["status"] == "converted"
    assert by_name[("policy", "allow-b")]["status"] == "converted"


def test_multiple_dnat_vips_with_port_forwarding_and_mixed_destination_blocker():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="198.51.100.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><layer3><ip><entry name="10.20.20.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
        <address>
          <entry name="pub_web"><ip-netmask>198.51.100.10/32</ip-netmask></entry>
          <entry name="pub_api"><ip-netmask>198.51.100.11/32</ip-netmask></entry>
          <entry name="pub_api_alias"><ip-netmask>198.51.100.11/32</ip-netmask></entry>
        </address>
        <service>
          <entry name="svc_8443"><protocol><tcp><port>8443</port></tcp></protocol></entry>
        </service>
        <zone>
          <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
          <entry name="dmz"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
        </zone>
        <rulebase>
          <nat><rules>
            <entry name="dnat-web">
              <from><member>untrust</member></from><to><member>untrust</member></to>
              <source><member>any</member></source><destination><member>pub_web</member></destination>
              <service>svc_8443</service><disabled>no</disabled>
              <destination-translation><translated-address>10.20.20.10</translated-address><translated-port>443</translated-port></destination-translation>
            </entry>
            <entry name="dnat-api">
              <from><member>untrust</member></from><to><member>untrust</member></to>
              <source><member>any</member></source><destination><member>pub_api</member></destination>
              <service>any</service><disabled>no</disabled>
              <destination-translation><translated-address>10.20.20.11</translated-address></destination-translation>
            </entry>
          </rules></nat>
          <security><rules>
            <entry name="allow-web-vip">
              <from><member>untrust</member></from><to><member>dmz</member></to>
              <source><member>any</member></source><destination><member>pub_web</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>svc_8443</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
            <entry name="allow-api-vip">
              <from><member>untrust</member></from><to><member>dmz</member></to>
              <source><member>any</member></source><destination><member>pub_api_alias</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
            <entry name="allow-mixed-any">
              <from><member>untrust</member></from><to><member>dmz</member></to>
              <source><member>any</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
          </rules></security>
        </rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _base_options(
        analysis,
        zones={"untrust": "outside", "dmz": "dmz"},
        profile={"traffic_baseline": "empty", "vip_arp_reply": "disable"},
    )
    session = _convert(analysis, opts, "digest-dnat")
    by_name = {(i["family"], i["source_name"]): i for i in session.result["items"]}
    assert by_name[("nat", "dnat-web")]["status"] == "converted"
    assert by_name[("nat", "dnat-api")]["status"] == "converted"
    assert by_name[("policy", "allow-web-vip")]["status"] == "converted"
    assert by_name[("policy", "allow-api-vip")]["status"] == "converted"
    assert by_name[("policy", "allow-mixed-any")]["status"] in {"blocked", "needs_input"}
    assert "overlaps multiple destination NAT rules" in (by_name[("policy", "allow-mixed-any")]["reason"] or "")

    direct_xml = xml.replace('<member>pub_api_alias</member></destination>', '<member>10.20.20.10</member></destination>')
    s_direct = _convert(_analyze(direct_xml), opts, "digest-dnat-direct")
    direct = next(i for i in s_direct.result["items"] if i["family"] == "policy" and i["source_name"] == "allow-api-vip")
    assert direct["status"] in {"blocked", "needs_input"}
    assert "translated VIP host" in (direct["reason"] or "")

    shared_host = xml.replace("<translated-address>10.20.20.11</translated-address>", "<translated-address>10.20.20.10</translated-address>")
    s_shared = _convert(_analyze(shared_host), opts, "digest-dnat-shared")
    web_policy = next(i for i in s_shared.result["items"] if i["family"] == "policy" and i["source_name"] == "allow-web-vip")
    assert web_policy["status"] in {"blocked", "needs_input"}
    assert "Multiple VIPs share the mapped host" in (web_policy["reason"] or "")


def test_explicit_no_nat_precedes_overlapping_snat():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network><interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/2"><layer3><ip><entry name="198.51.100.1/24"/></ip></layer3></entry>
      </ethernet></interface></network>
      <vsys><entry name="vsys1">
        <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
        <address>
          <entry name="net_a"><ip-netmask>10.1.0.0/24</ip-netmask></entry>
          <entry name="net_b"><ip-netmask>10.2.0.0/24</ip-netmask></entry>
          <entry name="snat_pool_obj"><ip-netmask>198.51.100.50/32</ip-netmask></entry>
        </address>
        <zone>
          <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
          <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
        </zone>
        <rulebase>
          <nat><rules>
            <entry name="no-nat-a">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_a</member></source><destination><member>any</member></destination>
              <service>any</service><disabled>no</disabled>
            </entry>
            <entry name="good-snat-b">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>any</member></source><destination><member>any</member></destination>
              <service>any</service><disabled>no</disabled>
              <source-translation><dynamic-ip-and-port><translated-address><member>snat_pool_obj</member></translated-address></dynamic-ip-and-port></source-translation>
            </entry>
          </rules></nat>
          <security><rules>
            <entry name="allow-a">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_a</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
            <entry name="allow-b">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>net_b</member></source><destination><member>any</member></destination>
              <source-user><member>any</member></source-user><application><member>any</member></application>
              <service><member>any</member></service><category><member>any</member></category>
              <action>allow</action><rule-type>universal</rule-type>
              <negate-source>no</negate-source><negate-destination>no</negate-destination>
              <disabled>no</disabled><log-start>no</log-start><log-end>yes</log-end>
            </entry>
          </rules></security>
        </rulebase>
      </entry></vsys>
    </entry>
  </devices>
</config>"""
    analysis = _analyze(xml)
    opts = _base_options(analysis, profile={"pool_return_routing": "confirmed", "traffic_baseline": "empty"})
    session = _convert(analysis, opts, "digest-no-nat")
    by_name = {(i["family"], i["source_name"]): i for i in session.result["items"]}
    assert by_name[("nat", "no-nat-a")]["status"] == "converted"
    assert by_name[("nat", "good-snat-b")]["status"] == "converted"
    text = "\n".join(session.output.commands)
    assert 'set nat "disable"' in text
    assert text.index('set nat "disable"') < text.index('set nat "enable"')
