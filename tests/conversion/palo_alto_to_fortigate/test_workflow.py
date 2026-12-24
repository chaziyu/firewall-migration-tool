"""Regression tests for PAN-OS -> FortiGate Phases 3-6 improvements."""
from __future__ import annotations

from fwmigrate.conversion.palo_alto_to_fortigate.application import build_review, run_migration_pipeline
from fwmigrate.conversion.palo_alto_to_fortigate.planning.source_scope import identity
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.vendors.palo_alto.source_model import pan_scope_identity


def _analyze(xml: str):
    register_builtin_source_reporters()
    return source_reporters.get("palo_alto").analyze_source(xml)


def _base_options(analysis, **overrides) -> dict:
    scope = next(s for s in analysis.config.scopes if s.kind == "vsys")
    policy_settings = {
        identity(rule, "policy"): {"schedule": "always"}
        for rule in analysis.config.security_rules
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


# ---------------------------------------------------------------------------
# Phase 3: Topology automation (aggregate, VLAN-on-AE, loopback, route checks)
# ---------------------------------------------------------------------------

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
    review = build_review(analysis, {}, "digest-topo")
    opts = review["resolved_options"]
    assert opts["interfaces"]["ethernet1/1"] == "port1"
    assert opts["interfaces"]["ethernet1/2"] == "port2"
    assert opts["interfaces"]["ae1"] == "ae1"
    assert opts["interfaces"]["ae1.100"] == "ae1.100"
    assert opts["interfaces"]["loopback.1"] == "loopback_1"

    rows = {(r["family"], r["source_name"]): r for r in review["draft"]["configuration"]}
    assert rows[("interface", "ae1")]["render_disposition"] == "CREATE"
    assert dict(rows[("interface", "ae1")]["settings"])["type"] == ("aggregate",)
    assert dict(rows[("interface", "ae1")]["settings"])["member"] == ("port1", "port2")
    assert rows[("interface", "ae1.100")]["render_disposition"] == "CREATE"
    assert rows[("interface", "loopback.1")]["render_disposition"] == "CREATE"
    assert dict(rows[("interface", "loopback.1")]["settings"])["type"] == ("loopback",)
    assert rows[("static_route", "valid-default")]["render_disposition"] == "CREATE"
    assert rows[("static_route", "unreachable-nh")]["render_disposition"] == "BLOCK"
    assert any("not within a directly connected subnet" in m for m in rows[("static_route", "unreachable-nh")]["blocking_reasons"])


# ---------------------------------------------------------------------------
# Phase 4: Overlap-aware policy dependencies, rule types, intrazone fallback
# ---------------------------------------------------------------------------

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
    _, rendered, _ = run_migration_pipeline(analysis, opts)
    policies = {r["source_name"]: r for r in rendered.report["items"] if r["family"] == "policy"}

    assert policies["blocked_rule_a"]["render_disposition"] == "BLOCK"
    assert policies["disjoint_rule_b"]["render_disposition"] == "CREATE"
    assert policies["overlapping_rule_a"]["render_disposition"] == "BLOCK"
    assert any(m.startswith("Blocked dependency:") for m in policies["overlapping_rule_a"]["blocking_reasons"])

    assert policies["PAN-Default-trust-Intrazone"]["render_disposition"] == "CREATE"
    assert policies["PAN-Default-untrust-Intrazone"]["render_disposition"] == "CREATE"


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
    _, rendered, _ = run_migration_pipeline(analysis, opts)
    policies = {r["source_name"]: r for r in rendered.report["items"] if r["family"] == "policy"}
    assert policies["intra_deny_app"]["render_disposition"] == "BLOCK"
    assert policies["PAN-Default-trust-Intrazone"]["render_disposition"] == "BLOCK"
    assert any(m.startswith("Blocked dependency:") for m in policies["PAN-Default-trust-Intrazone"]["blocking_reasons"])


# ---------------------------------------------------------------------------
# Phase 5: Security profile mapping
# ---------------------------------------------------------------------------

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
    unmapped = build_review(analysis, _base_options(analysis), "digest-utm-1")
    decision_keys = {d["key"] for d in unmapped["requirements"]["decisions"]}
    assert {
        "security_profiles:antivirus:Corp-AV",
        "security_profiles:vulnerability:Corp-Vuln",
        "security_profiles:url-filtering:Corp-URL",
    } <= decision_keys
    pol = next(r for r in unmapped["draft"]["configuration"] if r["family"] == "policy")
    assert pol["render_disposition"] == "BLOCK"

    mapped_opts = _base_options(
        analysis,
        security_profiles={
            "antivirus:Corp-AV": "FG-Corp-AV",
            "vulnerability:Corp-Vuln": "FG-Corp-IPS",
            "url-filtering:Corp-URL": "FG-Corp-Web",
        },
    )
    _, rendered, _ = run_migration_pipeline(analysis, mapped_opts)
    mapped_pol = next(r for r in rendered.report["items"] if r["family"] == "policy")
    assert mapped_pol["render_disposition"] == "CREATE"
    settings = dict(mapped_pol["settings"])
    assert settings["utm-status"] == ("enable",)
    assert settings["av-profile"] == ("FG-Corp-AV",)
    assert settings["ips-sensor"] == ("FG-Corp-IPS",)
    assert settings["webfilter-profile"] == ("FG-Corp-Web",)
    assert 'set utm-status "enable"' in rendered.text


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
    _, rendered, _ = run_migration_pipeline(analysis, opts)
    pol = next(r for r in rendered.report["items"] if r["family"] == "policy")
    assert pol["render_disposition"] == "BLOCK"
    assert any("Conflicting FortiGate ips-sensor mappings" in m for m in pol["blocking_reasons"])


# ---------------------------------------------------------------------------
# Phase 6: General Central NAT, multiple DNAT VIPs, port-forwarding, overlap
# ---------------------------------------------------------------------------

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
    _, rendered, _ = run_migration_pipeline(analysis, opts)
    by_name = {(r["family"], r["source_name"]): r for r in rendered.report["items"]}

    assert by_name[("nat", "broken-snat-a")]["render_disposition"] == "BLOCK"
    assert by_name[("policy", "allow-a")]["render_disposition"] == "BLOCK"
    assert by_name[("nat", "good-snat-b")]["render_disposition"] == "CREATE"
    assert by_name[("ip_pool", "good-snat-b")]["render_disposition"] == "CREATE"
    assert by_name[("policy", "allow-b")]["render_disposition"] == "CREATE"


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
    _, rendered, _ = run_migration_pipeline(analysis, opts)
    by_name = {(r["family"], r["source_name"]): r for r in rendered.report["items"]}

    web_vip = dict(by_name[("nat", "dnat-web")]["settings"])
    assert by_name[("nat", "dnat-web")]["render_disposition"] == "CREATE"
    assert web_vip["portforward"] == ("enable",)
    assert web_vip["protocol"] == ("tcp",)
    assert web_vip["extport"] == ("8443",)
    assert web_vip["mappedport"] == ("443",)

    assert by_name[("nat", "dnat-api")]["render_disposition"] == "CREATE"
    web_policy = by_name[("policy", "allow-web-vip")]
    assert web_policy["render_disposition"] == "CREATE"
    web_settings = dict(web_policy["settings"])
    assert web_settings["match-vip-only"] == ("enable",)
    translated = next(row for row in rendered.report["items"]
                      if row["family"] == "service" and row["target_name"] == web_settings["service"][0])
    assert dict(translated["settings"])["tcp-portrange"] == ("443", "8443")
    assert translated["key"] in web_policy["dependencies"]
    assert by_name[("policy", "allow-api-vip")]["render_disposition"] == "CREATE"
    assert dict(by_name[("policy", "allow-api-vip")]["settings"])["match-vip-only"] == ("enable",)
    assert by_name[("policy", "allow-mixed-any")]["render_disposition"] == "BLOCK"
    assert any("overlaps multiple destination NAT rules" in m for m in by_name[("policy", "allow-mixed-any")]["blocking_reasons"])

    # A policy intended for direct access to the private host must not also
    # become an unintended allow rule for the translated external VIP.
    direct_xml = xml.replace('<member>pub_api_alias</member></destination>', '<member>10.20.20.10</member></destination>')
    analysis = _analyze(direct_xml)
    _, candidate, _ = run_migration_pipeline(analysis, opts)
    direct = next(row for row in candidate.report["items"]
                  if row["family"] == "policy" and row["source_name"] == "allow-api-vip")
    assert direct["render_disposition"] == "BLOCK"
    assert any("translated VIP host" in reason for reason in direct["blocking_reasons"])

    shared_host = xml.replace("<translated-address>10.20.20.11</translated-address>",
                              "<translated-address>10.20.20.10</translated-address>")
    analysis = _analyze(shared_host)
    _, candidate, _ = run_migration_pipeline(analysis, opts)
    web_policy = next(row for row in candidate.report["items"]
                      if row["family"] == "policy" and row["source_name"] == "allow-web-vip")
    assert web_policy["render_disposition"] == "BLOCK"
    assert any("Multiple VIPs share the mapped host" in reason for reason in web_policy["blocking_reasons"])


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
    _, rendered, _ = run_migration_pipeline(analysis, opts)
    by_name = {(r["family"], r["source_name"]): r for r in rendered.report["items"]}

    exemption = by_name[("nat", "no-nat-a")]
    snat = by_name[("nat", "good-snat-b")]
    assert exemption["render_disposition"] == "CREATE"
    assert snat["render_disposition"] == "CREATE"
    assert exemption["key"] in snat["dependencies"]
    assert 'set nat "disable"' in rendered.text
    assert rendered.text.index('set nat "disable"') < rendered.text.index('set nat "enable"')
