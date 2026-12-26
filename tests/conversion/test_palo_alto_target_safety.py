from fwmigrate.conversion.palo_alto_to_fortigate.planning.policies import policy_manual_reasons
from fwmigrate.conversion.palo_alto_to_fortigate.planning.context import unsupported_fields
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_explicit_panorama_target_remains_blocked_for_fortigate_migration():
    source = """<config version="11.1.0"><devices><entry name="fw"><vsys><entry name="vsys1">
      <zone><entry name="trust"/></zone>
      <rulebase><security><rules><entry name="targeted"><from><member>any</member></from>
        <to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>
        <application><member>any</member></application><service><member>any</member></service>
        <source-user><member>any</member></source-user><category><member>any</member></category>
        <action>allow</action><disabled>no</disabled><rule-type>universal</rule-type>
        <negate-source>no</negate-source><negate-destination>no</negate-destination>
        <log-start>no</log-start><log-end>no</log-end>
        <target><negate>no</negate><tags><member>edge</member></tags></target>
      </entry></rules></security></rulebase>
    </entry></vsys></entry></devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    config, derived = analysis.config, analysis.derived
    rule = config.security_rules[0]
    assert rule.target is not None and not rule.raw_extra
    assert any("target" in reason for reason in policy_manual_reasons(rule, derived))

    plain_rule = rule.model_copy(update={"target": None, "explicit_fields": rule.explicit_fields - {"target"}})
    assert not any("target" in reason for reason in policy_manual_reasons(plain_rule, derived))


def test_explicit_interface_features_remain_blocked_for_migration():
    source = """<config version="11.1.0"><devices><entry name="fw">
      <network><interface><ethernet><entry name="ethernet1/1"><layer3>
        <ip><entry name="192.0.2.1/24"/></ip><ipv6><neighbor-discovery>
          <router-advertisement><enable>no</enable></router-advertisement>
        </neighbor-discovery></ipv6></layer3></entry></ethernet>
        <aggregate-ethernet><entry name="ae1"><layer3><lacp><enable>yes</enable></lacp></layer3></entry></aggregate-ethernet>
      </interface></network><vsys><entry name="vsys1"><zone><entry name="trust">
        <network><layer3><member>ethernet1/1</member></layer3></network>
      </entry></zone></entry></vsys>
    </entry></devices></config>"""
    config = PaloAltoSourceReporter().analyze_source(source).config
    ethernet, aggregate = config.interfaces
    assert ethernet.ipv6_router_advertisement_enable == "no" and not ethernet.raw_extra
    assert aggregate.lacp.enable == "yes" and not aggregate.raw_extra
    for obj, field in ((ethernet, "ipv6_router_advertisement_enable"), (aggregate, "lacp")):
        assert any(field in reason for reason in unsupported_fields(obj, {"mode", "interface_family", "ipv4_addresses"}))
