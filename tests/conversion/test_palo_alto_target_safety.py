from types import SimpleNamespace

from fwmigrate.conversion.palo_alto_to_checkpoint.planning.access_policy import plan_access_rules as checkpoint_rules
from fwmigrate.conversion.palo_alto_to_cisco_asa.planning.acl import plan_policies as asa_rules
from fwmigrate.conversion.palo_alto_to_cisco_asa.planning.topology import plan_topology as asa_topology
from fwmigrate.conversion.palo_alto_to_cisco_ftd.planning.access_policy import plan_access_rules as ftd_rules
from fwmigrate.conversion.palo_alto_to_fortigate.planning.policies import policy_manual_reasons
from fwmigrate.conversion.palo_alto_to_fortigate.planning.context import unsupported_fields
from fwmigrate.conversion.palo_alto_to_juniper_srx.planning.policies import plan_policies as srx_rules
from fwmigrate.conversion.palo_alto_to_juniper_srx.planning.topology import plan_interfaces as srx_interfaces
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_explicit_panorama_target_remains_blocked_for_each_migration_pair():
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
    scope = next(scope for scope in config.scopes if scope.kind == "vsys")
    options = SimpleNamespace(target_mode="existing", source_scope="scope", policy_name="policy")
    rule = config.security_rules[0]
    assert rule.target is not None and not rule.raw_extra
    assert any("target" in reason for reason in policy_manual_reasons(rule, derived))

    def plan_rules(source_config):
        return (
            asa_rules(source_config, scope, options, [], {}, {}, [], False, False, derived),
            checkpoint_rules(source_config, derived, scope, options, [], []),
            ftd_rules(source_config, derived, scope, options, "domain", [], []),
            srx_rules(source_config, derived, scope, options, [], [], {"trust": "trust"}),
        )

    asa, checkpoint, ftd, srx = plan_rules(config)
    for rows in (asa, checkpoint, ftd, srx):
        policies = [row for row in rows if row.family == "policy" and row.source_name == "targeted"]
        assert policies and all(row.blockers for row in policies)
    assert "POLICY_HAS_UNSUPPORTED_SOURCE_SEMANTICS" in next(row for row in srx if row.family == "policy").blockers
    assert "POLICY_APP_ID_INSPECTION_STATE_SCHEDULE_OR_LOGGING_UNSUPPORTED" in asa[0].blockers
    assert "POLICY_APP_ID_IDENTITY_SCHEDULE_LOGGING_OR_INSPECTION_UNSUPPORTED" in checkpoint[0].blockers
    assert "POLICY_APP_ID_IDENTITY_SCHEDULE_LOGGING_OR_INSPECTION_UNSUPPORTED" in ftd[0].blockers
    plain_rule = rule.model_copy(update={"target": None, "explicit_fields": rule.explicit_fields - {"target"}})
    plain = config.model_copy(update={"security_rules": [plain_rule]})
    assert not any("target" in reason for reason in policy_manual_reasons(plain_rule, derived))
    for rows, reason in zip(plan_rules(plain), (
        "POLICY_APP_ID_INSPECTION_STATE_SCHEDULE_OR_LOGGING_UNSUPPORTED",
        "POLICY_APP_ID_IDENTITY_SCHEDULE_LOGGING_OR_INSPECTION_UNSUPPORTED",
        "POLICY_APP_ID_IDENTITY_SCHEDULE_LOGGING_OR_INSPECTION_UNSUPPORTED",
        "POLICY_HAS_UNSUPPORTED_SOURCE_SEMANTICS",
    )):
        assert all(reason not in row.blockers for row in rows if row.family == "policy"), reason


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
    scope = next(scope for scope in config.scopes if scope.kind == "vsys")
    options = SimpleNamespace(interfaces={}, routing_complete=False, vlan_interfaces_available=False)
    ethernet, aggregate = config.interfaces
    assert ethernet.ipv6_router_advertisement_enable == "no" and not ethernet.raw_extra
    assert aggregate.lacp.enable == "yes" and not aggregate.raw_extra
    for obj, field in ((ethernet, "ipv6_router_advertisement_enable"), (aggregate, "lacp")):
        assert any(field in reason for reason in unsupported_fields(obj, {"mode", "interface_family", "ipv4_addresses"}))
    asa = asa_topology(config, scope, options)[0]
    srx = srx_interfaces(config, scope, options)[0]
    assert "INTERFACE_EXPLICIT_SEMANTICS_UNSUPPORTED" in next(row for row in asa if row.source_name == "ethernet1/1").blockers
    assert "INTERFACE_MUST_BE_EXPLICIT_L3_ETHERNET" in next(row for row in srx if row.source_name == "ethernet1/1").blockers
