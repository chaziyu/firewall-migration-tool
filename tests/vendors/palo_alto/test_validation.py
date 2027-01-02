from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.firewall.security_rule import PANSecurityRule
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
from fwmigrate.vendors.palo_alto.model.objects.service import PANService, PANServiceProtocol
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.validation import validate_panos_config


def _config(*items):
    from fwmigrate.vendors.palo_alto.model.firewall.config import PANFirewallConfig
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    return PANOSConfig(
        objects=PANObjectConfig(
            addresses=[item for item in items if isinstance(item, PANAddress)],
            services=[item for item in items if isinstance(item, PANService)],
        ),
        firewall=PANFirewallConfig(
            security_rules=[item for item in items if isinstance(item, PANSecurityRule)],
        ),
        source_inventory=[],
    )


def _messages(source):
    return [issue.message for issue in PaloAltoSourceReporter().analyze_source(source).validation.issues]


def test_validation_reports_malformed_explicit_values_without_rewriting_source():
    address = PANAddress(name="bad", source_path="shared/address/bad", ip_range="10.0.0.9-10.0.0.1", explicit_fields={"ip_range"})
    service = PANService(name="bad-svc", source_path="shared/service/bad-svc",
                         tcp=PANServiceProtocol(port="0-70000"), explicit_fields={"tcp"})
    config = _config(address, service)
    before = config.model_dump(mode="json")

    semantic = build_semantic_test_view(config)
    result = validate_panos_config(config, semantic.relationships, semantic.transformations)

    assert any(issue.domain == "address" for issue in result.errors)
    assert any(issue.domain == "service" for issue in result.errors)
    assert config.model_dump(mode="json") == before


def test_validation_preserves_missing_policy_fields_without_treating_defaults_as_explicit():
    missing = PANSecurityRule(name="missing", source_path="rules/missing")
    explicit_any = PANSecurityRule(name="any", source_path="rules/any", action="allow", source=["any"],
                                   destination=["any"], from_zones=["any"], to_zones=["any"], explicit_fields={
                                       "action", "source", "destination", "from_zones", "to_zones"})

    config = _config(missing, explicit_any)
    semantic = build_semantic_test_view(config)
    result = validate_panos_config(config, semantic.relationships, semantic.transformations)

    assert missing.action is None
    assert missing.source is None
    assert missing.explicit_fields == set()
    assert explicit_any.explicit_fields == {"action", "source", "destination", "from_zones", "to_zones"}
    assert not any(issue.source_name in {"missing", "any"} and issue.domain == "policy" for issue in result.issues)


def test_valid_pan_os_wildcard_address_has_no_validation_issue():
    messages = _messages("<config><shared><address><entry name='wildcard'><ip-wildcard>10.5.1.1/0.127.248.2</ip-wildcard></entry></address></shared></config>")
    assert not any("malformed ip_wildcard" in message for message in messages)


def test_invalid_pan_os_wildcard_address_is_reported():
    messages = _messages("<config><shared><address><entry name='wildcard'><ip-wildcard>10.5.1.999/0.127.248.2</ip-wildcard></entry></address></shared></config>")
    assert any("malformed ip_wildcard" in message for message in messages)


def test_service_port_zero_is_allowed_in_source_context():
    messages = _messages("<config><shared><service><entry name='zero'><protocol><tcp><port>0-65535</port><source-port>0</source-port></tcp></protocol></entry></service></shared></config>")
    assert not any("malformed port expression" in message for message in messages)


def test_nat_translated_port_zero_is_rejected():
    messages = _messages("<config><shared><rulebase><nat><rules><entry name='bad-nat'><destination-translation><translated-port>0</translated-port></destination-translation></entry></rules></nat></rulebase></shared></config>")
    assert any("malformed translated port" in message for message in messages)


def test_ipsec_proxy_port_zero_is_allowed():
    messages = _messages("""<config><shared><network><ipsec><entry name='vpn'><auto-key><proxy-id>
      <entry name='proxy'><protocol><tcp><local-port>0</local-port><remote-port>0</remote-port></tcp></protocol></entry>
    </proxy-id></auto-key></entry></ipsec></network></shared></config>""")
    assert not any("proxy local-port" in message or "proxy remote-port" in message for message in messages)


def test_absent_security_rule_fields_are_not_reported_as_invalid_explicit_source():
    messages = _messages(
        "<config><shared><rulebase><security><rules>"
        "<entry name='defaults-only'/>"
        "</rules></security></rulebase></shared></config>"
    )

    assert not any("missing explicitly configured field" in message for message in messages)


def test_security_rule_names_conflict_across_panorama_ancestor_descendant_only():
    analysis = PaloAltoSourceReporter().analyze_source(
        """<config><devices><entry name='panorama'><device-group>
          <entry name='parent'><pre-rulebase><security><rules>
            <entry name='Allow-Web'/>
          </rules></security></pre-rulebase></entry>
          <entry name='child'><parent-dg>parent</parent-dg><pre-rulebase><security><rules>
            <entry name='Allow-Web'/>
          </rules></security></pre-rulebase></entry>
          <entry name='sibling'><pre-rulebase><security><rules>
            <entry name='Allow-Web'/>
          </rules></security></pre-rulebase></entry>
        </device-group></entry></devices></config>"""
    )

    hierarchy_issues = [
        issue
        for issue in analysis.validation.errors
        if "conflicts across Panorama device-group hierarchy" in issue.message
    ]
    assert len(hierarchy_issues) == 1
    assert hierarchy_issues[0].source_scope.device_group == "child"
