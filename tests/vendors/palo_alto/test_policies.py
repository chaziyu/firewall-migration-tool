from tests.support.analysis import read_fixture

from fwmigrate.vendors.palo_alto.model.firewall.security_rule import (
    PANDefaultSecurityRule,
    PANRuleTarget,
    PANRuleTargetDevice,
    PANSecurityRule,
)
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity


def test_security_policy_order_filters_known_rule_targets_and_keeps_unknown_incomplete():
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.relationships.ordering.common import build_rule_order
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy

    dg = PANSourceScope(kind="device-group", name="branch")
    vsys_a = PANSourceScope(kind="vsys", name="vsys1", device_serial="PAN-A", device_group="branch")
    vsys_b = PANSourceScope(kind="vsys", name="vsys1", device_serial="PAN-B", device_group="branch")
    shared = PANSourceScope(kind="shared", name="shared")
    rule = PANSecurityRule(
        name="targeted", source_path="rule", scope=shared, source_order=1, rulebase_position="pre",
        target=PANRuleTarget(devices=[PANRuleTargetDevice(name="PAN-A", vsys=["vsys1"])]),
    )
    unknown = PANSecurityRule(
        name="unknown-target", source_path="rule", scope=shared, source_order=2, rulebase_position="pre",
        target=PANRuleTarget(tags=["branch-a"]),
    )
    later = PANSecurityRule(
        name="later", source_path="rule", scope=shared, source_order=3, rulebase_position="pre",
    )
    entries = build_rule_order(
        PANOSConfig(scopes=[dg, vsys_a, vsys_b]),
        build_scope_hierarchy([dg, vsys_a, vsys_b]),
        [("security", rule), ("security", unknown), ("security", later)],
        [],
    )
    by_target = {}
    for entry in entries:
        by_target.setdefault(entry.target_scope, []).append(entry)
    a = by_target[pan_scope_identity(vsys_a)]
    b = by_target[pan_scope_identity(vsys_b)]
    assert "targeted" in [entry.rule_name for entry in a]
    assert "targeted" not in [entry.rule_name for entry in b]
    assert next(entry for entry in a if entry.rule_name == "unknown-target").complete is False
    assert next(entry for entry in a if entry.rule_name == "unknown-target").reason == "rule target applicability is unknown"
    assert next(entry for entry in a if entry.rule_name == "later").effective_order is None
    assert next(entry for entry in a if entry.rule_name == "later").complete is False


def test_default_rule_override_uses_child_device_group_precedence_over_parent():
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.relationships.ordering.common import build_rule_order
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy

    parent = PANSourceScope(kind="device-group", name="parent", device_name="panorama")
    child = PANSourceScope(kind="device-group", name="child", device_name="panorama", parent_device_group="parent")
    defaults = [
        ("default", PANDefaultSecurityRule(name="interzone-default", scope=parent, source_order=3)),
        ("default", PANDefaultSecurityRule(name="interzone-default", scope=child, source_order=8)),
    ]
    entries = build_rule_order(
        PANOSConfig(scopes=[parent, child]),
        build_scope_hierarchy([parent, child]),
        [],
        defaults,
    )
    child_entries = [entry for entry in entries if entry.target_scope == pan_scope_identity(child)]
    assert len(child_entries) == 1
    assert child_entries[0].source_scope == child
    assert child_entries[0].complete
    assert child_entries[0].effective_order == 1


def test_default_rule_override_precedence_is_local_then_device_group_then_shared():
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.relationships.ordering.common import build_rule_order
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy

    shared = PANSourceScope(kind="shared", name="shared")
    parent = PANSourceScope(kind="device-group", name="parent", device_name="panorama")
    child = PANSourceScope(kind="device-group", name="child", device_name="panorama", parent_device_group="parent")
    vsys = PANSourceScope(kind="vsys", name="vsys1", device_name="panorama", device_serial="SER-A", device_group="child")
    defaults = [
        ("default", PANDefaultSecurityRule(name="interzone-default", scope=shared, source_order=1)),
        ("default", PANDefaultSecurityRule(name="interzone-default", scope=parent, source_order=2)),
        ("default", PANDefaultSecurityRule(name="interzone-default", scope=child, source_order=3)),
        ("default", PANDefaultSecurityRule(name="interzone-default", scope=vsys, source_order=4)),
    ]
    entries = build_rule_order(
        PANOSConfig(scopes=[shared, parent, child, vsys]),
        build_scope_hierarchy([shared, parent, child, vsys]),
        [],
        defaults,
    )
    effective = [entry for entry in entries if entry.target_scope == pan_scope_identity(vsys)]
    assert len(effective) == 1
    assert effective[0].source_scope == vsys


def test_policy_order_distinguishes_standalone_vsys_from_unknown_panorama_assignment():
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.relationships.ordering.common import build_rule_order
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy

    standalone = PANSourceScope(kind="vsys", name="vsys1", device_serial="SER-A", vsys="vsys1")
    managed_without_assignment = PANSourceScope(kind="vsys", name="vsys1", device_serial="SER-B", vsys="vsys1")
    local_rule = PANSecurityRule(
        name="local", source_path="rule", scope=standalone, source_order=1, rulebase_position="local"
    )
    standalone_entries = build_rule_order(
        PANOSConfig(scopes=[standalone]),
        build_scope_hierarchy([standalone]),
        [("security", local_rule)],
        [],
    )
    assert len(standalone_entries) == 1
    assert standalone_entries[0].complete

    device_group = PANSourceScope(kind="device-group", name="branch")
    managed_rule = local_rule.model_copy(update={"scope": managed_without_assignment})
    managed_entries = build_rule_order(
        PANOSConfig(scopes=[device_group, managed_without_assignment]),
        build_scope_hierarchy([device_group, managed_without_assignment]),
        [("security", managed_rule)],
        [],
    )
    assert len(managed_entries) == 1
    assert not managed_entries[0].complete
    assert managed_entries[0].reason == "device-group assignment is unresolved"


def test_security_and_default_policy_values_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/policies.xml"))
    rules = {item.name: item for item in config.firewall.security_rules}

    assert rules["Allow-Basic"].action == "allow"
    assert rules["Explicit-Any"].source == ["any"]
    assert rules["Explicit-No"].disabled == "no"
    assert rules["Missing-Action"].action is None
    assert rules["Unknown-Field"].raw_extra["future-setting"] == {"nested": "retain-me"}

    defaults = build_panos_config(read_fixture("palo_alto/default_security_rules.xml")).firewall.default_security_rules
    assert defaults
    assert all(isinstance(rule, PANDefaultSecurityRule) for rule in defaults)


def test_policy_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "policy-secret-value"
    config = build_panos_config(
        f"""<config><shared><rulebase><security><rules>
          <entry name='explicit'><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><action>allow</action><disabled>no</disabled><profile-setting><profiles><virus><member>default</member><future-nested>keep-nested</future-nested></virus></profiles></profile-setting><future-field>keep</future-field><future-password>{secret}</future-password></entry>
          <entry name='missing'/>
        </rules></security></rulebase></shared></config>"""
    )
    explicit, missing = config.firewall.security_rules

    assert isinstance(explicit, PANSecurityRule)
    assert explicit.action == "allow"
    assert explicit.disabled == "no"
    assert missing.action is None
    assert missing.disabled is None
    assert explicit.raw_extra["future-field"] == "keep"
    assert explicit.profile_setting.raw_extra["profiles-extra"]["virus"]["future-nested"] == "keep-nested"
    assert "future-nested" not in explicit.raw_extra
    assert explicit.scope.kind == "shared"
    assert_source_contract(explicit, config)
    assert secret not in str(config.model_dump())


def test_icmp_unreachable_is_extracted_for_ordinary_security_rules():
    config = build_panos_config("""<config><shared><rulebase><security><rules><entry name='allow-web'>
      <action>allow</action><icmp-unreachable>yes</icmp-unreachable>
    </entry></rules></security></rulebase></shared></config>""")
    rule, = config.firewall.security_rules
    assert rule.icmp_unreachable == "yes"
    assert "icmp_unreachable" in rule.explicit_fields


def test_security_rule_order_is_retained_per_source_rulebase():
    rules = build_panos_config(read_fixture("palo_alto/policies.xml")).firewall.security_rules
    assert [rule.name for rule in rules[:5]] == ["Pre-First", "Same-Name", "Allow-Basic", "Deny-Basic", "Drop-Rule"]


def test_nat_rule_source_order_is_preserved():
    config = build_panos_config("""<config><shared><rulebase><nat><rules>
      <entry name='nat-first'/><entry name='nat-second'/>
    </rules></nat></rulebase></shared></config>""")
    assert [rule.name for rule in config.nat.rules] == ["nat-first", "nat-second"]


def test_sdwan_rule_source_order_is_preserved():
    config = build_panos_config("""<config><shared><network><sdwan><rules>
      <entry name='sdwan-first'/><entry name='sdwan-second'/>
    </rules></sdwan></network></shared></config>""")
    assert [rule.name for rule in config.network.sdwan_rules] == ["sdwan-first", "sdwan-second"]


def test_panorama_effective_pre_and_post_rule_order_follows_device_group_hierarchy():
    config = build_panos_config("""<config>
      <shared>
        <pre-rulebase><security><rules><entry name='shared-pre'/></rules></security></pre-rulebase>
        <post-rulebase><security><rules><entry name='shared-post'/></rules></security></post-rulebase>
      </shared>
      <devices><entry name='panorama'><device-group>
        <entry name='parent'>
          <pre-rulebase><security><rules><entry name='parent-pre'/></rules></security></pre-rulebase>
          <post-rulebase><security><rules><entry name='parent-post'/></rules></security></post-rulebase>
        </entry>
        <entry name='child'>
          <parent-dg>parent</parent-dg>
          <pre-rulebase><security><rules><entry name='child-pre'/></rules></security></pre-rulebase>
          <post-rulebase><security><rules><entry name='child-post'/></rules></security></post-rulebase>
        </entry>
      </device-group></entry></devices>
    </config>""")

    child_scope = next(
        scope
        for scope in config.scopes
        if scope.kind == "device-group" and scope.name == "child"
    )
    target = pan_scope_identity(child_scope)
    order = [
        item.rule_name
        for item in build_semantic_test_view(config).policy_order
        if item.target_scope == target
    ]

    assert order == [
        "shared-pre",
        "parent-pre",
        "child-pre",
        "child-post",
        "parent-post",
        "shared-post",
    ]


def test_managed_vsys_policy_order_uses_assigned_group_chain_and_marks_unknown_incomplete():
    config = build_panos_config("""<config><shared>
      <pre-rulebase><security><rules><entry name='shared-pre'/></rules></security></pre-rulebase>
      <post-rulebase><security><rules><entry name='shared-post'/></rules></security></post-rulebase>
      </shared><devices><entry name='panorama'><device-group>
        <entry name='parent'><pre-rulebase><security><rules><entry name='parent-pre'/></rules></security></pre-rulebase><post-rulebase><security><rules><entry name='parent-post'/></rules></security></post-rulebase></entry>
        <entry name='child'><parent-dg>parent</parent-dg><pre-rulebase><security><rules><entry name='child-pre'/></rules></security></pre-rulebase><post-rulebase><security><rules><entry name='child-post'/></rules></security></post-rulebase>
          <devices><entry name='SER-A'><vsys><entry name='vsys1'><rulebase><security><rules><entry name='local-rule'/></rules></security></rulebase></entry></vsys></entry></devices>
        </entry>
          </device-group></entry><entry name='standalone' serial='SER-B'><vsys><entry name='vsys1'><rulebase><security><rules><entry name='unknown-local'/></rules></security></rulebase></entry></vsys></entry>
        <entry name='pan-b'><device-group><entry name='missing-assignment'><devices><entry name='SER-C'><vsys><entry name='vsys1'><rulebase><security><rules><entry name='ambiguous-local'/></rules></security></rulebase></entry></vsys></entry></devices></entry></device-group></entry>
        </devices></config>""")
    scopes = list(config.scopes)
    managed = next(scope for scope in scopes if scope.kind == "vsys" and scope.device_group == "child")
    managed_id = pan_scope_identity(managed)
    entries = [item for item in build_semantic_test_view(config).policy_order if item.target_scope == managed_id]
    assert [item.rule_name for item in entries] == ["shared-pre", "parent-pre", "child-pre", "local-rule", "child-post", "parent-post", "shared-post"]
    assert all(item.complete for item in entries)

    unknown = next(scope for scope in scopes if scope.kind == "vsys" and scope.device_group == "missing-assignment")
    unknown_id = pan_scope_identity(unknown)
    incomplete = [item for item in build_semantic_test_view(config).policy_order if item.source_scope == unknown]
    assert incomplete and all(item.complete for item in incomplete)
    assert all(item.target_scope == unknown_id for item in incomplete)
