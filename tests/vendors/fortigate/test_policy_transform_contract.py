from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity
from fwmigrate.vendors.fortigate.transform.effective_values import EffectiveValueIndex, FGEffectiveValue
from fwmigrate.vendors.fortigate.transform.policies import policy_semantics


def test_explicit_action_and_disable_are_preserved_with_family_and_state():
    policy = FGFirewallPolicy(
        policy_id=9, action="accept", status="disable", srcaddr6=["v6-net"],
        explicit_fields={"action", "status", "srcaddr6"},
    )
    view = policy_semantics(policy)
    assert (view.action.source_value, view.action.effective_value, view.action.origin) == ("accept", "accept", "Explicit")
    assert view.state == "DISABLED"
    assert view.address_family == "ipv6"


def test_default_display_fallback_does_not_claim_default_provenance():
    policy = FGFirewallPolicy(policy_id=1, raw_extra={"unparsed_action": "permit"})
    view = policy_semantics(policy)
    assert view.action.effective_value is None
    assert view.action.origin == "Malformed source"
    assert view.action.status == "UNSUPPORTED"
    assert view.state == "UNRESOLVED"


def test_exact_default_is_scoped_and_duplicate_evidence_is_ambiguous():
    policy = FGFirewallPolicy(policy_id=2, vdom="root")
    identity = FGSourceIdentity(source_scope("vdom", "root"), "firewall policy", "2")
    values = (
        FGEffectiveValue("root", "policy", "2", "action", "deny", "7.4.6", "ref", source_identity=identity),
        FGEffectiveValue("root", "policy", "2", "status", "enable", "7.4.6", "ref", source_identity=identity),
    )
    view = policy_semantics(policy, identity=identity, effective_index=EffectiveValueIndex.build(values))
    assert view.action.origin == "FortiOS documented default"
    assert view.action.reference == "ref"
    assert view.state == "ACTIVE"
    ambiguous = policy_semantics(policy, identity=identity, effective_index=EffectiveValueIndex.build((*values, values[0])))
    assert ambiguous.action.origin == "Ambiguous default evidence"
    assert ambiguous.action.effective_value is None


def test_unverified_status_is_not_renderable_and_views_follow_copies():
    from copy import deepcopy
    from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationStatus
    from fwmigrate.conversion.fortigate_to_palo_alto.planner import FortiGateToPaloAltoPlanner
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    analysis = FortiGateSourceReporter().analyze_source('''
config firewall policy
    edit 1
        set action accept
        set srcintf port1
        set dstintf port2
        set srcaddr all
        set dstaddr all
        set service ALL
    next
end
''')
    policy = analysis.extracted.config.firewall.firewall_policies[0]
    assert analysis.derived.policy_view(policy).state == "UNRESOLVED"
    plan = FortiGateToPaloAltoPlanner().plan(analysis.extracted.config, analysis.derived)
    assert plan.security_rules[0].status is not PANMigrationStatus.SUPPORTED
    assert "policy status is unverified and requires manual review" in plan.security_rules[0].warnings
    copied = deepcopy(analysis.derived.policy_views)
    assert copied.get(copied.entries[0][0]).state == "UNRESOLVED"
