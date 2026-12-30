from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.transform.effective_values import FGEffectiveValue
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
    assert view.action.effective_value == "deny"
    assert view.action.origin == "Malformed source"
    assert view.action.status == "UNSUPPORTED"
    assert view.state == "UNRESOLVED"


def test_exact_default_is_scoped_and_duplicate_evidence_is_ambiguous():
    policy = FGFirewallPolicy(policy_id=2, vdom="root")
    values = (
        FGEffectiveValue("root", "policy", "2", "action", "deny", "7.4.6", "ref"),
        FGEffectiveValue("root", "policy", "2", "status", "enable", "7.4.6", "ref"),
    )
    view = policy_semantics(policy, values)
    assert view.action.origin == "FortiOS documented default"
    assert view.action.reference == "ref"
    assert view.state == "ACTIVE"
    ambiguous = policy_semantics(policy, (*values, values[0]))
    assert ambiguous.action.origin == "Ambiguous default evidence"
    assert ambiguous.action.effective_value == "deny"
