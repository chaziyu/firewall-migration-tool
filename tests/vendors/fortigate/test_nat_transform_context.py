from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool
from fwmigrate.vendors.fortigate.model.system.settings import FGSystemSettings
from fwmigrate.vendors.fortigate.transform.effective_values import FGEffectiveValue
from fwmigrate.vendors.fortigate.transform.nat import nat_modes
from tests.support.fortigate import transform_fortigate_nat as transform_nat
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def test_conflicting_effective_nat_defaults_remain_unresolved():
    config = FortiGateConfig(system={"system_settings": [FGSystemSettings(vdom="root")]})
    values = (
        FGEffectiveValue("root", "system_settings", "settings", "ngfw_mode", "profile-based", "7.4.6", "ref"),
        FGEffectiveValue("root", "system_settings", "settings", "ngfw_mode", "policy-based", "7.4.6", "ref"),
        FGEffectiveValue("root", "system_settings", "settings", "central_nat", "disable", "7.4.6", "ref"),
    )
    assert nat_modes(config, values) == {}


def test_conflicting_pool_type_evidence_is_not_first_match_wins():
    config = FortiGateConfig(
        nat={"ip_pools": [FGIPPool(name="pool", startip="198.51.100.1", endip="198.51.100.1")]},
        firewall={"firewall_policies": [FGFirewallPolicy(policy_id=1, nat="enable", ippool="enable", poolname=["pool"])]},
    )
    values = (
        FGEffectiveValue("root", "ip_pool", "pool", "type", "overload", "7.4.6", "ref"),
        FGEffectiveValue("root", "ip_pool", "pool", "type", "one-to-one", "7.4.6", "ref"),
    )
    result = transform_nat(config, effective_values=values)[0]
    assert result.pool_types == (None,)
    assert "no explicitly configured pool type" in result.issues[0]


def test_nat_mode_is_derived_once_for_shared_analysis_context(monkeypatch):
    from fwmigrate.vendors.fortigate.transform.nat import mode as mode_module

    original = mode_module.nat_modes
    calls = []

    def counted(config, effective_values=()):
        calls.append(config)
        return original(config, effective_values)

    monkeypatch.setattr(mode_module, "nat_modes", counted)
    analysis = FortiGateSourceReporter().analyze_source(
        "config system settings\n    set ngfw-mode profile-based\n    set central-nat disable\nend\n"
    )
    context = analysis.derived.transformation_context
    assert context is not None
    assert context.nat_modes == {"root": "Policy NAT"}
    assert len(calls) == 1
