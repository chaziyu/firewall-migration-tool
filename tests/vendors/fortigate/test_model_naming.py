from typing import get_origin

from fwmigrate.vendors import fortigate
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings


def test_canonical_root_collections_and_public_export():
    fields = FortiGateConfig.model_fields
    assert fortigate.FortiGateConfig is FortiGateConfig
    assert fortigate.FGConfig is FortiGateConfig
    assert "policies" not in fields and "sdwans" not in fields and "vips6" not in fields
    firewall = fields["firewall"].annotation.model_fields
    network = fields["network"].annotation.model_fields
    system = fields["system"].annotation.model_fields
    assert get_origin(firewall["firewall_policies"].annotation) is list
    assert firewall["firewall_policies"].annotation == list[FGFirewallPolicy]
    assert network["sdwan_settings"].annotation == list[FGSDWANSettings]
    assert get_origin(system["global_settings"].annotation) is tuple


def test_named_root_round_trip_preserves_single_collection():
    config = FortiGateConfig(firewall={"firewall_policies": [FGFirewallPolicy(policy_id=7, name="example")]})
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert restored.firewall.firewall_policies == config.firewall.firewall_policies
    assert "policies" not in restored.model_dump()
