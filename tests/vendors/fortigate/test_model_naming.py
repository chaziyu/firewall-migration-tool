from typing import get_origin

from fwmigrate.vendors import fortigate
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings


def test_canonical_root_collections_and_public_export():
    fields = FortiGateConfig.model_fields
    assert fortigate.FortiGateConfig is FortiGateConfig
    assert fortigate.FGConfig is FortiGateConfig
    assert "policies" not in fields
    assert "sdwans" not in fields
    assert "vips6" not in fields
    assert get_origin(fields["firewall_policies"].annotation) is list
    assert fields["firewall_policies"].annotation == list[FGFirewallPolicy]
    assert fields["sdwan_settings"].annotation == list[FGSDWANSettings]
    assert get_origin(fields["global_settings"].annotation) is tuple


def test_named_root_round_trip_preserves_single_collection():
    config = FortiGateConfig(firewall_policies=[FGFirewallPolicy(policy_id=7, name="example")])
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert restored.firewall_policies == config.firewall_policies
    assert "policies" not in restored.model_dump()
