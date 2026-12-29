"""Temporary flat access stays attached to the domain-owned collections."""

import pytest
from pydantic import ValidationError

from fwmigrate.vendors.fortigate.model.certificates.certificate import FGCertificate
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.model.system.settings import FGGlobalSettings


def test_flat_constructor_and_accessors_share_the_domain_collection():
    address = FGAddress(name="host", source_scope=source_scope("vdom", "branch"), source_key="host")
    cert = FGCertificate(name="certificate", store="local")
    config = FortiGateConfig(addresses=[address], certificates=[cert])
    assert config.addresses is config.objects.addresses
    assert config.addresses[0] is address
    assert config.certificates.certificates[0] is cert
    config.addresses.append(FGAddress(name="second"))
    assert config.objects.addresses[-1].name == "second"
    config.objects.addresses.pop()
    assert len(config.addresses) == 1
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert restored.model_dump() == config.model_dump()
    assert "addresses" not in config.model_dump()
    assert "addresses" not in FortiGateConfig.model_fields
    assert config.addresses[0].source_scope == source_scope("vdom", "branch")


def test_replacement_setters_and_domain_name_collision():
    config = FortiGateConfig()
    settings = (FGGlobalSettings(),)
    config.global_settings = settings
    assert config.system.global_settings is settings
    config.managed_switches = []
    assert config.managed_switches is config.switching.managed_switches
    assert "certificates" in FortiGateConfig.model_fields
    assert config.certificates.certificates == []


@pytest.mark.parametrize("payload", [
    {"objects": {}, "addresses": []},
    {"system": {}, "global_settings": ()},
    {"certificates": {}, "kmip_servers": []},
])
def test_conflicting_flat_and_nested_inputs_are_rejected(payload):
    with pytest.raises(ValidationError, match="Cannot combine flat"):
        FortiGateConfig.model_validate(payload)
