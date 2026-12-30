"""The root owns domain aggregates and does not accept flat runtime collections."""

import importlib

import pytest

from fwmigrate.vendors.fortigate.model.certificates.certificate import FGCertificate
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress


def test_nested_input_round_trip_preserves_source_identity():
    address = FGAddress(name="host", source_scope=source_scope("vdom", "branch"), source_key="host")
    cert = FGCertificate(name="certificate", store="local")
    config = FortiGateConfig(objects={"addresses": [address]}, certificates={"certificates": [cert]})
    assert config.objects.addresses[0] is address
    assert config.certificates.certificates[0] is cert
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert restored.model_dump() == config.model_dump()
    assert config.objects.addresses[0].source_scope == source_scope("vdom", "branch")
    assert restored.objects.addresses[0].source_scope is None  # Internal context is excluded from dumps.


def test_flat_runtime_input_is_ignored_and_assignment_is_rejected():
    address = FGAddress(name="obsolete")
    config = FortiGateConfig(addresses=[address])
    assert config.objects.addresses == []
    assert not hasattr(config, "addresses")
    with pytest.raises(ValueError, match="has no field"):
        config.addresses = [address]
    assert "addresses" not in config.model_dump()
    assert "addresses" not in FortiGateConfig.model_json_schema()["properties"]


def test_canonical_package_exports_import():
    package = importlib.import_module("fwmigrate.vendors.fortigate")
    assert package.FortiGateConfig is FortiGateConfig
    # FGConfig was a public package export before the model reorganisation.
    assert package.FGConfig is FortiGateConfig
    for name in package.__all__:
        assert getattr(package, name) is not None
