from pydantic import ValidationError
import pytest

from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.model._collections import iter_source_collections
from fwmigrate.vendors.fortigate.model.certificates.certificate import FGCertificate
from fwmigrate.vendors.fortigate.model.common.base import FGSourceModel
from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope, source_scope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_scope_identity_and_validation():
    scopes = [source_scope("global", None), source_scope("vdom", "root"),
              source_scope("vdom", "global"), source_scope("unknown", None)]
    assert len(set(scopes)) == 4
    assert len({FGSourceIdentity(s, "firewall address", "web") for s in scopes}) == 4
    with pytest.raises(ValidationError):
        FGSourceScope(kind="global", vdom="root")
    with pytest.raises(ValidationError):
        FGSourceScope(kind="vdom")


def test_evidence_is_independent_and_alias_aware():
    first, second = FGSourceModel(), FGSourceModel()
    first.unset_fields.add("associated-interface")
    assert first.is_unset("associated_interface")
    assert not second.unset_fields


def test_named_root_round_trip_preserves_single_collection():
    config = FortiGateConfig(firewall={"firewall_policies": [FGFirewallPolicy(policy_id=7, name="example")]})
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert restored.firewall.firewall_policies == config.firewall.firewall_policies
    assert "policies" not in restored.model_dump()


def test_root_round_trip_preserves_nested_source_evidence():
    address = FGAddress(
        name="example",
        source_scope=source_scope("vdom", "tenant"),
        source_key="example",
        explicit_fields={"subnet"},
        subnet="192.0.2.1 255.255.255.255",
    )
    certificate = FGCertificate(name="certificate", store="local")
    config = FortiGateConfig(objects={"addresses": [address]}, certificates={"certificates": [certificate]})
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert type(restored.objects.addresses[0]) is FGAddress
    assert restored.model_dump() == config.model_dump()
    assert config.objects.addresses[0].source_scope == source_scope("vdom", "tenant")
    assert restored.objects.addresses[0].source_scope is None
    assert restored.certificates.certificates[0] == certificate


def test_flat_runtime_input_is_ignored_and_assignment_is_rejected():
    address = FGAddress(name="obsolete")
    config = FortiGateConfig(addresses=[address])
    assert config.objects.addresses == []
    assert not hasattr(config, "addresses")
    with pytest.raises(ValueError, match="has no field"):
        config.addresses = [address]
    assert "addresses" not in config.model_dump()
    assert "addresses" not in FortiGateConfig.model_json_schema()["properties"]


def test_instances_have_independent_collections():
    first, second = FortiGateConfig(), FortiGateConfig()
    for domain, field, value in iter_source_collections(first):
        other = getattr(getattr(second, domain), field)
        if isinstance(value, list):
            assert value is not other


def test_metrics_count_root_records_and_tuple_settings_once():
    source = """config system global
    set hostname example
end
config system dns
    set primary 192.0.2.1
end
config firewall address
    edit example
    next
end
"""
    metrics = SourceReportMetrics()
    config = extract_fortigate_config(parse_fortigate_config(source), metrics=metrics).config
    assert len(config.system.global_settings) == len(config.system.dns_settings) == 1
    assert len(config.objects.addresses) == 1
    assert metrics.metadata["typed_object_count"] == sum(
        len(items) for _, _, items in iter_source_collections(config)
    ) == 3
