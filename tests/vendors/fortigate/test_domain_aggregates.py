"""Check domain ownership and top-level source accounting."""

from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.fortigate.extraction.registry import TYPED_SOURCE_SPECS
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.model._collections import (
    COLLECTION_DOMAINS,
    COLLECTION_PATHS,
    DOMAIN_COLLECTIONS,
    iter_source_collections,
)
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_every_collection_has_exactly_one_domain_owner():
    root = FortiGateConfig()
    assert set(type(root).model_fields) == set(DOMAIN_COLLECTIONS)
    assert len(COLLECTION_PATHS) == len(set(COLLECTION_PATHS)) == len(COLLECTION_DOMAINS) == 162
    for domain, fields in DOMAIN_COLLECTIONS.items():
        aggregate = getattr(root, domain)
        assert set(type(aggregate).model_fields) == set(fields)
        assert all(COLLECTION_DOMAINS[field] == domain for field in fields)
    assert all(spec.config_path in COLLECTION_PATHS for spec in TYPED_SOURCE_SPECS)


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
