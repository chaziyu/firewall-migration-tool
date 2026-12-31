"""Own native FortiGate trees while extracting synthetic test sources."""

from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def extract_fortigate_source(source):
    with parse_fortigate_config(source) as tree:
        return extract_fortigate_config(tree)


def build_derived_views(config, *, source_metadata=None, extracted=None):
    """Build an extraction snapshot for tests that construct models directly."""
    from fwmigrate.vendors.fortigate.derived import build_derived_views as build
    from fwmigrate.vendors.fortigate.extraction.result import ExtractionResult

    if extracted is None:
        kwargs = {"source_metadata": source_metadata} if source_metadata is not None else {}
        extracted = ExtractionResult(config, **kwargs)
    elif extracted.config is not config:
        raise ValueError("Extraction result belongs to a different FortiGate configuration")
    return build(extracted)


def build_reference_index(config):
    from fwmigrate.vendors.fortigate.extraction.result import ExtractionResult
    from fwmigrate.vendors.fortigate.relationships.references import build_reference_index as build

    return build(config, source_identities=ExtractionResult(config).model_identity_index)


def build_relationship_context(config, references=None, **kwargs):
    from fwmigrate.vendors.fortigate.relationships.dependencies import build_relationship_context as build
    from fwmigrate.vendors.fortigate.relationships.topology.context import build_topology_context

    references = references if references is not None else build_reference_index(config)
    return build(config, references, topology_context=build_topology_context(config),
                 source_identities=references._source_identities, **kwargs)


def build_interface_topology(config, *, references=None, **kwargs):
    from fwmigrate.vendors.fortigate.relationships.topology.interfaces import build_interface_topology as build
    from fwmigrate.vendors.fortigate.relationships.topology.context import build_topology_context

    references = references if references is not None else build_reference_index(config)
    return build(config, references=references, topology_context=build_topology_context(config), **kwargs)


def build_managed_switch_topology(config, references):
    from fwmigrate.vendors.fortigate.relationships.topology.managed_switches import build_managed_switch_topology as build
    from fwmigrate.vendors.fortigate.relationships.topology.context import build_topology_context

    return build(config, references, topology_context=build_topology_context(config))


def collect_broken_references(config, *, index=None, context=None, **kwargs):
    from fwmigrate.vendors.fortigate.relationships.references import collect_broken_references as collect

    context = context if context is not None else build_relationship_context(config, index)
    return collect(config, index=index, context=context, **kwargs)


def vip_policy_references(config, references, relationship_context=None):
    from fwmigrate.vendors.fortigate.relationships.vip_consumers import vip_policy_references as project

    context = relationship_context if relationship_context is not None else build_relationship_context(config, references)
    return project(config, references, context)


def validate_fortigate_source(config):
    """Prepare an analysis for isolated validation tests."""
    from fwmigrate.vendors.fortigate.validation.validator import validate_config

    return validate_config(config, derived=build_derived_views(config))


def transform_fortigate_nat(config, *, effective_values=None):
    from fwmigrate.vendors.fortigate.transform.context import build_transformation_context
    from fwmigrate.vendors.fortigate.transform.nat import transform_nat

    context = build_derived_views(config).transformation_context
    if effective_values is not None:
        context = build_transformation_context(
            config, references=context.references, relationships=context.relationships,
            topology=context.topology, effective_values=effective_values,
        )
    return transform_nat(config, context=context)


def normalize_fortigate_vpn_phase2(config):
    return build_derived_views(config).vpn


def analyze_fortigate_ssl_to_ipsec(config, **options):
    from fwmigrate.vendors.fortigate.ssl_to_ipsec import analyze_fortigate_ssl_to_ipsec as analyze

    derived = build_derived_views(config, source_metadata=options.get("metadata"))
    return analyze(config, derived=derived, **options)
