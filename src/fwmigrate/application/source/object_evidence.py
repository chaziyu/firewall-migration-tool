"""Adapt existing scoped vendor resolutions for the address usage graph."""

from fwmigrate.analysis.objects.usage_index import UsageIndex
from fwmigrate.vendors.fortigate.object_evidence import fortigate_edges  # noqa: F401
from fwmigrate.vendors.palo_alto.object_evidence import pan_edges  # noqa: F401


def address_rows(entry):
    """Project only the fields needed for analysis, using inventory identities and semantics."""
    if entry.source_vendor == "checkpoint":
        from fwmigrate.vendors.checkpoint.object_evidence import address_rows as checkpoint_rows

        yield from checkpoint_rows(entry.analysis.config)
    elif entry.source_vendor == "fortigate":
        from fwmigrate.vendors.fortigate.object_evidence import address_rows as fortigate_rows

        yield from fortigate_rows(entry.analysis.extracted)
    else:
        from fwmigrate.vendors.palo_alto.object_evidence import address_rows as palo_alto_rows

        yield from palo_alto_rows(entry.analysis)


def build_usage(entry):
    analysis = entry.analysis
    if entry.source_vendor == "checkpoint":
        from fwmigrate.vendors.checkpoint.object_evidence import reference_edges

        edges = reference_edges(analysis.config, analysis.derived.references, analysis.derived.policy_traversal)
        # Unsupported reference families and partial collections prevent a definitive unused claim.
        complete = False
    elif entry.source_vendor == "fortigate":
        config = analysis.extracted.config
        edges = fortigate_edges(config, analysis.derived.references)
        complete = bool(config.firewall.firewall_policies or config.nat.central_snat_rules)
    else:
        config = analysis.config
        edges = pan_edges(config, analysis.derived.reference_resolutions)
        complete = (
            bool(config.firewall.security_rules or config.nat.rules)
            and not config.extraction_issues
            and not any(g.dynamic_filter for g in config.objects.address_groups)
        )
    return UsageIndex(edges, complete and entry.collection_status in (None, "SUCCESS"))
