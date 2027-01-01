"""PAN-OS source accounting builder."""

from collections import Counter, defaultdict

from ..extraction.registry import (
    match_section_spec as match_path_spec,
    registered_section_specs,
    registered_typed_collections,
)
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
from .coverage import _accounting_domain, _has_raw_extra, _nested_child_status, _nested_owner_lookup
from .models import PANDomainCoverage, PANSourceAccounting


def build_source_accounting(config) -> PANSourceAccounting:
    typed = [
        item
        for name in (*registered_typed_collections(), "panorama_scopes")
        for item in get_panos_collection(config, name)
    ]
    static_routes = tuple(
        route
        for router in config.routing.virtual_routers
        for route in router.static_routes or ()
    ) + tuple(
        route
        for router in config.routing.logical_routers
        for vrf in router.vrfs or ()
        for route in vrf.static_routes or ()
    )
    typed.extend(static_routes)
    associations = defaultdict(list)
    for item in typed:
        record_id = getattr(item, "source_record_id", None)
        if record_id is not None:
            associations[record_id].append(item)
    singleton_by_identity = defaultdict(list)
    typed_counts = Counter()
    for item in typed:
        if item.source_path and item.scope is not None and item.source_order is not None:
            singleton_by_identity[(item.source_path, pan_scope_identity(item.scope), item.source_order)].append(item)
        spec = match_path_spec(tuple(item.source_path.split("/")))
        if spec:
            typed_counts[spec.name] += 1
        elif hasattr(item, "kind") and item.kind in {"device_group", "template", "template_stack"}:
            typed_counts[item.kind] += 1
    # Keep all registered typed domains visible, including explicit zero counts.
    specs = registered_section_specs()
    for spec in specs:
        if spec.classification == "typed":
            typed_counts.setdefault(spec.section_id, 0)
    typed_counts["static_route"] = len(static_routes)
    owner_lookup = _nested_owner_lookup(config)
    record_statuses, domain_statuses = {}, defaultdict(list)
    source_domains, extracted_domains = Counter(), Counter()
    nested_counts = Counter()
    panorama_children = {}
    for owner in config.panorama.scopes:
        for device in owner.devices or ():
            for child in (device, *(device.vsys or ())):
                if child.source_order is not None:
                    panorama_children[child.source_order] = child
    for record in config.source_inventory:
        key = (
            pan_scope_identity(record.scope) if record.scope else None,
            record.source_path,
            record.name,
            record.source_order,
        )
        items = associations.get(record.record_id, ())
        parts = tuple(record.source_path.split("/"))
        domain = _accounting_domain(record, match_path_spec(parts), parts)
        if not items and record.name is None and domain in {"system_settings", "device_setup_setting", "ha_config", "ssl_decrypt", "password_complexity", "user_id_collector", "log_system_setting", "log_config_setting", "log_threat_setting", "log_traffic_setting", "log_wildfire_setting", "log_userid_setting"}:
            matches = singleton_by_identity.get((record.source_path, key[0], record.source_order), ())
            if len(matches) == 1:
                items = matches
        nested_status = (
            None
            if items
            else _nested_child_status(record, owner_lookup, domain, parts, key[0])
        )
        child = panorama_children.get(record.source_order)
        if child is not None and child.name == record.name and domain in {"devices", "vsys"}:
            nested_status = "PARTIAL" if _has_raw_extra(child) else "EXTRACTED"
        status = ("UNSUPPORTED" if record.unsupported else
                  nested_status if nested_status else
                  "PARTIAL" if items and any(_has_raw_extra(item, ignore_rule_uuid=True) for item in items) else
                  "EXTRACTED" if items else "SOURCE_ONLY")
        record_statuses[key] = status
        if nested_status:
            nested_counts[domain] += 1
        source_domains[domain] += 1
        domain_statuses[domain].append(status)
        if status == "EXTRACTED":
            extracted_domains[domain] += 1
    typed_counts.update(nested_counts)
    coverage = []
    for domain in sorted({spec.section_id for spec in specs} | set(source_domains) | set(typed_counts)):
        statuses = domain_statuses.get(domain, ())
        status = (statuses[0] if statuses and len(set(statuses)) == 1 else
                  "PARTIAL" if statuses else "NOT_PRESENT")
        coverage.append(PANDomainCoverage(domain, source_domains[domain], typed_counts[domain], status,
            tuple(path for path in config.unknown_paths if domain.replace("_", "-") in path)))
    return PANSourceAccounting(record_statuses, tuple(coverage), dict(typed_counts), source_domains,
                               extracted_domains, {key: tuple(value) for key, value in domain_statuses.items()},
                               frozenset(item.source_path for item in typed))
