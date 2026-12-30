"""PAN-OS source accounting builder."""

from collections import Counter, defaultdict

from ..identity import source_identity
from ..extraction.registry import match_section_spec as match_path_spec, registered_section_ids as registered_paths
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
from .coverage import _accounting_domain, _has_raw_extra, _nested_child_status, _nested_owner_lookup
from .models import PANDomainCoverage, PANSourceAccounting, _TYPED_COUNT_FIELDS


def build_source_accounting(config, derived) -> PANSourceAccounting:
    typed = [item for name in set(_TYPED_COUNT_FIELDS.values()) for item in get_panos_collection(config, name)]
    typed.extend(derived.static_routes)
    by_identity = defaultdict(list)
    singleton_by_identity = defaultdict(list)
    typed_counts = Counter()
    for item in typed:
        by_identity[source_identity(item)[:4]].append(item)
        if item.source_path and item.scope is not None and item.source_order is not None:
            singleton_by_identity[(item.source_path, pan_scope_identity(item.scope), item.source_order)].append(item)
        spec = match_path_spec(tuple(item.source_path.split("/")))
        if spec:
            typed_counts[spec.name] += 1
        elif hasattr(item, "kind") and item.kind in {"device_group", "template", "template_stack"}:
            typed_counts[item.kind] += 1
    # Keep all registered typed domains visible, including explicit zero counts.
    for domain in _TYPED_COUNT_FIELDS:
        typed_counts.setdefault(domain, 0)
    typed_counts["static_route"] = len(derived.static_routes)
    failures = {source_identity(issue)[:4] for issue in config.extraction_issues}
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
        key = source_identity(record)[:4]
        items = by_identity.get(key, ())
        parts = tuple(record.source_path.split("/"))
        domain = _accounting_domain(record, match_path_spec(parts), parts)
        if not items and record.name is None and domain in {"system_settings", "device_setup_setting", "ha_config", "ssl_decrypt", "password_complexity", "user_id_collector", "log_system_setting", "log_config_setting", "log_threat_setting", "log_traffic_setting", "log_wildfire_setting", "log_userid_setting"}:
            matches = singleton_by_identity.get((record.source_path, key[0], record.source_order), ())
            if len(matches) == 1:
                items = matches
        nested_status = _nested_child_status(record, owner_lookup, domain, parts, key[0])
        child = panorama_children.get(record.source_order)
        if child is not None and child.name == record.name and domain in {"devices", "vsys"}:
            nested_status = "PARTIAL" if _has_raw_extra(child) else "EXTRACTED"
        status = ("UNSUPPORTED" if record.unsupported or key in failures else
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
    for domain in sorted(set(registered_paths()) | set(source_domains) | set(typed_counts)):
        statuses = domain_statuses.get(domain, ())
        status = (statuses[0] if statuses and len(set(statuses)) == 1 else
                  "PARTIAL" if statuses else "NOT_PRESENT")
        coverage.append(PANDomainCoverage(domain, source_domains[domain], typed_counts[domain], status,
            tuple(path for path in config.unknown_paths if domain.replace("_", "-") in path)))
    return PANSourceAccounting(record_statuses, tuple(coverage), dict(typed_counts), source_domains,
                               extracted_domains, {key: tuple(value) for key, value in domain_statuses.items()},
                               frozenset(item.source_path for item in typed))
