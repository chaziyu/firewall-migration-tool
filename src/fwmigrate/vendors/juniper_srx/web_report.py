"""Junos source preview serialization."""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
from typing import Any

from .extraction import is_sensitive_key, sanitize_tokens
from .validation import JuniperValidationIssueIndex
from .vpn_inspector import build_juniper_vpn_inspector
from .transforms.effective_state import EffectivePathStateIndex


def _project(value: Any, *, key: str | None = None) -> Any:
    if key is not None and is_sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="python")
    elif is_dataclass(value):
        value = asdict(value)
    if isinstance(value, dict):
        projected = {}
        for raw_key, item in value.items():
            normalized_key = str(raw_key).lower().replace("-", "_")
            if is_sensitive_key(normalized_key):
                projected[normalized_key] = "[REDACTED]"
            elif normalized_key == "tokens" and isinstance(item, list) and all(isinstance(token, str) for token in item):
                projected[normalized_key] = sanitize_tokens(item)
            else:
                projected[normalized_key] = _project(item, key=normalized_key)
        return projected
    if isinstance(value, (list, tuple)):
        return [_project(item) for item in value]
    return value


def _translated_addresses(action: dict[str, Any]) -> list[str]:
    if action.get("type") == "static_prefix" and action.get("prefix"):
        return [str(action["prefix"])]
    return []


def _deferred_rows(result: Any, section: str) -> list[dict[str, Any]]:
    config = result.config
    if section == "source_inventory":
        return _project(result.inventory_items)
    if section == "effective_objects":
        return _project(result.derived.effective_objects)
    if section == "inheritance":
        return _project(result.derived.inheritance)
    if section == "group_inheritance":
        return _project(result.derived.inheritance_view)
    if section == "detailed_provenance":
        return _detailed_provenance_rows(config)
    state_index = EffectivePathStateIndex(result.derived.inheritance_view)
    rows = []
    for context in config.iter_contexts():
        scope = context.name if context.context_type == "root" else f"{context.context_type} {context.name}"
        if section in {"addresses", "address_groups"}:
            for book in context.address_books.values():
                if section == "addresses":
                    for item in book.addresses.values():
                        rows.append({"name": item.name,
                                     "value": item.prefix or item.fqdn or item.range_start or item.wildcard,
                                     "type": item.type, "prefix": item.prefix, "fqdn": item.fqdn,
                                     "range_start": item.range_start, "range_end": item.range_end,
                                     "wildcard": item.wildcard,
                                     "address_family": "IPv6" if ":" in (item.prefix or "") else "IPv4" if item.prefix else None,
                                     "associated_interface": item.zone, "scope": scope, "address_book": book.name,
                                     "effective_state": state_index.state(scope, ("security", "address-book", book.name, "address", item.name)),
                                     "provenance": _project(getattr(item, "provenance", None))})
                else:
                    for item in book.address_sets.values():
                        rows.append({"name": item.name, "members": [member.name for member in item.members],
                                     "address_family": None, "exclude_members": [], "scope": scope,
                                     "address_book": book.name, "zone": item.zone,
                                     "effective_state": state_index.state(scope, ("security", "address-book", book.name, "address-set", item.name)),
                                     "provenance": _project(getattr(item, "provenance", None))})
        elif section == "policies":
            for index, item in enumerate((*context.policies, *context.global_policies), 1):
                policy_path = (("security", "policies", "global", "policy", item.name)
                               if item.policy_scope == "global" else
                               ("security", "policies", "from-zone", item.from_zone, "to-zone", item.to_zone, "policy", item.name))
                rows.append({"policy_id": index, "name": item.name,
                             "source_zones": item.from_zones, "destination_zones": item.to_zones,
                             "source_addresses": item.source_addresses, "destination_addresses": item.destination_addresses,
                             "services": [*item.applications, *item.dynamic_applications], "schedule": item.scheduler_name,
                             "action": item.action, "policy_scope": item.policy_scope, "scope": scope,
                             "effective_state": state_index.state(scope, policy_path),
                             "provenance": _project(getattr(item, "provenance", None))})
        else:
            raise ValueError(f"Unsupported Juniper preview section: {section}")
    return rows


def build_juniper_preview(result: Any, *, defer_details: bool = False,
                          detail_section: str | None = None) -> dict[str, Any]:
    if detail_section is not None:
        return {"rows": _deferred_rows(result, detail_section)}
    config = result.config
    issue_index = JuniperValidationIssueIndex(result.validation.issues)
    scopes = [context.name if context.context_type == "root" else f"{context.context_type} {context.name}"
              for context in config.iter_contexts()]
    interfaces, addresses, address_groups, services, service_groups = [], [], [], [], []
    schedules, policies, nat, routes, vpn_tunnels = [], [], [], [], []
    administrators = [{"context": "root", "name": item.name, "login_class": item.login_class,
                       "settings": item.settings} for item in config.admin_users.values()]
    login_classes = [{"context": "root", "name": item.name, "settings": item.settings}
                     for item in config.login_classes.values()]
    idp_policies, idp_rules, utm_policies, utm_profiles = [], [], [], []
    state_index = EffectivePathStateIndex(result.derived.inheritance_view)
    for context in config.iter_contexts():
        scope = context.name if context.context_type == "root" else f"{context.context_type} {context.name}"
        zone_by_interface = {name: zone.name for zone in context.zones.values() for name in zone.interfaces}
        for interface in context.interfaces.values():
            unit_rows = [None, *interface.units.values()]
            for unit in unit_rows:
                name = interface.name if unit is None else f"{interface.name}.{unit.unit}"
                addresses_for_unit = list(getattr(unit, "addresses", ())) if unit else []
                interface_path = ("interfaces", interface.name, "unit", str(unit.unit)) if unit else ("interfaces", interface.name)
                interfaces.append({"name": name, "display_name": name, "kind": "logical" if unit else "physical",
                                   "ip": [item.address for item in addresses_for_unit],
                                   "zone": [zone_by_interface[name]] if name in zone_by_interface else [],
                                   "parent": interface.name if unit else interface.redundant_parent,
                                   "aggregate": interface.aggregate_parent, "physical_interfaces": [],
                                   "status": ("INACTIVE" if getattr(unit, "disabled", None) is True else
                                              "ACTIVE" if getattr(unit, "disabled", None) is False else
                                              "INACTIVE" if unit is None and interface.disabled is True else
                                              "ACTIVE" if unit is None and interface.disabled is False else None),
                                   "scope": scope,
                                   "effective_state": state_index.state(scope, interface_path),
                                   "provenance": _project(getattr(unit, "field_provenance", None) or interface.field_provenance)})
        for book in context.address_books.values():
            for item in (() if defer_details else book.addresses.values()):
                addresses.append({"name": item.name,
                                  "value": item.prefix or item.fqdn or item.range_start or item.wildcard,
                                  "type": item.type,
                                  "prefix": item.prefix, "fqdn": item.fqdn,
                                  "range_start": item.range_start, "range_end": item.range_end,
                                  "wildcard": item.wildcard,
                                  "address_family": "IPv6" if ":" in (item.prefix or "") else "IPv4" if item.prefix else None,
                                  "associated_interface": item.zone, "scope": scope, "address_book": book.name,
                                  "effective_state": state_index.state(
                                      scope,
                                      ("security", "address-book", book.name, "address", item.name)),
                                  "provenance": _project(getattr(item, "provenance", None))})
            for item in (() if defer_details else book.address_sets.values()):
                address_groups.append({"name": item.name, "members": [member.name for member in item.members],
                                       "address_family": None, "exclude_members": [], "scope": scope,
                                       "address_book": book.name, "zone": item.zone,
                                       "effective_state": state_index.state(
                                           scope,
                                           ("security", "address-book", book.name, "address-set", item.name)),
                                       "provenance": _project(getattr(item, "provenance", None))})
        for item in context.applications.values():
            settings = item.terms or (item.top_level,)
            for term in settings:
                services.append({"name": item.name, "protocol": term.protocol,
                                 "port": term.destination_ports, "source_port": term.source_ports,
                                 "scope": scope, "term": getattr(term, "name", None),
                                 "effective_state": state_index.state(
                                     scope,
                                     ("applications", "application", item.name)),
                                 "provenance": _project(getattr(item, "provenance", None))})
        for item in context.application_sets.values():
            service_groups.append({"name": item.name, "members": item.applications, "scope": scope,
                                   "effective_state": state_index.state(
                                       scope,
                                       ("applications", "application-set", item.name)),
                                   "provenance": _project(getattr(item, "provenance", None))})
        schedules.extend({"name": item.name, "start_date": item.start_date, "stop_date": item.stop_date,
                          "daily": item.daily, "weekdays": item.weekdays, "exclusions": item.exclusions,
                          "scope": scope, "effective_state": state_index.state(
                              scope, ("schedulers", "scheduler", item.name)),
                          "provenance": _project(getattr(item, "provenance", None))}
                         for item in context.schedulers.values())
        for index, item in enumerate(() if defer_details else (*context.policies, *context.global_policies), 1):
            policy_path = (
                ("security", "policies", "global", "policy", item.name)
                if item.policy_scope == "global"
                else ("security", "policies", "from-zone", item.from_zone, "to-zone", item.to_zone, "policy", item.name)
            )
            policies.append({"policy_id": index, "name": item.name,
                             "source_zones": item.from_zones, "destination_zones": item.to_zones,
                             "source_addresses": item.source_addresses, "destination_addresses": item.destination_addresses,
                             "services": [*item.applications, *item.dynamic_applications], "schedule": item.scheduler_name,
                             "action": item.action, "policy_scope": item.policy_scope,
                             "scope": scope,
                             "effective_state": state_index.state(scope, policy_path),
                             "provenance": _project(getattr(item, "provenance", None))})
        for item in context.idp_policies.values():
            idp_policies.append({"context": scope, "name": item.name, "rulebases": list(item.rulebase),
                                 "source_attributes": item.source_attributes})
            for rulebase, rules in item.rulebase.items():
                for order, rule in enumerate(rules):
                    idp_rules.append({"context": scope, "policy": item.name, "rulebase": rulebase,
                                      "name": rule.name, "order": order, "match": rule.match,
                                      "exceptions": rule.exceptions, "action": rule.action,
                                      "severity": rule.severity, "source_attributes": rule.source_attributes})
        utm_policies.extend({"context": scope, "name": item.name, "settings": item.settings}
                            for item in context.utm_policies.values())
        for profile_type, profiles in (("anti-virus", context.antivirus_profiles),
                                       ("web-filtering", context.web_filtering_profiles),
                                       ("content-filtering", context.content_filtering_profiles),
                                       ("anti-spam", context.anti_spam_profiles)):
            utm_profiles.extend({"context": scope, "profile_type": profile_type, "name": item.name,
                                 "settings": item.model_dump(mode="python", exclude={"name", "source_attributes"}),
                                 "source_attributes": item.source_attributes} for item in profiles.values())
        for sets in (context.nat.source_rule_sets, context.nat.destination_rule_sets, context.nat.static_rule_sets):
            for rule_set in sets.values():
                for item in rule_set.rules:
                    nat_path = ("security", "nat", item.nat_type, "rule-set", rule_set.name, "rule", item.name)
                    nat.append({"policy_name": item.name, "translation_type": item.nat_type,
                                "translated_addresses": _translated_addresses(item.action),
                                "translation": _project(item.action),
                                "source_addresses": item.match.source_addresses,
                                "destination_addresses": item.match.destination_addresses,
                                "from_interfaces": list(rule_set.from_context.interfaces),
                                "from_zones": list(rule_set.from_context.zones),
                                "from_routing_instances": list(rule_set.from_context.routing_instances),
                                "to_interfaces": list(rule_set.to_context.interfaces) if rule_set.to_context else [],
                                "to_zones": list(rule_set.to_context.zones) if rule_set.to_context else [],
                                "to_routing_instances": list(rule_set.to_context.routing_instances) if rule_set.to_context else [],
                                "scope": scope, "rule_set": rule_set.name,
                                "effective_state": state_index.state(scope, nat_path),
                                "provenance": _project(getattr(item, "provenance", None))})
        for item in context.routes:
            for hop in item.next_hops or (None,):
                route_path = (
                    ("routing-instances", item.routing_instance, "routing-options", "static", "route", item.destination)
                    if item.routing_instance else
                    ("routing-options", "rib", item.rib, "static", "route", item.destination)
                    if item.rib else
                    ("routing-options", "static", "route", item.destination)
                )
                routes.append({"route_id": item.destination, "destination": item.destination,
                               "gateway": hop.value if hop else item.next_table,
                               "device": None, "distance": item.preference,
                               "status": "INACTIVE" if item.disabled is True else "ACTIVE" if item.disabled is False else None,
                               "routing_instance": item.routing_instance, "scope": scope,
                               "effective_state": state_index.state(scope, route_path),
                               "provenance": _project(getattr(item, "provenance", None))})
        for item in context.vpn.ipsec_vpns.values():
            vpn_tunnels.append({"kind": "IPsec VPN", "name": item.name,
                                "attachment": item.bind_interface, "peer": item.ike_gateway,
                                "crypto": item.ipsec_policy,
                                "topology": {"traffic_selectors": _project(item.traffic_selectors),
                                             "establish_tunnels": item.establish_tunnels},
                                "scope": scope,
                                "effective_state": state_index.state(
                                    scope,
                                    ("security", "ipsec", "vpn", item.name)),
                                "provenance": _project(getattr(item, "provenance", None))})
    validation_rows = [{"severity": issue.severity, "domain": issue.category,
                        "object_name": issue.object_name, "field": issue.field,
                        "message": issue.message, "scope": issue.context,
                        "reference": issue.reference, "expected_type": issue.expected_type,
                        "status": issue.code, "resolution_status": issue.resolution_status,
                        "candidate_target_paths": list(issue.candidate_target_paths)}
                       for issue in result.validation.issues]
    sections = {"interfaces": interfaces, "interface_topology": result.derived.interface_topology,
                "addresses": addresses, "address_groups": address_groups,
                "services": services, "service_groups": service_groups,
                "schedules": schedules, "policies": policies, "nat": nat,
                "routes": routes, "vpn_tunnels": vpn_tunnels, "vpn_phase2": [],
                "vpn_inspector": build_juniper_vpn_inspector(config, result.derived),
                "administrators": administrators, "login_classes": login_classes,
                "idp_policies": idp_policies, "idp_rules": idp_rules,
                "utm_policies": utm_policies, "utm_profiles": utm_profiles,
                "validation": validation_rows,
                "unresolved_references": [row for row in validation_rows if row.get("reference")]}
    address_count = sum(len(book.addresses) for context in config.iter_contexts() for book in context.address_books.values())
    address_group_count = sum(len(book.address_sets) for context in config.iter_contexts() for book in context.address_books.values())
    policy_count = sum(len(context.policies) + len(context.global_policies) for context in config.iter_contexts())
    report = {
        "vendor": "juniper_srx",
        "hostname": config.hostname,
        "source_format": result.source_format,
        "summary": {"contexts": len(config.contexts), "groups": len(config.configuration_groups),
                     "unsupported": len(config.unsupported_commands),
                     "source_sections": len(result.source_sections),
                     "extracted_sections": sum(item.status.value == "EXTRACTED" for item in result.source_sections),
                     "partial_sections": sum(item.status.value == "PARTIAL" for item in result.source_sections),
                     "source_only_sections": sum(item.status.value == "SOURCE_ONLY" for item in result.source_sections),
                     "unsupported_sections": sum(item.status.value == "UNSUPPORTED" for item in result.source_sections),
                     "parse_error_sections": sum(item.status.value == "PARSE_ERROR" for item in result.source_sections),
                     "validation_errors": len(result.validation.errors),
                     "validation_warnings": len(result.validation.warnings),
                     "interfaces": len(result.derived.interface_topology),
                     "policies": len(result.derived.policies), "nat_rule_sets": len(result.derived.nat_rule_sets),
                     "dhcp_objects": len(result.derived.dhcp), "apbr_objects": len(result.derived.apbr),
                     "remote_access_objects": len(result.derived.remote_access),
                     "objects": {"interfaces": len(interfaces), "addresses": address_count if defer_details else len(addresses),
                                 "address_groups": address_group_count if defer_details else len(address_groups), "services": len(services),
                                 "service_groups": len(service_groups), "policies": policy_count if defer_details else len(policies),
                                 "nat": len(nat), "routes": len(routes)},
                     "validation": {"issue_count": len(validation_rows),
                                    "severity_counts": {"error": sum(row["severity"] == "error" for row in validation_rows),
                                                        "warning": sum(row["severity"] == "warning" for row in validation_rows)}},
                     "scopes": scopes},
        "contexts": [{"name": item.name, "type": item.context_type} for item in config.iter_contexts()],
        "source": {"hostname": config.hostname, "version": config.version, "time_zone": config.time_zone},
        "source_sections": _project(result.source_sections),
        "inventory": _project(result.inventory_items),
        "unsupported": _project(result.unsupported_items),
        "review_required": _project(result.review_required),
        "extraction_coverage": _project(result.source_sections),
        "relationships": _project({"interfaces": result.derived.interface_topology,
                           "zones": result.derived.zone_memberships,
                           "routing_instances": result.derived.routing_instances,
                           "policies": result.derived.policies,
                           "nat": result.derived.nat_rule_sets,
                           "vpn": result.derived.vpn_relationships,
                           "dhcp": result.derived.dhcp,
                           "access_profiles": result.derived.access_profiles,
                           "firewall_users": result.derived.firewall_users,
                           "apbr": result.derived.apbr,
                           "remote_access": result.derived.remote_access,
                           "interface_topology": result.derived.interface_topology,
                           "policy_relationships": result.derived.policy_relationships,
                           "nat_usage": result.derived.nat_usage,
                           "nat_pool_usage": result.derived.nat_pool_usage,
                           "vpn_graph": result.derived.vpn_graph,
                           "secure_connect_graph": result.derived.secure_connect_graph,
                           "apbr_graph": result.derived.apbr_graph,
                           **({} if defer_details else {
                               "inheritance": result.derived.inheritance,
                               "inheritance_view": result.derived.inheritance_view,
                               "effective_objects": result.derived.effective_objects,
                           }),
                           "activation_directives": result.derived.activation_directives,
                           }),
        "validation": _project(result.validation.issues),
        "semantic_validation": _project(tuple(issue for issue in result.validation.issues
                                               if issue.category != "extraction-coverage")),
        "extraction_review": _project(result.review_required),
        "validation_summary": {"errors": len(result.validation.errors),
                               "warnings": len(result.validation.warnings)},
        "validation_by_context": {context: _project(issues)
                                  for context, issues in sorted(issue_index.by_context.items())},
        "sections": sections,
    }
    if defer_details:
        sections.update({"effective_objects": [], "inheritance": [], "group_inheritance": [], "detailed_provenance": []})
        report["deferred_sections"] = {
            "addresses": address_count,
            "address_groups": address_group_count,
            "policies": policy_count,
            "source_inventory": len(result.inventory_items),
            "effective_objects": len(result.derived.effective_objects),
            "inheritance": len(result.derived.inheritance),
            "group_inheritance": len(result.derived.inheritance_view),
            "detailed_provenance": _candidate_count(config),
        }
        report.pop("inventory", None)
    return report


def _candidate_models(value: Any, seen: set[int] | None = None):
    if seen is None:
        seen = set()
    if isinstance(value, dict):
        for item in value.values():
            yield from _candidate_models(item, seen)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _candidate_models(item, seen)
    elif hasattr(value, "__dict__"):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        history = getattr(value, "field_candidate_history", None)
        if history:
            yield history
        for item in vars(value).values():
            yield from _candidate_models(item, seen)


def _candidate_count(config: Any) -> int:
    return sum(len(candidates) for history in _candidate_models(config) for candidates in history.values())


def _detailed_provenance_rows(config: Any) -> list[dict[str, Any]]:
    rows = []
    for history in _candidate_models(config):
        for field, candidates in history.items():
            for candidate in candidates:
                rows.append({
                    "field": field,
                    "field_key": candidate.field_key,
                    "value": "[REDACTED]" if is_sensitive_key(candidate.field_key) else _project(candidate.value),
                    "target_path": candidate.target_path,
                    "status": candidate.status.value if isinstance(candidate.status, Enum) else candidate.status,
                    "effective": candidate.effective,
                    "provenance": _project(candidate.provenance),
                })
    return rows


__all__ = ["build_juniper_preview"]
