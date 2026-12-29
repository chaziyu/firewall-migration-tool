"""Validation for FTD source reporting."""

from dataclasses import dataclass, replace
from datetime import datetime, time
from ipaddress import ip_address

from .derived import FTDDerivedViews
from .model import CiscoFTDConfig


@dataclass(frozen=True)
class FTDValidationIssue:
    severity: str
    category: str
    message: str
    source_plane: str
    source_object: str | None = None
    source_id: str | None = None
    source_context: str | None = None
    domain_id: str | None = None
    device_id: str | None = None
    reference_index: int | None = None


@dataclass(frozen=True)
class FTDValidationResult:
    issues: tuple[FTDValidationIssue, ...] = ()


def validate_ftd_config(config: CiscoFTDConfig, derived: FTDDerivedViews) -> FTDValidationResult:
    issues = [FTDValidationIssue(
        "info" if item.status in {"OUT_OF_SCOPE", "UNVERIFIED"} else
        "warning" if item.status == "UNSUPPORTED_FORMAT" else "error",
        "ambiguous-reference" if item.status == "AMBIGUOUS" else
        "wrong-kind-reference" if item.status == "WRONG_KIND" else
        "out-of-scope-reference" if item.status == "OUT_OF_SCOPE" else
        "unverified-reference" if item.status == "UNVERIFIED" else "unresolved-reference",
        f"{item.reason.replace('-', ' ').capitalize()} FTD reference {item.reference} in {item.field}; "
        f"expected {' | '.join(item.expected_kinds)}; found {' | '.join(item.found_kinds) or 'none'} "
        f"in domain/scope {item.domain_id or item.scope or 'source'}",
        item.source_plane, item.owner, source_id=item.owner_id, source_context=item.source_context,
        domain_id=item.domain_id, device_id=item.device_id, reference_index=index)
        for index, item in enumerate(derived.unresolved_references)]
    issues.extend(FTDValidationIssue(
        "warning", "unsupported", str(item.get("reason", "Unsupported source evidence")),
        config.source_plane, str(item.get("source_name") or item.get("source_path", "")),
        source_id=str(item["source_id"]) if item.get("source_id") is not None else None,
        source_context=item.get("source_context"), domain_id=item.get("domain_id"), device_id=item.get("device_id"),
    ) for item in config.unsupported_evidence)
    issues.extend(FTDValidationIssue("warning", item.category, item.message, config.source_plane, item.interface)
                  for item in derived.interface_topology.issues)
    for item in derived.normalized_routes:
        if not item.issue:
            continue
        if item.issue == "Route destination is missing" and derived.source_plane_completeness.get("routing") != "present":
            continue
        issues.append(FTDValidationIssue("warning", "invalid-route", item.issue, config.source_plane, item.source_name))
    for route in config.routes:
        family = (route.address_family or route.source_attributes.get("collection_address_family") or "").casefold()
        if family == "ipv6" and (route.route_tracking is not None or "sla_monitor" in route.explicit_fields):
            issues.append(FTDValidationIssue("warning", "ipv6-route-tracking",
                "IPv6 route contains explicit route-tracking source state", route.source_plane, route.name))
    groups_by_policy: dict[str | None, list] = {}
    for group in config.intrusion_rule_groups:
        groups_by_policy.setdefault(group.parent_policy_id, []).append(group)
    for behavior in config.intrusion_rule_behaviors:
        rule_id = behavior.rule_id or behavior.source_id
        if not rule_id:
            continue
        conflict = False
        for group in groups_by_policy.get(behavior.parent_policy_id, []):
            for child in group.raw_extra.get("rules", []):
                if not isinstance(child, dict):
                    continue
                child_rule_id = str(child.get("ruleId") or child.get("id") or "")
                if child_rule_id != str(rule_id):
                    continue
                if any(field in behavior.explicit_fields and field in child
                       and getattr(behavior, field) != child[field]
                       for field in ("state", "action", "enabled")):
                    conflict = True
                    break
            if conflict:
                break
        if conflict:
            issues.append(FTDValidationIssue("warning", "intrusion-rule-group-conflict",
                f"Intrusion rule {rule_id} differs between policy behavior and rule-group evidence",
                behavior.source_plane, behavior.name))

    intrusion_policies_by_id = {item.source_id: item for item in config.intrusion_policies if item.source_id}
    parts = config.collection_metadata.parts
    if any(part.name == "access_policies" and part.status == "SUCCESS" for part in parts):
        for policy in config.access_control_policies:
            if not any(part.name == f"accesspolicies/{policy.source_id}/default_actions" for part in parts):
                issues.append(FTDValidationIssue("warning", "missing-acp-default-action-collection",
                    f"Access policy {policy.name} has no collected default-action child response",
                    policy.source_plane, policy.name))

    for override in config.intrusion_rule_overrides:
        linked_policy = intrusion_policies_by_id.get(override.parent_policy_id)
        known_behaviors = {item.rule_id or item.source_id for item in config.intrusion_rule_behaviors
                           if item.parent_policy_id == override.parent_policy_id}
        if linked_policy is None or (derived.source_plane_completeness.get("intrusion_rule_behaviors") in {"present", "known-empty"}
                and override.rule_id and override.rule_id not in known_behaviors):
            issues.append(FTDValidationIssue("warning", "unlinked-intrusion-rule-override",
                f"Intrusion override {override.rule_id or override.name} cannot be linked to its policy/rule",
                override.source_plane, override.name))

    for policy in config.nat_policies:
        snapshot_rules = [rule for rule in policy.unclassified_manual_rules or ()
                          if rule.source_plane == "fmc-backup-vms"
                          and rule.source_attributes.get("native_type") == "ManualNat64Rule"]
        if snapshot_rules:
            issues.append(FTDValidationIssue("warning", "unverified-vms-nat-order",
                f"{len(snapshot_rules)} archived VMS NAT record(s) have unverified translation semantics, deployment applicability and evaluation order.",
                policy.source_plane, policy.name))
        for rule in policy.unclassified_manual_rules or ():
            if rule.source_plane == "fmc-backup-vms" and rule.source_attributes.get("native_type") == "ManualNat64Rule":
                continue
            issues.append(FTDValidationIssue("warning", "unknown-nat-manual-section",
                f"Manual NAT rule {rule.name} has an unclassified source section",
                rule.source_plane, rule.name))

    for policy in config.access_control_policies:
        positions = {}
        for rule in policy.rules or ():
            if rule.position is not None:
                positions.setdefault(rule.position, []).append(rule)
        for position, rules in positions.items():
            if len(rules) > 1:
                issues.append(FTDValidationIssue("warning", "duplicate-acp-position",
                    f"Access control rules share explicit position {position} within policy {policy.name}",
                    policy.source_plane, policy.name, source_id=policy.source_id,
                    source_context=policy.source_context, domain_id=policy.domain_id, device_id=policy.device_id))

    for policy in config.nat_policies:
        for section, rules in (
            ("BEFORE_AUTO", policy.manual_rules_before_auto),
            ("AUTO", policy.auto_rules),
            ("AFTER_AUTO", policy.manual_rules_after_auto),
            ("UNCLASSIFIED", policy.unclassified_manual_rules),
        ):
            positions = {}
            for rule in rules or ():
                if rule.position is not None:
                    positions.setdefault(rule.position, []).append(rule)
            for position, positioned_rules in positions.items():
                if len(positioned_rules) > 1:
                    issues.append(FTDValidationIssue("warning", "duplicate-nat-position",
                        f"NAT rules share explicit position {position} within {section} of policy {policy.name}",
                        policy.source_plane, policy.name, source_id=policy.source_id,
                        source_context=policy.source_context, domain_id=policy.domain_id, device_id=policy.device_id))

    positions = {}
    for route in config.policy_based_routes:
        if route.position is None:
            continue
        key = (route.device_id or route.source_attributes.get("device_id"),
               route.source_attributes.get("virtual_router_id"), route.position)
        positions.setdefault(key, []).append(route)
    for (_, _, position), routes in positions.items():
        if len(routes) > 1:
            record = routes[0]
            issues.append(FTDValidationIssue("warning", "duplicate-pbr-position",
                f"Policy-based routes share explicit position {position} within one device/virtual router",
                record.source_plane, record.name, source_id=record.source_id,
                source_context=record.source_context, domain_id=record.domain_id,
                device_id=record.device_id or record.source_attributes.get("device_id")))

    servers_by_device = {item.device_id or item.source_attributes.get("device_id") for item in config.dhcp_servers}
    relay_devices = {item.device_id or item.source_attributes.get("device_id") for item in config.dhcp_relay_settings}
    for device_id in servers_by_device & relay_devices:
        issues.append(FTDValidationIssue("error", "dhcp-server-relay-conflict",
            f"Device {device_id or 'source'} has both DHCP server and DHCP relay source configuration",
            config.source_plane, str(device_id) if device_id else None))

    identity_collections = (
        ("realm user", config.realm_users), ("realm group", config.realm_user_groups),
        ("local realm user", config.local_realm_users), ("FMC user", config.fmc_users),
    )
    for label, records in identity_collections:
        seen_ids = set()
        for item in records:
            if item.source_id and item.source_id in seen_ids:
                issues.append(FTDValidationIssue("error", "duplicate-identity-id",
                    f"Duplicate {label} ID {item.source_id} in the same source domain",
                    item.source_plane, item.name))
            seen_ids.add(item.source_id)

    by_realm_name = set()
    for item in (*config.realm_users, *config.realm_user_groups, *config.local_realm_users):
        realm = item.realm
        if realm is None or not (realm.source_id or realm.name):
            continue
        identity_name = getattr(item, "username", None) or item.name
        if not identity_name:
            continue
        key = (item.domain_id, type(item), realm.source_id or realm.name, identity_name.casefold())
        if key in by_realm_name:
            issues.append(FTDValidationIssue("warning", "ambiguous-identity-name",
                f"Identity {identity_name} is duplicated within Realm {realm.name or realm.source_id}",
                item.source_plane, item.name))
        by_realm_name.add(key)

    for role in config.fmc_user_roles:
        for field in ("menu_permissions", "system_permissions", "other_permissions"):
            value = getattr(role, field)
            if value is not None and not isinstance(value, (dict, list)):
                issues.append(FTDValidationIssue("warning", "unknown-role-permission-shape",
                    f"FMC role {role.name} has an unrecognized {field.replace('_', ' ')} structure",
                    role.source_plane, role.name))

    for pool in config.address_pools:
        if not pool.start_address and not pool.end_address:
            continue
        try:
            start, end = ip_address(pool.start_address), ip_address(pool.end_address)
            valid = (start.version == end.version == (4 if pool.address_family == "IPv4" else 6)
                     and start <= end)
        except (ValueError, TypeError):
            valid = False
        if not valid:
            issues.append(FTDValidationIssue("warning", "invalid-ra-address-pool",
                f"Address pool {pool.name} has an invalid explicit range or address family",
                pool.source_plane, pool.name))

    def valid_iso(parser, value) -> bool:
        try:
            parser(value)
            return True
        except (TypeError, ValueError):
            return False

    weekdays = {"MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"}
    for item in config.time_ranges:
        for field, label in (("absolute_start_date_time", "start"), ("absolute_end_date_time", "end")):
            value = getattr(item, field)
            if field in item.explicit_fields and not valid_iso(datetime.fromisoformat, value):
                issues.append(FTDValidationIssue("warning", "invalid-time-range",
                    f"Time range {item.name} has an invalid explicit absolute {label} date/time",
                    item.source_plane, item.name))
        if "recurrence_entries" in item.explicit_fields:
            source_entries = item.raw_extra.get("recurrenceList")
            typed_count = len(item.recurrence_entries or ())
            if not isinstance(source_entries, list) or typed_count != len(source_entries):
                issues.append(FTDValidationIssue("warning", "invalid-time-range",
                    f"Time range {item.name} has a malformed recurrence list entry",
                    item.source_plane, item.name))
        for index, entry in enumerate(item.recurrence_entries or (), 1):
            prefix = f"Time range {item.name} recurrence {index}"
            if entry.recurrence_type == "DAILY_INTERVAL":
                required = ("days", "daily_start_time", "daily_end_time")
                time_fields = ("daily_start_time", "daily_end_time")
                day_fields = ("days",)
            elif entry.recurrence_type == "RANGE":
                required = ("range_start_day", "range_start_time", "range_end_day", "range_end_time")
                time_fields = ("range_start_time", "range_end_time")
                day_fields = ("range_start_day", "range_end_day")
            else:
                issues.append(FTDValidationIssue("warning", "invalid-time-range",
                    f"{prefix} has a missing or unsupported recurrence type",
                    item.source_plane, item.name))
                continue
            for field in required:
                if field not in entry.explicit_fields:
                    issues.append(FTDValidationIssue("warning", "invalid-time-range",
                        f"{prefix} is missing required {field.replace('_', ' ')}",
                        item.source_plane, item.name))
            for field in time_fields:
                value = getattr(entry, field)
                if field in entry.explicit_fields and not valid_iso(time.fromisoformat, value):
                    issues.append(FTDValidationIssue("warning", "invalid-time-range",
                        f"{prefix} has an invalid {field.replace('_', ' ')}",
                        item.source_plane, item.name))
            for field in day_fields:
                value = getattr(entry, field)
                days = value if isinstance(value, list) else [value]
                if field in entry.explicit_fields and any(not isinstance(day, str) or day not in weekdays for day in days):
                    issues.append(FTDValidationIssue("warning", "invalid-time-range",
                        f"{prefix} has an invalid day selection in {field.replace('_', ' ')}",
                        item.source_plane, item.name))
    def iter_source_records(value):
        if isinstance(value, (list, tuple)):
            for child in value:
                yield from iter_source_records(child)
            return
        fields = getattr(type(value), "model_fields", None)
        if fields is None:
            return
        if all(hasattr(value, field) for field in ("name", "source_id", "source_plane", "source_context")):
            yield value
        for field in fields:
            if field in {"raw_extra", "source_attributes"}:
                continue
            yield from iter_source_records(getattr(value, field))

    records = list(iter_source_records(config))
    enriched = []
    for issue in issues:
        if issue.source_id or issue.source_context or issue.domain_id or issue.device_id or not issue.source_object:
            enriched.append(issue)
            continue
        candidates = [
            record for record in records
            if record.source_plane == issue.source_plane
            and issue.source_object in {record.name, record.source_id}
        ]
        if len(candidates) != 1:
            enriched.append(issue)
            continue
        record = candidates[0]
        enriched.append(replace(
            issue,
            source_id=record.source_id,
            source_context=record.source_context,
            domain_id=record.domain_id,
            device_id=record.device_id or record.source_attributes.get("device_id"),
        ))
    grouped_native: dict[str, list] = {}
    if config.source_plane == "fmc-backup":
        from collections import Counter
        from .fmc.backup.native_status import native_status

        counts = Counter((str(item.source_attributes.get("resource_type") or "unknown"),
                          native_status(item), item.source_plane) for item in config.native_resources)
        descriptions = {
            "partial-native-resource": "partially interpreted archived",
            "native-metadata-only": "metadata-only archived",
            "native-empty-source": "explicitly empty archived",
            "native-source-unavailable": "unavailable archived",
            "unsupported-native-resource": "unsupported archived",
        }
        for (kind, category, plane), count in sorted(counts.items()):
            severity = "warning" if category in {"partial-native-resource", "unsupported-native-resource"} else "info"
            enriched.append(FTDValidationIssue(
                severity, category, f"{count} {descriptions[category]} '{kind}' resource(s).", plane, kind))
        cycle_count = sum(row.get("status") == "CYCLE" for row in derived.url_group_graph.values())
        if cycle_count:
            enriched.append(FTDValidationIssue("warning", "url-group-cycle",
                f"{cycle_count} archived URL group(s) participate in a cycle.", "fmc-backup"))
        native_items = ()
    else:
        native_items = config.native_resources
    for item in native_items:
        rtype = str(item.source_attributes.get("resource_type") or "unknown")
        grouped_native.setdefault(rtype, []).append(item)
    for rtype, items in sorted(grouped_native.items()):
        sample = [str(it.name or it.source_id or "unknown") for it in items[:3]]
        suffix = f" (sample: {', '.join(sample)})" if sample else ""
        domain_ids = {it.domain_id for it in items if it.domain_id}
        partial = rtype in {"VMSInterface", "VMSAccessControlRule"}
        enriched.append(
            FTDValidationIssue(
                "warning",
                "partial-native-resource" if partial else "unsupported-native-resource",
                (f"Preserved {len(items)} archived '{rtype}' resource(s) with partial, unverified interpretation{suffix}."
                 if partial else
                 f"Preserved {len(items)} unsupported FMC '{rtype}' resource(s) without semantic interpretation{suffix}."),
                config.source_plane,
                rtype,
                domain_id=next(iter(domain_ids)) if len(domain_ids) == 1 else None,
            )
        )
    if derived.device_scope is not None:
        for item in derived.device_scope.unverified_assignments:
            enriched.append(
                FTDValidationIssue(
                    "warning",
                    "unverified-device-applicability",
                    f"Unverified policy assignment ({item.get('reason', 'unknown')})",
                    config.source_plane,
                    str(item.get("policy_id") or item.get("assignment_id") or ""),
                    domain_id=derived.device_scope.domain_id,
                )
            )
    if derived.object_overrides is not None:
        for obj in derived.object_overrides.objects.values():
            if obj.incomplete_reasons:
                enriched.append(
                    FTDValidationIssue(
                        "warning",
                        "incomplete-override-evidence",
                        f"Incomplete override evidence for '{obj.object_name or obj.object_id}': {', '.join(obj.incomplete_reasons)}",
                        config.source_plane,
                        obj.object_name or obj.object_id,
                        source_id=obj.object_id,
                        domain_id=obj.owner_domain_id,
                    )
                )
    if derived.acp_inheritance is not None:
        for pol in derived.acp_inheritance.policies.values():
            if pol.effective_order_status == "unknown":
                enriched.append(
                    FTDValidationIssue(
                        "warning",
                        "unknown-acp-inheritance",
                        f"Effective ACP rule order is unknown for '{pol.policy_name or pol.policy_id}': {', '.join(pol.unknown_reasons)}",
                        config.source_plane,
                        pol.policy_name or pol.policy_id,
                        source_id=pol.policy_id,
                    )
                )
    if derived.nat_ordering is not None:
        for pol in derived.nat_ordering.policies.values():
            if pol.auto_order_status == "unknown":
                enriched.append(
                    FTDValidationIssue(
                        "warning",
                        "unknown-nat-ordering",
                        f"Auto NAT evaluation order is unknown for '{pol.policy_name or pol.policy_id}': {', '.join(pol.unknown_reasons)}",
                        config.source_plane,
                        pol.policy_name or pol.policy_id,
                        source_id=pol.policy_id,
                    )
                )
    return FTDValidationResult(tuple(enriched))


__all__ = ["FTDValidationIssue", "FTDValidationResult", "validate_ftd_config"]
