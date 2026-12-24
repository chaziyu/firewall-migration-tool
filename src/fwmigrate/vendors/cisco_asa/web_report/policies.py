from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..presentation import source_value


def _build_policy_rows(*, config, derived) -> list[dict[str, Any]]:
    bindings_by_acl: dict[tuple[str | None, str | None], list[Any]] = defaultdict(list)
    for binding in derived.acl_relationships.bindings:
        bindings_by_acl[(binding.source_context, binding.acl_name)].append(binding)
    rows: list[dict[str, Any]] = []
    for rule in config.access_rules:
        matching = bindings_by_acl.get((rule.source_context, rule.acl_name))
        src_endpoint = rule.source_endpoint
        dst_endpoint = rule.destination_endpoint
        src_addrs = [src_endpoint.value] if src_endpoint and src_endpoint.value else []
        dst_addrs = [dst_endpoint.value] if dst_endpoint and dst_endpoint.value else []
        services = [value for value in (rule.service, rule.protocol_object) if value]
        inactive = source_value(rule, "inactive")
        review = list(rule.review_reasons)
        for binding in matching or (None,):
            rows.append(
                {
                    "policy_id": rule.source_order,
                    "name": rule.acl_name,
                    "acl_name": rule.acl_name,
                    "source_order": rule.source_order,
                    "source_sequence": rule.source_sequence,
                    "acl_type": rule.acl_type,
                    "action": rule.action,
                    "protocol": rule.protocol,
                    "source_addresses": list(src_addrs),
                    "destination_addresses": list(dst_addrs),
                    "services": list(services),
                    "schedule": rule.time_range,
                    "binding": (
                        f"{binding.scope}:{binding.interface}"
                        if binding and binding.interface
                        else binding.scope
                        if binding
                        else "unbound"
                    ),
                    "direction": binding.direction if binding else None,
                    "interface": binding.interface if binding else None,
                    "scope": rule.source_context,
                    "inactive": inactive,
                    "review": list(review),
                }
            )
    return rows


def build_nat_rows(derived):
    nat_rows = [
        {
            "policy_id": item.source_order,
            "policy_name": item.source_rule.name or item.source_rule.raw_line,
            "translation_type": item.translation_semantics,
            "translated_addresses": [
                value
                for value in (
                    item.source_rule.mapped_source,
                    item.source_rule.mapped_destination,
                    item.source_rule.pat_pool,
                )
                if value
            ],
            "egress_interfaces": [item.source_rule.destination_interface]
            if item.source_rule.destination_interface
            else [],
            "source_order": item.source_order,
            "effective_order": item.effective_order,
            "ordering_status": item.ordering_status,
            "section": item.section,
            "source_context": item.source_context,
            "scope": item.source_context,
            "review": list(item.issues),
        }
        for item in derived.nat.rules
    ]
    return nat_rows
