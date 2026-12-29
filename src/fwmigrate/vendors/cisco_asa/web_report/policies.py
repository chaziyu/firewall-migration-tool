from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
from typing import Any

from fwmigrate.source_reporting.cell_values import match_conditions_text

from ..presentation import source_value, safe_value


def _port_text(port):
    if port is None:
        return None
    return port.raw or " ".join(part for part in (port.operator, " ".join(port.values), port.object_name) if part)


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
        conditions = []
        for label, value in (
            ("Source port", _port_text(rule.source_port)),
            ("Destination port", _port_text(rule.destination_port)),
            ("ICMP type", rule.icmp_type), ("ICMP code", rule.icmp_code),
            ("ICMP group", rule.icmp_object_group), ("User", rule.user),
            ("User group", rule.user_group), ("Security group", rule.security_group),
            ("Source security group", rule.source_security_group_value),
            ("Destination security group", rule.destination_security_group_value),
            ("Time range", rule.time_range),
        ):
            conditions.append((label, value))
        for binding in matching or (None,):
            rows.append(
                {
                    "policy_id": rule.source_order,
                    "match_conditions": match_conditions_text(conditions),
                    "source_port": _port_text(rule.source_port),
                    "destination_port": _port_text(rule.destination_port),
                    "source_endpoint": safe_value(src_endpoint),
                    "destination_endpoint": safe_value(dst_endpoint),
                    "icmp_type": rule.icmp_type,
                    "icmp_code": rule.icmp_code,
                    "icmp_object_group": rule.icmp_object_group,
                    "user": rule.user,
                    "user_group": rule.user_group,
                    "security_group": rule.security_group,
                    "source_security_group_type": rule.source_security_group_type,
                    "source_security_group_value": rule.source_security_group_value,
                    "destination_security_group_type": rule.destination_security_group_type,
                    "destination_security_group_value": rule.destination_security_group_value,
                    "log_enabled": rule.log_enabled,
                    "log_level": rule.log_level,
                    "log_interval": rule.log_interval,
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
            "source_interface": item.source_rule.source_interface,
            "destination_interface": item.source_rule.destination_interface,
            "original_source": item.source_rule.real_source,
            "original_destination": item.source_rule.real_destination,
            "translated_source": item.source_rule.mapped_source,
            "translated_destination": item.source_rule.mapped_destination,
            "incoming_original_destination": item.source_rule.mapped_destination if item.source_rule.destination_mode == "static" else None,
            "incoming_translated_destination": item.source_rule.real_destination if item.source_rule.destination_mode == "static" else None,
            "original_service": item.source_rule.original_service,
            "translated_service": item.source_rule.translated_service,
            "service_operand_1": item.source_rule.service_operand_1,
            "service_operand_2": item.source_rule.service_operand_2,
            "service_protocol": item.source_rule.service_protocol,
            "service_mapping": asdict(item.service_mapping) if item.service_mapping else None,
            "object_service_port_action": item.object_service_port_action,
            "pat_pool": item.source_rule.pat_pool,
            "source_mode": item.source_rule.source_mode,
            "mapped_source_mode": item.source_rule.mapped_source_mode,
            "destination_mode": item.source_rule.destination_mode,
            **{field: source_value(item.source_rule, field) for field in (
                "identity_nat", "inactive", "route_lookup", "no_proxy_arp", "unidirectional", "net_to_net"
            )},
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
