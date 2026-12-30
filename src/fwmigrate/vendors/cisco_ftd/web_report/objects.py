from __future__ import annotations

from ..address_semantics import classify_address

from ..derived.reconciliation import (
    address_reconcile_key,
    fqdn_cli_candidate,
    fqdn_evidence,
    group_evidence,
    group_reconcile_key,
    reconciliation_scope,
    reconcile_named_records,
    service_reconcile_key,
)


def address_rows(
    *,
    compact,
    config,
    detail_section,
    generated_name,
    is_fmc_backup,
    references_for,
    result,
    scope,
    scope_details,
    source_name,
    value,
):
    evidence = getattr(getattr(result, "derived", None), "fqdn_evidence", {})
    candidates = getattr(getattr(result, "derived", None), "fqdn_candidates", {})
    rows = []
    for item in config.network_addresses:
        if detail_section == "generated_objects" and not generated_name(
            source_name(item)
        ):
            continue
        row = {
            "source_id": item.source_id,
            "name": source_name(item),
            "value": item.value if compact else value(item.value),
            "type": item.address_type,
            **classify_address(item).as_dict(),
            "fqdn_reference_unverified": item.source_attributes.get(
                "fqdn_reference_unverified"
            ),
            "scope": scope(item),
            "source_plane": item.source_plane,
            **({"_reconcile_scope": reconciliation_scope(item)} if is_fmc_backup else {}),
        }
        if not compact:
            # Merge references from both planes before formatting the surviving row.
            row["_item"] = item
            row.update(references_for(item))
        rows.append(row)
    rows = reconcile_named_records(
        rows, is_fmc_backup=is_fmc_backup, key_fn=address_reconcile_key
    )
    if not compact:
        for row in rows:
            item = row.pop("_item")
            if evidence and (status := fqdn_evidence(item, evidence)):
                row["fqdn_evidence"] = status
            if candidates and (candidate := fqdn_cli_candidate(item, candidates)):
                row["fqdn_cli_candidate"] = candidate
            details = scope_details(item)
            row.update(
                address_family=item.address_family or row.get("literal_ip_family"),
                description=item.description,
                scope_details=details,
                **details,
            )
    return rows


def group_rows(
    *,
    compact,
    config,
    detail_section,
    generated_name,
    is_fmc_backup,
    ref,
    references_for,
    scope,
    scope_details,
    source_name,
):
    rows = []
    for item in config.network_groups:
        if detail_section == "generated_objects" and not generated_name(
            source_name(item)
        ):
            continue
        row = {
            "source_id": item.source_id,
            "name": source_name(item),
            **({"_members": group_evidence(item)} if is_fmc_backup else {}),
            "members": [
                ref(member)
                for member in (*(item.members or ()), *(item.literal_members or ()))
            ],
            "scope": scope(item),
            "source_plane": item.source_plane,
            **({"_reconcile_scope": reconciliation_scope(item)} if is_fmc_backup else {}),
        }
        if not compact:
            details = scope_details(item)
            row.update(
                _item=item,
                description=item.description,
                scope_details=details,
                **references_for(item),
                **details,
            )
        rows.append(row)
    rows = reconcile_named_records(
        rows, is_fmc_backup=is_fmc_backup, key_fn=group_reconcile_key
    )
    for row in rows:
        row.pop("_item", None)
    return rows


def build_service_sections(
    config, scope_details, references_for, source_name, scope, value, is_fmc_backup, ref
):
    services = []
    for item in config.protocol_port_objects:
        details = scope_details(item)
        services.append(
            {
                **references_for(item),
                "source_id": item.source_id,
                "name": source_name(item),
                "protocol": item.protocol,
                "port": item.ports if item.ports is not None else item.port if item.port is not None else item.end_port,
                "end_port": item.end_port,
                "description": item.description,
                "overrides": item.override_metadata,
                "source_port": item.source_attributes.get("source_port"),
                "destination_port": item.source_attributes.get("destination_port"),
                "icmp_type": item.icmp_type,
                "icmp_code": item.icmp_code,
                "scope": scope(item),
                "scope_details": details,
                **details,
                "source_plane": item.source_plane,
                **({"_reconcile_scope": reconciliation_scope(item)} if is_fmc_backup else {}),
            }
        )
    services = reconcile_named_records(
        services, is_fmc_backup=is_fmc_backup, key_fn=service_reconcile_key
    )
    service_groups = []
    for item in config.port_object_groups:
        details = scope_details(item)
        service_groups.append(
            {
                **references_for(item),
                "inline_members": item.raw_extra.get("inline_service_members", []),
                "source_id": item.source_id,
                **({"_members": group_evidence(item)} if is_fmc_backup else {}),
                "name": source_name(item),
                "members": [ref(member) for member in item.members or ()],
                "description": item.description,
                "overrides": item.override_metadata,
                "scope": scope(item),
                "scope_details": details,
                **details,
                "source_plane": item.source_plane,
                **({"_reconcile_scope": reconciliation_scope(item)} if is_fmc_backup else {}),
            }
        )
    service_groups = reconcile_named_records(
        service_groups, is_fmc_backup=is_fmc_backup, key_fn=group_reconcile_key
    )
    schedules = []
    for item in config.time_ranges:
        details = scope_details(item)
        schedules.append(
            {
                "name": source_name(item),
                "value": value(item),
                "scope": scope(item),
                "scope_details": details,
                **details,
                "source_plane": item.source_plane,
            }
        )
    return services, service_groups, schedules
