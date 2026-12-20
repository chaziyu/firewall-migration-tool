from __future__ import annotations


def _public_source_metadata(config):
    metadata = {
        key: value
        for key, value in config.source_metadata.items()
        if key
        not in {
            "field_accounting",
            "field_shapes",
            "lina_acl_rows",
            "lina_acl_bindings",
            "lina_acl_unidentified",
            "lina_policy_map_rows",
            "lina_unmapped_definitions",
            "lina_vpn_evidence",
            "lina_interface_reconciliation",
        }
    }
    if config.source_plane == "fmc-backup":
        links = metadata.get("revision_link_evidence")
        if isinstance(links, dict) and "links" in links:
            metadata["revision_link_evidence"] = {
                key: value for key, value in links.items() if key != "links"
            }
            metadata["revision_link_evidence"]["link_count"] = len(links["links"])
        manager = metadata.get("manager_link_evidence")
        if isinstance(manager, dict) and "references" in manager:
            metadata["manager_link_evidence"] = {
                key: value for key, value in manager.items() if key != "references"
            }
            metadata["manager_link_evidence"]["reference_count"] = len(
                manager["references"]
            )
    return metadata


def _typed_rows(config, section):
    from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

    excluded = {
        "name",
        "source_plane",
        "source_context",
        "source_id",
        "raw_lines",
        "raw_extra",
    }
    if section == "access_control_policies":
        excluded.add("rules")
    for item in getattr(config, section):
        details = sanitize_source_attributes(
            item.model_dump(mode="json", exclude_none=True, exclude=excluded)
        )
        if item.raw_extra and (
            config.source_plane == "fmc-backup"
            or section
            in {"security_intelligence_policies", "access_control_logging_settings"}
        ):
            details["settings"] = sanitize_source_attributes(item.raw_extra)
        rules = getattr(item, "rules", None)
        row = {
            "name": item.name
            if item.source_attributes.get("source_name_explicit", True)
            else None,
            "source_id": item.source_id,
            "source_plane": item.source_plane,
            "scope": item.source_context,
            "details": details,
        }
        if rules is not None:
            row["rule_count"] = len(rules)
        if section == "intrusion_rule_overrides":
            row.update(
                policy_name=item.parent_policy_name,
                rule_id=item.rule_id,
                state=item.state,
            )
        if section == "address_pools":
            row.update(
                address_family=item.address_family,
                start_address=item.start_address,
                end_address=item.end_address,
            )
        for key in (
            "enabled",
            "snort_version",
            "action",
            "realm_type",
            "position",
            "policy_name",
        ):
            if (value := getattr(item, key, None)) is not None:
                row[key] = value
        for key in (
            "dns_policy",
            "prefilter_policy",
            "network_analysis_policy",
            "identity_policy",
        ):
            if ref := getattr(item, key, None):
                row[key] = ref.name or ref.source_id
        yield row


def value(item):
    if item is None:
        return None
    if hasattr(item, "model_dump"):
        return item.model_dump(mode="python", exclude_none=True)
    if isinstance(item, dict):
        return item
    return item


def source_name(item):
    if item is None:
        return None
    attributes = getattr(item, "source_attributes", {}) or {}
    return item.name if attributes.get("source_name_explicit", True) else None


def ref(item, *, name_by_id):
    if item is None:
        return None
    if isinstance(item, str):
        return name_by_id.get(item, item)
    if isinstance(item, dict):
        sid = item.get("source_id") or item.get("id")
        return (
            item.get("name")
            or item.get("value")
            or (name_by_id.get(sid) if sid else None)
            or sid
            or item
        )
    sid = getattr(item, "source_id", None)
    return (
        getattr(item, "name", None)
        or getattr(item, "value", None)
        or (name_by_id.get(sid) if sid else None)
        or sid
    )


def selector(items, *, config, ref):
    if config.source_plane == "fmc-backup" and not items:
        return ["Unknown"]
    return [ref(item) for item in items or ()]


def scope(item):
    return (
        getattr(item, "source_context", None)
        or getattr(item, "domain_id", None)
        or getattr(item, "device_id", None)
    )


def scope_details(item):
    attributes = getattr(item, "source_attributes", {}) or {}
    return {
        "source_context": getattr(item, "source_context", None),
        "domain_id": getattr(item, "domain_id", None) or attributes.get("domain_id"),
        "device_id": getattr(item, "device_id", None) or attributes.get("device_id"),
        "device_name": attributes.get("device_name"),
        "virtual_router_id": attributes.get("virtual_router_id"),
        "virtual_router_name": attributes.get("virtual_router_name"),
        "parent_policy_id": attributes.get("parent_policy_id")
        or getattr(item, "policy_id", None),
        "parent_policy_name": attributes.get("parent_policy_name")
        or getattr(item, "policy_name", None),
    }


def generated_name(name, *, config):
    return (
        config.source_plane == "fmc-backup"
        and isinstance(name, str)
        and name.casefold().startswith(("fmc_inline_src_rule_", "fmc_inline_dst_rule_"))
    )


def references_for(item, *, compact, is_fmc_backup, result):
    if compact or not is_fmc_backup or not item.source_id:
        return {}
    indices = result.derived.backup_reference_index.get(
        (item.source_context, item.source_id), ()
    )
    return {
        "referenced_by": [
            {
                key: result.derived.resolved_references[index].get(key)
                for key in (
                    "owner",
                    "owner_id",
                    "field",
                    "source_plane",
                    "domain_id",
                    "device_id",
                )
            }
            for index in indices
        ]
    }
