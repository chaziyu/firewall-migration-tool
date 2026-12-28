from __future__ import annotations


def _lina_dns_groups(config):
    """Retain DNS group identity and configured ordering, not DHCP DNS."""
    from ipaddress import ip_address

    def address(value):
        try:
            return str(ip_address(value))
        except ValueError:
            return None

    groups = {}
    for item in config.management_settings:
        if item.setting != "dns servers" or item.source_attributes.get("source_plane") != "fmc-backup-lina":
            continue
        values = item.values
        if not values:
            continue
        group, addresses = ("", values) if address(values[0]) else (values[0], values[1:])
        servers = groups.setdefault(group, [])
        for value in addresses:
            if (ip := address(value)) and ip not in servers:
                servers.append(ip)
    return {group: servers for group, servers in groups.items() if servers}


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
        metadata["lina_dns_groups"] = _lina_dns_groups(config)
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
        elif section == "fmc_users":
            attrs = item.source_attributes or {}
            row.update(
                username=item.username,
                authentication_type=item.authentication_type,
                password_configured=attrs.get("password_configured"),
                cli_priv=attrs.get("cli_priv"),
                roles=[r.name or r.source_id for r in (item.roles or ())],
                last_login=attrs.get("last_login"),
                last_login_remote_ip=attrs.get("last_login_remote_ip"),
                time_zone=attrs.get("time_zone"),
                deleted=attrs.get("deleted"),
                source_plane=attrs.get("source_plane") or item.source_plane,
            )
        elif section == "realm_user_groups":
            attrs = item.source_attributes or {}
            row.update(
                realm=item.realm.name if item.realm else None,
                for_policy=item.for_policy,
                membership_filter=attrs.get("membership_filter"),
                source_plane=attrs.get("source_plane") or item.source_plane,
            )
        elif section == "realm_users":
            attrs = item.source_attributes or {}
            row.update(
                username=item.username,
                realm=item.realm.name if item.realm else attrs.get("realm_name"),
                for_policy=item.for_policy,
                sync_status=attrs.get("sync_status"),
                email=attrs.get("email"),
                dept=attrs.get("dept"),
                has_login=attrs.get("has_login"),
                deleted=attrs.get("deleted"),
                last_synced=item.last_synced,
                source_plane=attrs.get("source_plane") or item.source_plane,
            )
        elif section == "local_realm_users":
            attrs = item.source_attributes or {}
            row.update(
                username=item.username,
                password_configured=item.password_configured,
                privilege=attrs.get("privilege"),
                encrypted=attrs.get("encrypted"),
                source_plane=attrs.get("source_plane") or item.source_plane,
            )
        elif section == "realms":
            attrs = item.source_attributes or {}
            row.update(
                base_dn=item.base_dn,
                group_dn=item.group_dn,
                ad_primary_domain=item.ad_primary_domain,
                directory_count=len(item.directory_configurations)
                if item.directory_configurations is not None
                else attrs.get("directory_count"),
                included_group_count=len(item.included_groups)
                if item.included_groups is not None
                else attrs.get("included_group_count"),
                sql_deleted=attrs.get("sql_deleted"),
                source_plane=attrs.get("source_plane") or item.source_plane,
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


def reference_names(config, *, include_references=True):
    """Build the same conservative reference index for all report formats."""
    is_fmc_backup = config.source_plane == "fmc-backup"
    name_by_id: dict[str, str] = {}
    ambiguous_names = set()
    if include_references:
        for coll in (
            config.network_addresses,
            config.network_groups,
            config.protocol_port_objects,
            config.port_object_groups,
            config.security_zones,
            config.applications,
            config.url_categories,
            config.intrusion_policies,
            config.file_policies,
            config.variable_sets,
            config.time_ranges,
            config.device_interfaces,
            config.dns_policies,
            config.identity_policies,
            config.prefilter_policies,
            config.network_analysis_policies,
            config.group_policies,
            config.ra_vpn_policies,
            config.ra_vpn_connection_profiles,
            config.address_pools,
            config.certificates,
            config.certificate_maps,
            config.realms,
        ):
            for obj in coll:
                sid = getattr(obj, "source_id", None)
                oname = getattr(obj, "name", None)
                if (
                    is_fmc_backup
                    and sid
                    and sid in name_by_id
                    and name_by_id[sid] != oname
                ):
                    ambiguous_names.add(sid)
                if sid and oname and sid not in name_by_id:
                    name_by_id[sid] = oname

    for sid in ambiguous_names:
        name_by_id.pop(sid, None)

    return name_by_id
