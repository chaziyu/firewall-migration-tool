from __future__ import annotations

from dataclasses import asdict, is_dataclass


def without_internal_source_provenance(value):
    """Keep internal locator metadata out of the legacy report projection."""

    if isinstance(value, dict):
        attributes = value.get("source_attributes")
        if isinstance(attributes, dict) and "source_provenance" in attributes:
            value["source_attributes"] = {
                key: item for key, item in attributes.items() if key != "source_provenance"
            }
        for item in value.values():
            without_internal_source_provenance(item)
        return value
    if isinstance(value, list):
        for item in value:
            without_internal_source_provenance(item)
        return value
    if isinstance(value, tuple):
        for item in value:
            without_internal_source_provenance(item)
    return value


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


def _public_source_metadata(config, result=None):
    analysis_keys = {
        "completeness_dimensions",
        "extraction_accounting",
        "processing_seconds",
        "temporary_disk",
    }
    metadata = {
        key: value
        for key, value in config.source_metadata.items()
        if key not in analysis_keys | {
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
    for metadata_key, result_key in (
        ("completeness_dimensions", "completeness_dimensions"),
        ("extraction_accounting", "extraction_accounting"),
        ("processing_seconds", "processing_seconds"),
        ("temporary_disk", "temporary_disk"),
    ):
        value = getattr(result, result_key, None)
        if value is not None and is_dataclass(value):
            value = asdict(value)
        if value:
            metadata[metadata_key] = value
        elif metadata_key in config.source_metadata:
            # Keep the established wire shape for results created by older callers.
            metadata[metadata_key] = config.source_metadata[metadata_key]
    if config.source_plane == "fmc-backup":
        metadata["lina_dns_groups"] = _lina_dns_groups(config)
        revision_evidence = config.revision_link_evidence
        links = revision_evidence.model_dump(mode="python", exclude_unset=True) if revision_evidence else None
        if links is not None and "links" in links:
            metadata["revision_link_evidence"] = {
                key: value for key, value in links.items() if key != "links"
            }
            metadata["revision_link_evidence"]["link_count"] = len(links["links"])
        manager_evidence = config.manager_link_evidence
        manager = manager_evidence.model_dump(mode="python", exclude_unset=True) if manager_evidence else None
        if manager is not None and "references" in manager:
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
            mask = item.source_representation.get("mask") if isinstance(item.source_representation, dict) else None
            row.update(
                address_family=item.address_family,
                start_address=item.start_address,
                end_address=item.end_address,
                mask=mask,
            )
        elif section == "ra_vpn_connection_profiles":
            conn = item.connection_settings or {}
            row.update(
                parent_policy_name=item.parent_policy_name,
                authentication_method=item.authentication_method,
                default_group_policy=ref(item.default_group_policy, name_by_id={}) if item.default_group_policy else None,
                address_pools=[ref(p, name_by_id={}) for p in (item.address_pools or ())] or None,
                realm=ref(item.realm, name_by_id={}) if item.realm else None,
                authentication_server=ref(item.authentication_server, name_by_id={}) if item.authentication_server else None,
                authorization_server=ref(item.authorization, name_by_id={}) if item.authorization else None,
                accounting_server=ref(item.accounting_server, name_by_id={}) if item.accounting_server else None,
                authorization_required=conn.get("authorization_required"),
                secondary_auth_required=conn.get("secondary_authentication_required"),
                use_local_auth=conn.get("use_local_auth"),
                fallback_realm=conn.get("fallback_realm"),
            )
        elif section == "ra_vpn_policies":
            row.update(
                connection_profiles=[ref(r, name_by_id={}) for r in (item.connection_profiles or ())] or None,
                group_policies=[ref(r, name_by_id={}) for r in (item.group_policies or ())] or None,
                address_pools=[ref(r, name_by_id={}) for r in (item.address_pools or ())] or None,
                realms=[ref(r, name_by_id={}) for r in (item.realms or ())] or None,
                access_interfaces=[ref(r, name_by_id={}) for r in (item.access_interfaces or ())] or None,
                certificates=[ref(r, name_by_id={}) for r in (item.certificates or ())] or None,
            )
        elif section == "group_policies":
            conn = item.connection_settings or {}
            row.update(
                protocols=item.protocols,
                split_tunnel_policy=item.split_tunnel_policy,
                ipv6_split_tunnel_policy=conn.get("ipv6_split_tunnel_policy"),
                split_dns=item.split_dns,
                split_tunnel_dns_enabled=conn.get("split_tunnel_dns_enabled"),
                dns_servers=item.dns_servers,
                is_internal=conn.get("is_internal"),
            )
        elif section == "ike_policies":
            row.update(
                ike_version=item.ike_version,
                priority=item.priority,
                lifetime_in_seconds=item.lifetime_in_seconds,
                encryption_algorithms=item.encryption_algorithms,
                integrity_algorithms=item.integrity_algorithms,
                prf_integrity_algorithms=item.prf_integrity_algorithms,
                diffie_hellman_groups=item.diffie_hellman_groups,
            )
        elif section == "ipsec_proposals":
            row.update(
                ike_version=item.ike_version,
                esp_encryption=item.esp_encryption,
                esp_hash=item.esp_hash,
                encryption_algorithms=item.encryption_algorithms,
                integrity_algorithms=item.integrity_algorithms,
            )
        elif section == "security_zones":
            ifaces = [ref(r, name_by_id={}) for r in (item.interfaces or ())]
            row.update(
                interface_count=len(ifaces),
                interfaces=ifaces or None,
                zone_type=item.zone_type,
            )
        elif section == "access_control_policies":
            row.update(
                description=item.description,
                default_action=ref(item.default_action, name_by_id={}) if item.default_action else None,
            )
        elif section == "security_intelligence_policies":
            raw = item.raw_extra or {}
            si_rules = raw.get("native_si_rules")
            pseudo = raw.get("pseudo_rules")
            row.update(
                rule_count=len(si_rules) if isinstance(si_rules, list) else (len(pseudo) if isinstance(pseudo, list) else None),
                dns_logging=raw.get("dns_logging"),
            )
        elif section in {"intrusion_policies", "network_analysis_policies"}:
            raw = item.raw_extra or {}
            row.update(
                description=getattr(item, "description", None) or raw.get("description"),
                base_policy=(raw.get("base_policy_label_unverified") or raw.get("base_policy_id")
                             or getattr(getattr(item, "base_policy", None), "source_id", None)),
            )
        elif section == "dns_policies":
            row.update(description=item.description)
        elif section == "identity_policies":
            cats = (item.raw_extra or {}).get("categories")
            row.update(category_count=len(cats) if isinstance(cats, list) else None)
        elif section == "prefilter_policies":
            da = (item.raw_extra or {}).get("default_action")
            row.update(default_action=ref(da, name_by_id={}) if da else None)
        elif section == "variable_sets":
            vars_map = (item.raw_extra or {}).get("variables")
            row.update(variable_count=len(vars_map) if isinstance(vars_map, (dict, list)) else None)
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
                hidden=item.hidden,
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
            if policy_ref := getattr(item, key, None):
                row[key] = policy_ref.name or policy_ref.source_id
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
        **({"native_interface_attributes": attributes["native_interface_attributes"]}
           if attributes.get("native_interface_attributes") else {}),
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
                    "owner_section",
                    "field",
                    "source_plane",
                    "source_context",
                    "domain_id",
                    "device_id",
                )
            }
            for index in indices
        ]
    }


def reference_names(config, *, include_references=True, derived=None):
    """Build the same conservative reference index for all report formats."""
    is_fmc_backup = config.source_plane == "fmc-backup"
    if is_fmc_backup and derived is None:
        # Without scoped resolution, an ID alone cannot establish a display name.
        return {}
    if is_fmc_backup and derived is not None:
        if not include_references:
            return {}
        candidates = {}
        ambiguous = set()
        for edge in derived.resolved_references:
            sid, name = edge.get("target_id"), edge.get("target_name")
            if not sid or not name or not edge.get("target_name_explicit", True):
                continue
            identity = (name, edge.get("kind"), edge.get("target_source_context"),
                        edge.get("target_domain_id"), edge.get("target_device_id"))
            if sid in candidates and candidates[sid] != identity:
                ambiguous.add(sid)
            candidates[sid] = identity
        # A global display lookup cannot safely represent an ID that also
        # failed resolution in another scope or for another expected kind.
        ambiguous.update(issue.reference_id for issue in derived.unresolved_references if issue.reference_id)
        return {sid: identity[0] for sid, identity in candidates.items() if sid not in ambiguous}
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
