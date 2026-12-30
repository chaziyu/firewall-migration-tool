from __future__ import annotations

SI_RESOURCES = {
    "customsiurllists",
    "customsiiplists",
    "siurllists",
    "siurlfeeds",
    "siiplists",
    "siipfeeds",
}


RESOURCE_SECTIONS = {
    "security_intelligence": {
        "IPListObject",
        "DNSListObject",
        "URLListObject",
        "SHAListObject",
    },
    "url_objects": {"URLObject"},
    "vpn_policy_settings": {"VPNPolicy", "VPNPeer"},
    "network_discovery": {"NetworkDiscovery"},
    "rule_classifications": {"RuleClassification"},
    "external_ca_metadata": {"PKI_ExternalCA"},
    "file_lists": {"FileList"},
    "geolocation_configuration": {"GeolocationConfiguration"},
    "url_reputation": {"URLReputation"},
    "inspection_settings": {"FilesMalwareSettings", "SSLPolicySettings", "VMSPolicySettings",
                            "IntrusionLayer", "IntrusionPDL"},
    "archived_platform_evidence": {"VMSPlatformSetting"},
}


TYPED_SECTIONS = (
    "intrusion_policies",
    "network_analysis_policies",
    "variable_sets",
    "dns_policies",
    "file_policies",
    "decryption_policies",
    "security_intelligence_policies",
    "access_control_policies",
    "prefilter_policies",
    "prefilter_rules",
    "identity_policies",
    "realms",
    "fmc_users",
    "realm_user_groups",
    "realm_users",
    "local_realm_users",
    "url_categories",
    "security_zones",
    "ra_vpn_policies",
    "ra_vpn_connection_profiles",
    "group_policies",
    "ike_policies",
    "ipsec_proposals",
    "access_control_logging_settings",
    "intrusion_rule_overrides",
    "address_pools",
)


BACKUP_DETAIL_SECTIONS = (
    *TYPED_SECTIONS,
    "fmc_coverage",
    "inspection_policies",
    *RESOURCE_SECTIONS,
    "archived_vpn_evidence",
    "archived_ha_evidence",
    "archived_interface_evidence",
    "archived_acl_evidence",
    "archived_object_evidence",
    "system_settings",
    "fmc_system_configuration",
    "fmc_protocol_inspection",
    "fmc_interface_settings",
    "fmc_routing_settings",
)


def _coverage(config, counts):
    if config.source_plane != "fmc-backup":
        for part in config.collection_metadata.parts:
            status = (
                "CONFIRMED EMPTY"
                if part.complete and part.count == 0
                else "COMPLETE"
                if part.complete
                else "PARTIAL"
                if part.count
                else "UNAVAILABLE"
            )
            yield {
                "name": part.name,
                "count": part.count,
                "status": status,
                "source_plane": config.source_plane,
            }
        return
    yield from (row.model_dump(mode="python", exclude_unset=True) for row in config.field_accounting)
    # An absent family in a deployment subset is never proof of emptiness.
    for key, count in {
        **counts,
        "vpn_tunnels": len(config.s2s_vpn_topologies) + len(config.s2s_vpn_endpoints),
    }.items():
        if key in {"inspection_policies", "source_inventory", "extraction_coverage"}:
            continue
        yield {
            "name": key.replace("_", " ").title(),
            "count": count,
            "status": "PARTIAL" if count else "UNAVAILABLE",
            "source_plane": "fmc-backup-lina"
            if key in {"archived_vpn_evidence", "archived_interface_evidence"}
            else "fmc-backup-vms"
            if key
            in {
                "inspection_settings",
                "address_pools",
                "vpn_policy_settings",
                "ra_vpn_policies",
                "ra_vpn_connection_profiles",
                "group_policies",
                "ike_policies",
                "ipsec_proposals",
                "vpn_tunnels",
            }
            else config.source_plane,
        }
    for part in config.collection_metadata.parts:
        if part.complete and part.count == 0:
            yield {
                "name": part.name,
                "count": 0,
                "status": "CONFIRMED EMPTY",
                "source_plane": config.source_plane,
            }


def _section_counts(config):
    backup_section_counts = {}
    if config.source_plane == "fmc-backup":
        from ..snapshot_reporting import snapshot_object_count

        backup_section_counts = {
            "archived_object_evidence": snapshot_object_count(config),
            "inspection_policies": sum(
                len(getattr(config, name))
                for name in (
                    "intrusion_policies",
                    "network_analysis_policies",
                    "dns_policies",
                    "identity_policies",
                    "prefilter_policies",
                    "variable_sets",
                )
            ),
            **{
                section: sum(
                    item.source_attributes.get("resource_type") in kinds
                    for item in config.native_resources
                )
                for section, kinds in RESOURCE_SECTIONS.items()
            },
            "archived_vpn_evidence": len(
                config.source_metadata.get("lina_vpn_evidence", [])
            ),
            "archived_ha_evidence": len(
                config.archived_device_evidence.ha_records if config.archived_device_evidence else ()
            ),
            "archived_interface_evidence": len(
                config.source_metadata.get("lina_interface_reconciliation", [])
            ) + sum(item.source_attributes.get("resource_type") == "VMSInterface"
                    for item in config.native_resources),
            "archived_acl_evidence": len(
                config.source_metadata.get("lina_acl_rows", [])
            )
            + len(config.source_metadata.get("lina_acl_unidentified", []))
            + sum(item.source_attributes.get("resource_type") in {"VMSAccessControlRule", "UnassignedFirewallRule"}
                  for item in config.native_resources),
            "system_settings": len(config.management_settings),
        }
        from ..vpn_reporting import archived_vpn_settings
        from ..diagnostics import fmc_coverage_rows
        from ..system_reporting import (interface_setting_rows, protocol_inspection_rows, routing_setting_rows,
                                        system_configuration_rows)

        backup_section_counts["vpn_policy_settings"] += sum(1 for _ in archived_vpn_settings(config))
        backup_section_counts["extraction_coverage"] = sum(1 for _ in fmc_coverage_rows(config))
        for key, rows in (("fmc_system_configuration", system_configuration_rows),
                          ("fmc_protocol_inspection", protocol_inspection_rows),
                          ("fmc_interface_settings", interface_setting_rows), ("fmc_routing_settings", routing_setting_rows)):
            backup_section_counts[key] = sum(1 for _ in rows(config))
    else:
        backup_section_counts["security_intelligence"] = sum(
            item.source_attributes.get("resource_type") in SI_RESOURCES
            for item in config.native_resources
        )
    backup_section_counts.update(
        {key: len(getattr(config, key)) for key in TYPED_SECTIONS}
    )
    backup_section_counts["system_settings"] = len(config.management_settings)
    return backup_section_counts
