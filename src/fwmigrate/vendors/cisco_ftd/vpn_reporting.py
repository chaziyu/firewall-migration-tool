"""Source-scoped VPN evidence for archived reports."""


def archived_vpn_settings(config):
    for collection in ("s2s_ike_settings", "s2s_ipsec_settings", "ra_vpn_ipsec_settings"):
        for item in getattr(config, collection):
            if item.source_plane == "fmc-backup-vms":
                yield collection, item


def vpn_setting_details(item):
    return item.model_dump(mode="json", exclude_none=True, exclude={
        "name", "source_id", "source_plane", "source_context", "source_attributes", "raw_extra", "explicit_fields",
    })


def archived_s2s_rows(config):
    for collection in ("s2s_vpn_topologies", "s2s_vpn_endpoints", "s2s_ike_settings",
                       "s2s_ipsec_settings", "s2s_advanced_settings", "ike_policies", "ipsec_proposals"):
        for item in getattr(config, collection):
            if item.source_plane.startswith("fmc-backup"):
                yield (collection, item.name, item.source_id, item.source_plane, item.source_context,
                       item.source_attributes.get("parent_topology_id"), vpn_setting_details(item), item.raw_extra)
