from __future__ import annotations

from .shared import _project, display_scope


def build_vpn_inspector_rows(*, derived, ref_names, reference_fields, domain_names=None):
    # Community inspector is a configured association view, not an IPsec
    # tunnel health report. Keep unresolved or standalone VTIs visible.
    domain_names = domain_names or {}
    vpn_inspector = []
    for view in derived.vpn_views.views:
        community = view.community_source
        vpn_inspector.append(
            {
                "name": view.community_name
                or (view.vtis[0].name if view.vtis else None),
                "scope": display_scope(community.domain, community.domain_uid, domain_names)
                if community
                else (
                    display_scope(view.vtis[0].domain, view.vtis[0].domain_uid, domain_names)
                    if view.vtis
                    else None
                ),
                "community_type": view.community_type,
                "backup_community_type": getattr(community, "backup_community_type", None),
                "backup_routing_mode": getattr(community, "backup_routing_mode", None),
                "backup_meshed_in_center": getattr(community, "backup_meshed_in_center", None),
                "backup_route_through_center": getattr(community, "backup_route_through_center", None),
                "backup_key_exchange_links": getattr(community, "raw_extra", {}).get("backup-key-exchange-links"),
                "backup_ike_proposal_evidence": getattr(community, "raw_extra", {}).get("backup-ike-proposal-evidence"),
                "community_uid": view.community_uid,
                "gateways": ref_names(view.member_gateways),
                "clusters": ref_names(view.member_clusters),
                "interoperable_devices": ref_names(view.member_interoperable_devices),
                "centers": ref_names(view.center_members),
                "satellites": ref_names(view.satellite_members),
                "vpn_domains": ref_names(view.vpn_domains),
                "vtis": ref_names(view.vtis),
                "encryption_method": getattr(community, "encryption_method", None),
                "ike_properties": _project(view.ike_properties),
                "ipsec_properties": _project(view.ipsec_properties),
                "route_based": view.route_based,
                "operational_status": "Not collected",
                "issues": [_project(issue) for issue in view.issues],
                **(reference_fields(community) if community else {}),
            }
        )
    return vpn_inspector
