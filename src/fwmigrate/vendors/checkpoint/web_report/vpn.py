from __future__ import annotations

from .shared import _project


def build_vpn_inspector_rows(*, derived, ref_names, reference_fields):
    # Community inspector is a configured association view, not an IPsec
    # tunnel health report. Keep unresolved or standalone VTIs visible.
    vpn_inspector = []
    for view in derived.vpn_views.views:
        community = view.community_source
        vpn_inspector.append(
            {
                "name": view.community_name
                or (view.vtis[0].name if view.vtis else None),
                "scope": (community.domain_uid or community.domain)
                if community
                else (
                    (view.vtis[0].domain_uid or view.vtis[0].domain)
                    if view.vtis
                    else None
                ),
                "community_type": view.community_type,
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
