from __future__ import annotations

from .shared import _name


def build_vpn_rows(derived):
    vpn_rows = [
        {
            "kind": item.topology_type,
            "name": _name(item.source_identity),
            "attachment": _name(item.interface) or item.tunnel_interface,
            "peer": list(item.peers),
            "crypto": {
                "crypto_map": item.crypto_map,
                "transform_sets": [_name(value) for value in item.transform_sets],
                "ikev2_proposals": [_name(value) for value in item.ikev2_proposals],
                "ipsec_profile": item.ipsec_profile,
            },
            "topology": {
                "sequence": item.crypto_map_sequence,
                "crypto_acl": _name(item.crypto_acl),
                "selector_acl": _name(item.selector_acl),
                "tunnel_source": item.tunnel_source,
                "tunnel_destination": item.tunnel_destination,
                "resolution_status": item.resolution_status,
            },
            "review": list(item.issues),
            "scope": item.source_context,
        }
        for item in derived.vpn.ipsec_topologies
    ]
    return vpn_rows
