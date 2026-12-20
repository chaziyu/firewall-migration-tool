from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..model.source import CheckPointConfig
from .references import CPBrokenReference, CPReferenceIndex, CPReferenceKind, CPResolvedReference


@dataclass(frozen=True, slots=True)
class CPVPNCommunityTopology:
    community: Any; community_type: str | None; members: tuple[Any, ...] = (); centers: tuple[Any, ...] = (); satellites: tuple[Any, ...] = ()
    unresolved_members: tuple[CPBrokenReference, ...] = (); issues: tuple[CPBrokenReference, ...] = ()


@dataclass(frozen=True, slots=True)
class CPVTITopology:
    vti: Any; owning_gateway: Any | None; peer: Any | None; matching_communities: tuple[Any, ...] = (); issues: tuple[CPBrokenReference, ...] = ()
    correlation_basis: str | None = None


@dataclass(frozen=True, slots=True)
class CPVPNDomainTopology:
    domain: Any; members: tuple[Any, ...] = (); issues: tuple[CPBrokenReference, ...] = ()


@dataclass(frozen=True, slots=True)
class CPVPNTopology:
    communities: tuple[CPVPNCommunityTopology, ...] = (); vtis: tuple[CPVTITopology, ...] = ()
    vpn_domains: tuple[CPVPNDomainTopology, ...] = (); issues: tuple[CPBrokenReference, ...] = ()


def _resolve_many(owner, values, index, kinds, field):
    good = []; bad = []
    for value in values or ():
        result = index.resolve(value, owner=owner, expected_kinds=kinds, source_field=field)
        if isinstance(result, CPResolvedReference) and result.target is not None:
            good.append(result.target)
        elif isinstance(result, CPResolvedReference):
            bad.append(CPBrokenReference(owner, field, result.reference, tuple(kinds), "unresolved_device"))
        elif isinstance(result, CPBrokenReference):
            bad.append(result)
    return tuple(good), tuple(bad)


def build_vpn_topology(config: CheckPointConfig, references: CPReferenceIndex | None = None, interface_topology=None) -> CPVPNTopology:
    from .references import build_reference_index
    references = references or build_reference_index(config); communities = []; issues = []
    device_kinds = (CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER, CPReferenceKind.INTEROPERABLE_DEVICE)
    for community in config.vpn_communities:
        members, bad = _resolve_many(community, community.participating_gateways, references, device_kinds, "participating_gateways")
        centers, bad_center = _resolve_many(community, community.center, references, device_kinds, "center")
        satellites, bad_sat = _resolve_many(community, community.satellites, references, device_kinds, "satellites")
        # Role lists are explicit membership evidence. Preserve their order and
        # avoid duplicating devices also present in participating_gateways.
        members = tuple({id(item): item for item in (*members, *centers, *satellites)}.values())
        issues.extend((*bad, *bad_center, *bad_sat)); communities.append(CPVPNCommunityTopology(community, community.community_type, members, centers, satellites, (*bad, *bad_center, *bad_sat), (*bad, *bad_center, *bad_sat)))
    vpn_domains = []
    for domain in config.vpn_domains:
        members, bad = _resolve_many(domain, domain.members, references, device_kinds, "members")
        vpn_domains.append(CPVPNDomainTopology(domain, members, bad)); issues.extend(bad)
    vtis = []
    for vti in config.vtis:
        owner = references.resolve(vti.gateway, owner=vti, expected_kinds=device_kinds, source_field="gateway") if vti.gateway else None
        peer = references.resolve(vti.peer, owner=vti, expected_kinds=device_kinds, source_field="peer") if vti.peer else None
        owner_obj = owner.target if isinstance(owner, CPResolvedReference) else None
        peer_obj = peer.target if isinstance(peer, CPResolvedReference) else None
        vti_issues = tuple(item for item in (owner, peer) if isinstance(item, CPBrokenReference))
        # Membership can correlate a VTI with a community. It cannot establish
        # a direct tunnel or the community's routing mode.
        matching = tuple(item.community for item in communities if owner_obj is not None and peer_obj is not None
                         and owner_obj is not peer_obj
                         and any(member is owner_obj for member in item.members)
                         and any(member is peer_obj for member in item.members))
        vtis.append(CPVTITopology(vti, owner_obj, peer_obj, matching, vti_issues,
                                  "shared-community-membership" if matching else None)); issues.extend(vti_issues)
    return CPVPNTopology(tuple(communities), tuple(vtis), tuple(vpn_domains), tuple(issues))


__all__ = ["CPVPNCommunityTopology", "CPVPNDomainTopology", "CPVPNTopology", "CPVTITopology", "build_vpn_topology"]
