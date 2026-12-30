"""FortiGate reference resolution and dependency relationships."""

from __future__ import annotations

from .broken import collect_broken_references as collect_broken_references
from .index import (
    build_reference_index as build_reference_index,
    index_dns_domain_filter_tables as index_dns_domain_filter_tables,
    resolve_administrator_remote_groups as resolve_administrator_remote_groups,
    resolve_auth_schemes as resolve_auth_schemes,
    resolve_dns_domain_filter_table as resolve_dns_domain_filter_table,
    resolve_internet_service_name as resolve_internet_service_name,
    resolve_proxy_address_refs as resolve_proxy_address_refs,
    resolve_scoped_reference as resolve_scoped_reference,
    resolve_sdwan_service_sla as resolve_sdwan_service_sla,
    resolve_switch_8021x_refs as resolve_switch_8021x_refs,
)
from .models import (
    AdministratorRemoteGroupResolution as AdministratorRemoteGroupResolution,
    BrokenReference as BrokenReference,
    DuplicateObject as DuplicateObject,
    ReferenceCandidate as ReferenceCandidate,
    ReferenceIndex as ReferenceIndex,
    ReferenceKey as ReferenceKey,
    ReferenceKind as ReferenceKind,
    ReferenceResolution as ReferenceResolution,
    RemoteGroupMatch as RemoteGroupMatch,
    ResolvedReference as ResolvedReference,
    ResolutionStatus as ResolutionStatus,
)
from .ipam import IPAMPoolIndex as IPAMPoolIndex
from .ipam import build_ipam_pool_index as build_ipam_pool_index
from .ipam import resolve_ipam_pool as resolve_ipam_pool
from .scope import owned_vdom as owned_vdom, reference_scope_for as reference_scope_for

__all__ = [
    "AdministratorRemoteGroupResolution",
    "BrokenReference",
    "DuplicateObject",
    "ReferenceCandidate",
    "ReferenceIndex",
    "ReferenceKey",
    "ReferenceKind",
    "ReferenceResolution",
    "RemoteGroupMatch",
    "ResolvedReference",
    "ResolutionStatus",
    "build_reference_index",
    "collect_broken_references",
    "index_dns_domain_filter_tables",
    "owned_vdom",
    "reference_scope_for",
    "resolve_administrator_remote_groups",
    "resolve_auth_schemes",
    "resolve_dns_domain_filter_table",
    "resolve_internet_service_name",
    "IPAMPoolIndex",
    "build_ipam_pool_index",
    "resolve_ipam_pool",
    "resolve_proxy_address_refs",
    "resolve_scoped_reference",
    "resolve_sdwan_service_sla",
    "resolve_switch_8021x_refs",
]
