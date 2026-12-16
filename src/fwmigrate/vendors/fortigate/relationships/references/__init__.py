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
    resolve_ipam_pool as resolve_ipam_pool,
    resolve_proxy_address_refs as resolve_proxy_address_refs,
    resolve_scoped_reference as resolve_scoped_reference,
    resolve_sdwan_service_sla as resolve_sdwan_service_sla,
    resolve_switch_8021x_refs as resolve_switch_8021x_refs,
)
from .models import (
    AdministratorRemoteGroupResolution as AdministratorRemoteGroupResolution,
    BrokenReference as BrokenReference,
    DuplicateObject as DuplicateObject,
    ReferenceIndex as ReferenceIndex,
    ReferenceKind as ReferenceKind,
    RemoteGroupMatch as RemoteGroupMatch,
    ResolvedReference as ResolvedReference,
)
