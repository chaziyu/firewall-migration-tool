"""FortiGate reference contracts, candidate registration and findings."""

from .broken import collect_broken_references as collect_broken_references
from .index import ReferenceIndex as ReferenceIndex
from .models import (
    AdministratorRemoteGroupResolution as AdministratorRemoteGroupResolution,
    BrokenReference as BrokenReference,
    DuplicateObject as DuplicateObject,
    ReferenceCandidate as ReferenceCandidate,
    ReferenceKey as ReferenceKey,
    ReferenceKind as ReferenceKind,
    ReferenceResolution as ReferenceResolution,
    RemoteGroupMatch as RemoteGroupMatch,
    ResolvedReference as ResolvedReference,
    ResolutionStatus as ResolutionStatus,
)
from .registration import build_reference_index as build_reference_index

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
]
