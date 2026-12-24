"""Vendor-native juniper_srx common models."""

from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


def _freeze_candidate_value(value):
    if isinstance(value, dict):
        return frozenset((_freeze_candidate_value(key), _freeze_candidate_value(item)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_candidate_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_candidate_value(item) for item in value)
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


class CandidateHistory(dict[str, list]):
    """Ordered candidate history with an index for duplicate source candidates."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._candidates_by_identity = {}
        self._candidates_by_value = {}
        self._indexed_fields = set()

    @staticmethod
    def _identity(candidate):
        group_chain = candidate.provenance.source_group_chain if candidate.provenance else ()
        return (candidate.field_key, _freeze_candidate_value(candidate.value),
                tuple(candidate.target_path), tuple(group_chain))

    def append_candidate(self, field, candidate):
        entries = self.setdefault(field, [])
        self._ensure_index(field)
        identity = self._identity(candidate)
        matches = self._candidates_by_identity.get((field, identity), ())
        if any(item.status == candidate.status for item in matches):
            return
        entries.append(candidate)
        self._candidates_by_identity.setdefault((field, identity), []).append(candidate)
        value_key = self._semantic_key(candidate.value)
        self._candidates_by_value.setdefault((field, value_key), []).append(candidate)

    def _ensure_index(self, field):
        if field in self._indexed_fields:
            return
        for item in self.get(field, ()):
            identity = self._identity(item)
            self._candidates_by_identity.setdefault((field, identity), []).append(item)
            value_key = self._semantic_key(item.value)
            self._candidates_by_value.setdefault((field, value_key), []).append(item)
        self._indexed_fields.add(field)

    @staticmethod
    def _semantic_key(value):
        if isinstance(value, dict):
            return repr(sorted(value.items()))
        return str(value).casefold()

    def candidates_for_value(self, field, value_key):
        self._ensure_index(field)
        return self._candidates_by_value.get((field, value_key), ())


class JuniperContextType(str, Enum):
    ROOT = "root"
    LOGICAL_SYSTEM = "logical-system"
    TENANT = "tenant"


@dataclass(frozen=True)
class JuniperConfigContext:
    context_type: JuniperContextType
    name: Optional[str] = None

    @property
    def key(self) -> tuple[JuniperContextType, Optional[str]]:
        return self.context_type, self.name

    @property
    def storage_key(self) -> str:
        return "root" if self.context_type is JuniperContextType.ROOT else f"{self.context_type.value}:{self.name}"


class JuniperProvenanceKind(str, Enum):
    LOCAL = "LOCAL"
    INHERITED_GROUP = "INHERITED_GROUP"
    PREDEFINED_SHARED = "PREDEFINED_SHARED"


@dataclass(frozen=True)
class JuniperSourceProvenance:
    kind: JuniperProvenanceKind = JuniperProvenanceKind.LOCAL
    context: Optional[JuniperConfigContext] = None
    group_name: Optional[str] = None
    source_path: Optional[tuple[str, ...]] = None


@dataclass(frozen=True)
class JuniperEffectiveProvenance:
    provenance_kind: JuniperProvenanceKind = JuniperProvenanceKind.LOCAL
    source_context: Optional[JuniperConfigContext] = None
    source_group_name: Optional[str] = None
    source_group_chain: tuple[str, ...] = ()
    source_path: Optional[tuple[str, ...]] = None
    target_context: Optional[JuniperConfigContext] = None
    target_path: Optional[tuple[str, ...]] = None
    hierarchy_depth: int = 0
    group_priority: int = 0
    group_list_priority: int = 0
    group_application_depth: int = 0
    recursion_depth: int = 0
    group_recursion_depth: int = 0
    source_order: int = 0
    overridden: bool = False
    excluded: bool = False
    inactive: bool = False


class JuniperResolutionStatus(str, Enum):
    EFFECTIVE = "EFFECTIVE"
    SHADOWED = "SHADOWED"
    EXCLUDED = "EXCLUDED"
    INACTIVE = "INACTIVE"
    INCOMPATIBLE = "INCOMPATIBLE"
    UNRESOLVED = "UNRESOLVED"


class JuniperGroupApplication(BaseModel):
    target_context: Optional[JuniperConfigContext] = None
    target_path: tuple[str, ...] = ()
    ordered_groups: List[str] = Field(default_factory=list)
    excluded_groups: List[str] = Field(default_factory=list)
    source_order: int = 0
    group_list_priority: int = 0
    group_application_depth: int = 0
    hierarchy_depth: int = 0
    active: bool = True
    source_metadata: Dict[str, Any] = Field(default_factory=dict)


class JuniperEffectiveCandidate(BaseModel):
    value: Any = None
    target_path: tuple[str, ...] = ()
    field_key: str
    provenance: Optional[JuniperEffectiveProvenance] = None
    status: JuniperResolutionStatus = JuniperResolutionStatus.EFFECTIVE
    effective: bool = True
    shadowed: bool = False
    excluded: bool = False
    inactive: bool = False
    reason: Optional[str] = None
    group_list_priority: int = 0
    group_application_depth: int = 0
    group_recursion_depth: int = 0
    hierarchy_depth: int = 0
    source_order: int = 0


class JuniperEffectiveModel(BaseModel):
    """Common history contract for structured, group-inheritable models."""
    field_provenance: Dict[str, JuniperEffectiveProvenance] = Field(default_factory=dict)
    field_candidate_history: Dict[str, List[JuniperEffectiveCandidate]] = Field(default_factory=CandidateHistory)
    member_candidate_history: Dict[str, List[JuniperEffectiveCandidate]] = Field(default_factory=dict)


class JuniperGroupStatement(BaseModel):
    hierarchy_path: tuple[str, ...] = ()
    leaf_keyword: str
    leaf_values: List[str] = Field(default_factory=list)
    active: bool = True
    source_order: int = 0
    source_metadata: Dict[str, Any] = Field(default_factory=dict)
    referenced_group_name: Optional[str] = None
    source_group_name: Optional[str] = None
    source_path: Optional[tuple[str, ...]] = None


class JuniperGroupNode(BaseModel):
    path_component: str
    wildcard: bool = False
    children: Dict[str, "JuniperGroupNode"] = Field(default_factory=dict)
    statements: List[JuniperGroupStatement] = Field(default_factory=list)
    apply_groups: List[str] = Field(default_factory=list)
    apply_groups_except: List[str] = Field(default_factory=list)
    source_metadata: Dict[str, Any] = Field(default_factory=dict)
    apply_group_provenance: List[Dict[str, Any]] = Field(default_factory=list)
    applications: List["JuniperGroupApplication"] = Field(default_factory=list)


class JuniperConfigurationGroup(BaseModel):
    name: str
    root_node: JuniperGroupNode
    context_type: str = "root"
    context_name: Optional[str] = None
    source_metadata: Dict[str, Any] = Field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.root_node.children or self.root_node.statements)


class JuniperSourceHierarchyItem(BaseModel):
    name: str
    settings: Dict[str, Any] = Field(default_factory=dict)
