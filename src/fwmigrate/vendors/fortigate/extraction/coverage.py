from __future__ import annotations

from collections.abc import Mapping
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, Callable

from pydantic import BaseModel

from ..model._collections import collection_at
from ..model.common.scope import source_scope
from ..model.common.source_identity import FGSourceIdentity
from ..model.config import FortiGateConfig
from .registry import TYPED_SECTIONS
from .source_inventory import SourceObjectRecord


@dataclass(frozen=True, slots=True)
class TypedSourceObject:
    identity: FGSourceIdentity
    model: BaseModel | Mapping[str, Any]


TypedSourceIdentity = FGSourceIdentity
TypedSourceInventory = dict[str, tuple[TypedSourceObject, ...]]
TypedSourceIdentityIndex = dict[TypedSourceIdentity, tuple[TypedSourceObject, ...]]
_MISSING = object()


@dataclass(frozen=True, slots=True)
class CoverageResult:
    record_statuses: tuple[str, ...]
    typed_counts: dict[str, int]
    counts_by_path: dict[str, dict[str, int]]
    total_counts: dict[str, int]


def calculate_coverage(source_objects, typed_inventory, identity_index) -> CoverageResult:
    """Measure extraction once, in the order of the captured source records."""
    statuses = []
    by_path = defaultdict(Counter)
    totals = Counter()
    for record in source_objects:
        status = extraction_status(supports_path(record.source_path), find_typed_source_object(identity_index, record), record)
        statuses.append(status)
        by_path[record.source_path][status] += 1
        totals[status] += 1
    return CoverageResult(
        tuple(statuses), {path: len(items) for path, items in typed_inventory.items() if items},
        {path: dict(counts) for path, counts in by_path.items()}, dict(totals),
    )



_TYPED_PATHS = frozenset(spec.path for spec in TYPED_SECTIONS)


def typed_source_paths() -> frozenset[str]:
    return _TYPED_PATHS


def supports_path(source_path: str) -> bool:
    return source_path in _TYPED_PATHS


def build_typed_source_inventory(config: FortiGateConfig, *, source_paths: set[str] | None = None) -> TypedSourceInventory:
    return _build_typed_source_inventory(config, source_paths=source_paths)


def build_typed_source_indexes(
    config: FortiGateConfig,
) -> tuple[TypedSourceInventory, TypedSourceIdentityIndex, dict[int, FGSourceIdentity]]:
    """Build the authoritative typed inventory and its lookups together."""
    by_identity: dict[TypedSourceIdentity, list[TypedSourceObject]] = {}
    model_candidates: dict[int, set[FGSourceIdentity]] = {}

    def register(item: TypedSourceObject) -> None:
        by_identity.setdefault(item.identity, []).append(item)
        model_candidates.setdefault(id(item.model), set()).add(item.identity)

    inventory = _build_typed_source_inventory(config, on_object=register)
    identity_index = {
        identity: tuple(items) for identity, items in by_identity.items()
    }
    model_index = {
        model_id: next(iter(identities))
        for model_id, identities in model_candidates.items()
        if len(identities) == 1
    }
    return inventory, identity_index, model_index


def _build_typed_source_inventory(
    config: FortiGateConfig,
    *,
    source_paths: set[str] | None = None,
    on_object: Callable[[TypedSourceObject], None] | None = None,
) -> TypedSourceInventory:
    inventory: dict[str, list[TypedSourceObject]] = {}
    roots_by_path: dict[tuple[str, str], object] = {}
    for spec in TYPED_SECTIONS:
        if source_paths is not None and spec.path not in source_paths:
            continue
        if spec.destination not in roots_by_path:
            roots_by_path[spec.destination] = collection_at(config, spec.destination)
        roots = roots_by_path[spec.destination]
        found: list[TypedSourceObject] = []
        for root in roots:
            if spec.filter_field and getattr(root, spec.filter_field) != spec.filter_value:
                continue
            scope = getattr(root, "source_scope", None)
            if not scope:
                root_vdom = getattr(root, "cli_vdom", _MISSING)
                if root_vdom is _MISSING:
                    root_vdom = getattr(root, "vdom", None)
                scope = source_scope(getattr(root, "cli_scope", "vdom"), root_vdom)
            models = [(root, ())]
            for index, field in enumerate(spec.nested_fields):
                children = []
                parent_field = spec.parent_fields[index] if index < len(spec.parent_fields) else None
                for parent, ancestors in models:
                    parents = ancestors
                    if parent_field:
                        parent_name = _source_id(parent, parent_field)
                        if parent_name is not None:
                            parents = (*parents, parent_name)
                    value = getattr(parent, field)
                    children.extend((item, parents) for item in (value if isinstance(value, (list, tuple)) else [value]) if item is not None)
                models = children
            for model, parents in models:
                if spec.child_filter_field and getattr(model, spec.child_filter_field, None) != spec.child_filter_value:
                    continue
                object_name = _source_id(model, spec.identity) if spec.identity else None
                if not spec.nested_fields:
                    object_name = getattr(root, "source_key", None) or object_name
                if spec.identity is not None and object_name is None:
                    continue
                identity = FGSourceIdentity(scope, spec.path, object_name, parents)
                item = TypedSourceObject(identity, model)
                found.append(item)
                if on_object is not None:
                    on_object(item)
        inventory.setdefault(spec.path, []).extend(found)
    return {path: tuple(items) for path, items in inventory.items()}


def _source_id(model: BaseModel | Mapping[str, Any], field: str) -> str | None:
    if not isinstance(model, BaseModel):
        value = model.get(field)
        return None if value is None else str(value)

    source_key = model.__dict__.get("source_key")
    if source_key is not None:
        return source_key
    value = getattr(model, field, None)
    if value is None:
        extra = getattr(model, "raw_extra", {})
        value = extra.get(f"unparsed_{field}")
    return None if value is None else str(value)


def find_typed_source_object(
    identity_index: Mapping[TypedSourceIdentity, tuple[TypedSourceObject, ...]],
    record: SourceObjectRecord,
) -> TypedSourceObject | None:
    candidates = identity_index.get(record.identity, ())
    return candidates[0] if len(candidates) == 1 else None


def build_typed_source_identity_index(
    inventory: Mapping[str, tuple[TypedSourceObject, ...]],
) -> TypedSourceIdentityIndex:
    candidates: dict[TypedSourceIdentity, list[TypedSourceObject]] = {}
    for typed_objects in inventory.values():
        for typed_object in typed_objects:
            candidates.setdefault(typed_object.identity, []).append(typed_object)
    return {identity: tuple(items) for identity, items in candidates.items()}


def build_model_identity_index(inventory: TypedSourceInventory) -> dict[int, FGSourceIdentity]:
    """Map actual model occurrences to their unambiguous native identities."""
    candidates: dict[int, set[FGSourceIdentity]] = {}
    for objects in inventory.values():
        for item in objects:
            candidates.setdefault(id(item.model), set()).add(item.identity)
    return {key: next(iter(values)) for key, values in candidates.items() if len(values) == 1}


def extraction_status(
    typed_supported: bool, typed_object: TypedSourceObject | None,
    record: SourceObjectRecord | None = None,
) -> str:
    if record is not None and record.object_name is None and not record.commands:
        return "EMPTY_SECTION"
    if typed_object is None:
        return "MODEL_GAP" if typed_supported else "SOURCE_ONLY"
    return "TYPED_WITH_RAW_EXTRA" if getattr(typed_object.model, "raw_extra", {}) else "TYPED"
