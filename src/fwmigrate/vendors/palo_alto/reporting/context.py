"""Shared PANReportContext over the authoritative PAN-OS analysis snapshot."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ..identity import source_identity


@dataclass(frozen=True, slots=True)
class PANReportContext:
    """Single immutable context created once per analysis reporting request."""

    analysis: Any
    config: Any = field(init=False)
    validation: Any = field(init=False)
    accounting: Any = field(init=False)
    relationships: Any = field(init=False)
    transformations: Any = field(init=False)
    _reviews_by_identity: dict[tuple, tuple[str, ...]] = field(init=False, repr=False, compare=False)
    _reviews_by_scope_path_name: dict[tuple, tuple[str, ...]] = field(init=False, repr=False, compare=False)
    _object_counts_by_scope_path_name: Counter = field(init=False, repr=False, compare=False)
    _object_counts_by_scope_name: Counter = field(init=False, repr=False, compare=False)
    _findings_by_identity: dict[tuple, tuple[Any, ...]] = field(init=False, repr=False, compare=False)
    _findings_by_scope_path_name: dict[tuple, tuple[Any, ...]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        config = self.analysis.config
        validation = self.analysis.validation
        accounting = self.analysis.accounting
        by_id: dict[tuple, list[str]] = defaultdict(list)
        by_key: dict[tuple, list[str]] = defaultdict(list)
        findings_by_id: dict[tuple, list[Any]] = defaultdict(list)
        findings_by_key: dict[tuple, list[Any]] = defaultdict(list)
        for issue in validation.issues:
            issue_scope_id = (
                pan_scope_identity(issue.source_scope)
                if issue.source_scope is not None
                else issue.scope_identity
            )
            if issue.source_identity:
                by_id[issue.source_identity].append(issue.message)
                findings_by_id[issue.source_identity].append(issue)
            if issue_scope_id and issue.source_name:
                key = (issue_scope_id, issue.source_path, issue.source_name)
                by_key[key].append(issue.message)
                findings_by_key[key].append(issue)

        from ..extraction.registry import registered_typed_collections
        from ..model.config import get_panos_collection

        item_counts: Counter = Counter()
        owner_counts: Counter = Counter()
        for collection in (*registered_typed_collections(), "panorama_scopes"):
            for item in get_panos_collection(config, collection):
                key = (
                    self.scope_id(item),
                    getattr(item, "source_path", None),
                    getattr(item, "name", None),
                )
                item_counts[key] += 1
                owner_counts[(key[0], key[2])] += 1
        for router in config.routing.virtual_routers:
            for item in router.static_routes or ():
                item_counts[(self.scope_id(item), item.source_path, item.name)] += 1
                owner_counts[(self.scope_id(item), item.name)] += 1
        for router in config.routing.logical_routers:
            for vrf in router.vrfs or ():
                for item in vrf.static_routes or ():
                    item_counts[(self.scope_id(item), item.source_path, item.name)] += 1
                    owner_counts[(self.scope_id(item), item.name)] += 1

        object.__setattr__(self, "config", config)
        object.__setattr__(self, "validation", validation)
        object.__setattr__(self, "accounting", accounting)
        object.__setattr__(self, "relationships", self.analysis.relationships)
        object.__setattr__(self, "transformations", self.analysis.transformations)
        object.__setattr__(self, "_reviews_by_identity", {k: tuple(v) for k, v in by_id.items()})
        object.__setattr__(self, "_reviews_by_scope_path_name", {k: tuple(v) for k, v in by_key.items()})
        object.__setattr__(self, "_object_counts_by_scope_path_name", item_counts)
        object.__setattr__(self, "_object_counts_by_scope_name", owner_counts)
        object.__setattr__(self, "_findings_by_identity", {k: tuple(v) for k, v in findings_by_id.items()})
        object.__setattr__(self, "_findings_by_scope_path_name", {k: tuple(v) for k, v in findings_by_key.items()})

    def scope_id(self, item: Any) -> str:
        scope = getattr(item, "scope", None)
        return pan_scope_identity(scope) if scope is not None else "<unscoped>"

    def review_reasons(self, item: Any) -> tuple[str, ...]:
        identity = source_identity(item)
        direct = self._reviews_by_identity.get(identity, ())
        if direct:
            return direct
        key = (self.scope_id(item), getattr(item, "source_path", None), getattr(item, "name", None))
        if key[1] is not None and self._object_counts_by_scope_path_name[key] == 1:
            direct_path = self._reviews_by_scope_path_name.get(key, ())
            if direct_path:
                return direct_path
        if self._object_counts_by_scope_name[(key[0], key[2])] != 1:
            return ()
        return self._reviews_by_scope_path_name.get((key[0], None, key[2]), ())

    def findings_for(self, item: Any) -> tuple[Any, ...]:
        """Associate findings by canonical identity, with unique-only legacy fallback."""
        identity = source_identity(item)
        direct = self._findings_by_identity.get(identity, ())
        if direct:
            return direct
        key = (self.scope_id(item), getattr(item, "source_path", None), getattr(item, "name", None))
        if key[1] is not None and self._object_counts_by_scope_path_name[key] == 1:
            direct_path = self._findings_by_scope_path_name.get(key, ())
            if direct_path:
                return direct_path
        if self._object_counts_by_scope_name[(key[0], key[2])] != 1:
            return ()
        return self._findings_by_scope_path_name.get((key[0], None, key[2]), ())


__all__ = ["PANReportContext"]
