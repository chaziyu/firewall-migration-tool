from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..compact_ast import CompactConfigNode, CompactFortiGateTree
from ..model.common.scope import FGSourceScope, source_scope

if TYPE_CHECKING:
    from .common import SectionConfig, SectionEdit


@dataclass(frozen=True, slots=True)
class IndexedConfig:
    """Structural identity and a borrowed view of one native config block."""

    node: CompactConfigNode
    source_path: str
    cli_scope: str
    vdom: str | None
    parent_objects: tuple[str, ...]
    cli_path: tuple[str, ...]

    @property
    def source_scope(self) -> FGSourceScope:
        return source_scope(self.cli_scope, self.vdom)


@dataclass(frozen=True, slots=True)
class SectionIndex:
    """Extraction-scoped adapter over the native bounded section index."""

    tree: CompactFortiGateTree
    paths: tuple[str, ...]
    record_count: int
    _entry_cache: dict[int, IndexedConfig] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def build(cls, tree: CompactFortiGateTree) -> SectionIndex:
        return cls(tree, tree.section_paths(), tree.indexed_section_count())

    @property
    def entries(self) -> tuple[IndexedConfig, ...]:
        """Compatibility view; inventory consumers should use iter_inventory()."""
        return tuple(self.iter_inventory())

    def iter_inventory(self, *, batch_size: int = 256) -> Iterator[IndexedConfig]:
        for row in self.tree.iter_indexed_records(batch_size=batch_size):
            yield self._entry_for(row)

    def get(self, path: str) -> tuple[IndexedConfig, ...]:
        return tuple(self._entry_for(row) for row in self.tree.iter_indexed_records(path))

    def _entry_for(self, row: tuple) -> IndexedConfig:
        node = row[0]
        entry = self._entry_cache.get(node.node_id)
        if entry is None:
            entry = IndexedConfig(*row)
            self._entry_cache[node.node_id] = entry
        return entry

    def iter_edits(self, section_path: str) -> Iterator[SectionEdit]:
        from .common import SectionEdit

        for entry in self.tree.iter_indexed_records(section_path):
            node = entry[0]
            for edit in node.edits:
                yield SectionEdit(
                    section_path=entry[1],
                    edit=edit,
                    vdom=entry[3],
                    cli_scope=entry[2],
                    cli_path=entry[5],
                    parent_objects=entry[4],
                )

    def iter_configs(self, section_path: str) -> Iterator[SectionConfig]:
        from .common import SectionConfig

        for entry in self.tree.iter_indexed_records(section_path):
            yield SectionConfig(
                section_path=entry[1],
                config=entry[0],
                vdom=entry[3],
                cli_scope=entry[2],
                cli_path=entry[5],
                parent_objects=entry[4],
            )
