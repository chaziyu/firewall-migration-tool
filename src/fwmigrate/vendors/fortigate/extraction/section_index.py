from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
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
    """Extraction-scoped index. Node views expire when the tree is released."""

    entries: tuple[IndexedConfig, ...]
    by_path: Mapping[str, tuple[IndexedConfig, ...]]

    @classmethod
    def build(cls, tree: CompactFortiGateTree) -> SectionIndex:
        entries: list[IndexedConfig] = []
        grouped: dict[str, list[IndexedConfig]] = {}
        offset = 0
        total = 0
        while offset < total or offset == 0:
            total, batch = tree.read_section_index_batch(offset, 256)
            for node_id, path, scope, vdom, parents, cli_path in batch:
                entry = IndexedConfig(
                    tree.config_node(node_id),
                    path,
                    scope,
                    vdom,
                    tuple(parents),
                    tuple(cli_path),
                )
                entries.append(entry)
                grouped.setdefault(path, []).append(entry)
            offset += len(batch)
            if not batch:
                break

        return cls(
            tuple(entries),
            MappingProxyType({path: tuple(items) for path, items in grouped.items()}),
        )

    def get(self, path: str) -> tuple[IndexedConfig, ...]:
        return self.by_path.get(path, ())

    def iter_edits(self, section_path: str) -> Iterator[SectionEdit]:
        from .common import SectionEdit

        for entry in self.get(section_path):
            for edit in entry.node.edits:
                yield SectionEdit(
                    section_path=entry.source_path,
                    edit=edit,
                    vdom=entry.vdom,
                    cli_scope=entry.cli_scope,
                    cli_path=entry.cli_path,
                    parent_objects=entry.parent_objects,
                )

    def iter_configs(self, section_path: str) -> Iterator[SectionConfig]:
        from .common import SectionConfig

        for entry in self.get(section_path):
            yield SectionConfig(
                section_path=entry.source_path,
                config=entry.node,
                vdom=entry.vdom,
                cli_scope=entry.cli_scope,
                cli_path=entry.cli_path,
                parent_objects=entry.parent_objects,
            )
