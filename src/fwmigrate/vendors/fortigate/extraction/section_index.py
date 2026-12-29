from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterator, Mapping

from ..model.common.scope import FGSourceScope, source_scope
from ..nodes import ConfigNode, FortiGateConfigTree


@dataclass(frozen=True, slots=True)
class IndexedConfig:
    node: ConfigNode
    vdom: str | None
    source_path: str
    parent_objects: tuple[str, ...]
    cli_scope: str = "vdom"
    cli_path: tuple[str, ...] = ()

    @property
    def source_scope(self) -> FGSourceScope:
        return source_scope(self.cli_scope, self.vdom)


@dataclass(frozen=True, slots=True)
class SectionIndex:
    entries: tuple[IndexedConfig, ...]
    source_entries: tuple[IndexedConfig, ...]
    by_name: Mapping[str, tuple[IndexedConfig, ...]]

    @classmethod
    def build(cls, tree: FortiGateConfigTree) -> "SectionIndex":
        ordered_entries: list[IndexedConfig] = []
        source_roots: list[int] = []
        source_children: list[list[int]] = []
        grouped: dict[str, list[IndexedConfig]] = {}
        def walk(
            node: ConfigNode,
            *,
            vdom: str | None,
            parent_path: str | None,
            parent_objects: tuple[str, ...],
            source_target: list[int],
            cli_scope: str = "vdom",
            cli_path: tuple[str, ...] = (),
        ) -> None:
            if node.name == "global":
                for child in node.children:
                    walk(
                        child, vdom=None, parent_path=None, parent_objects=(),
                        source_target=source_target,
                        cli_scope="global", cli_path=(*cli_path, "global"),
                    )
                return
            if node.name == "vdom":
                for edit in node.edits:
                    for child in edit.children:
                        walk(
                            child,
                            vdom=edit.name,
                            parent_path=None,
                            parent_objects=(),
                            source_target=source_target,
                            cli_scope="vdom",
                            cli_path=(*cli_path, "vdom", edit.name),
                        )
                return

            source_path = (
                f"{parent_path} {node.name}"
                if parent_path
                else node.name
            )
            entry = IndexedConfig(
                node=node,
                vdom=vdom,
                source_path=source_path,
                parent_objects=parent_objects,
                cli_scope=cli_scope,
                cli_path=(*cli_path, node.name),
            )

            ordered_entries.append(entry)
            grouped.setdefault(node.name, []).append(entry)
            entry_index = len(ordered_entries) - 1
            source_target.append(entry_index)
            source_children.append([])
            config_children: list[int] = []
            for child in node.children:
                walk(
                    child,
                    vdom=vdom,
                    parent_path=source_path,
                    parent_objects=parent_objects,
                    source_target=config_children,
                    cli_scope=cli_scope,
                    cli_path=entry.cli_path,
                )
            for edit in node.edits:
                for child in edit.children:
                    walk(
                        child,
                        vdom=vdom,
                        parent_path=source_path,
                        parent_objects=(*parent_objects, edit.name),
                        source_target=source_children[entry_index],
                        cli_scope=cli_scope,
                        cli_path=(*entry.cli_path, edit.name),
                    )
            # Inventory visits edit children before direct config children.
            source_children[entry_index].extend(config_children)

        for root in tree.configs:
            walk(
                root,
                vdom="root",
                parent_path=None,
                parent_objects=(),
                source_target=source_roots,
                cli_scope="vdom",
            )
        source_entries: list[IndexedConfig] = []
        pending = list(reversed(source_roots))
        while pending:
            entry_index = pending.pop()
            source_entries.append(ordered_entries[entry_index])
            pending.extend(reversed(source_children[entry_index]))
        return cls(
            entries=tuple(ordered_entries),
            source_entries=tuple(source_entries),
            by_name=MappingProxyType(
                {name: tuple(items) for name, items in grouped.items()}
            ),
        )

    def iter_edits(self, section_path: str) -> Iterator[object]:
        from .common import SectionEdit

        for entry in self.by_name.get(section_path, ()):
            for edit in entry.node.edits:
                yield SectionEdit(
                    section_path=section_path,
                    edit=edit,
                    vdom=entry.vdom,
                    cli_scope=entry.cli_scope,
                    cli_path=entry.cli_path,
                    parent_objects=entry.parent_objects,
                )

    def iter_configs(self, section_path: str) -> Iterator[object]:
        from .common import SectionConfig

        for entry in self.by_name.get(section_path, ()):
            yield SectionConfig(
                section_path=section_path,
                config=entry.node,
                vdom=entry.vdom,
                cli_scope=entry.cli_scope,
                cli_path=entry.cli_path,
            )
