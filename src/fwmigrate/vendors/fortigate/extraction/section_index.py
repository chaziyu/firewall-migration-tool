from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterator, Mapping

from ..nodes import ConfigNode, FortiGateConfigTree
from ..model.scope import FGSourceScope, source_scope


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
        source_entries: list[IndexedConfig] = []
        grouped: dict[str, list[IndexedConfig]] = {}
        def walk(
            node: ConfigNode,
            *,
            vdom: str | None,
            parent_path: str | None,
            parent_objects: tuple[str, ...],
            cli_scope: str = "vdom",
            cli_path: tuple[str, ...] = (),
        ) -> None:
            if node.name == "global":
                for child in node.children:
                    walk(
                        child, vdom=None, parent_path=None, parent_objects=(),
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
            source_entries.append(entry)
            source_before_children = len(source_entries)
            for child in node.children:
                walk(
                    child,
                    vdom=vdom,
                    parent_path=source_path,
                    parent_objects=parent_objects,
                    cli_scope=cli_scope,
                    cli_path=entry.cli_path,
                )
            child_source_slice = source_entries[source_before_children:]
            del source_entries[source_before_children:]
            for edit in node.edits:
                for child in edit.children:
                    walk(
                        child,
                        vdom=vdom,
                        parent_path=source_path,
                        parent_objects=(*parent_objects, edit.name),
                        cli_scope=cli_scope,
                        cli_path=(*entry.cli_path, edit.name),
                    )
            source_entries.extend(child_source_slice)

        has_explicit_vdom = any(root.name == "vdom" for root in tree.configs)
        for root in tree.configs:
            walk(
                root,
                vdom=None if has_explicit_vdom else "root",
                parent_path=None,
                parent_objects=(),
                cli_scope="unknown" if has_explicit_vdom and root.name not in {"global", "vdom"} else "vdom",
            )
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
