from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import cache
from types import MappingProxyType
from typing import Any, get_args

from pydantic import BaseModel

from ..command_evaluator import (
    CommandEvaluation,
    evaluate_commands,
)
from ..model.common.scope import FGSourceScope
from ..model.common.scope import source_scope as make_source_scope
from ..nodes import (
    ConfigNode,
    EditNode,
    FortiGateConfigTree,
)
from ..section_registry import get_section_spec
from ..security.extraction import sanitize_source_attributes
from .section_index import SectionIndex

_EMPTY_FIELD_MAP = MappingProxyType({})
_INTERNAL_FIELDS = frozenset({"raw_extra", "explicit_fields", "unset_fields", "source_scope", "source_key", "source_parents", "cli_scope", "cli_vdom", "address_family"})
_UNSPECIFIED_VDOM = object()


@cache
def _model_fields(model_type: type[BaseModel]) -> frozenset[str]:
    return frozenset(model_type.model_fields)


@cache
def _nullable_model_fields(model_type: type[BaseModel]) -> frozenset[str]:
    return frozenset(
        name for name, field_info in model_type.model_fields.items()
        if type(None) in get_args(field_info.annotation)
    )


@dataclass(frozen=True, slots=True)
class SectionEdit:
    """One edit block with its FortiGate source context."""

    section_path: str
    edit: EditNode
    vdom: str | None = "root"
    cli_scope: str = "vdom"
    cli_path: tuple[str, ...] = ()
    parent_objects: tuple[str, ...] = ()

    @property
    def source_scope(self) -> FGSourceScope:
        return make_source_scope(self.cli_scope, self.vdom)


@dataclass(frozen=True, slots=True)
class SectionConfig:
    """One config block with its FortiGate source context."""

    section_path: str
    config: ConfigNode
    vdom: str | None = "root"
    cli_scope: str = "vdom"
    cli_path: tuple[str, ...] = ()
    parent_objects: tuple[str, ...] = ()

    @property
    def source_scope(self) -> FGSourceScope:
        return make_source_scope(self.cli_scope, self.vdom)


@dataclass(slots=True)
class CommandEvaluationCache:
    """Extraction-scoped cache for one parser node's primitive evaluation."""

    _values: dict[tuple[str, str, object], CommandEvaluation] = field(
        default_factory=dict,
    )

    def get(self, kind: str, section_path: str, node: object):
        return self._values.get((kind, section_path, id(node)))

    def put(
        self,
        kind: str,
        section_path: str,
        node: object,
        evaluation: CommandEvaluation,
    ) -> CommandEvaluation:
        self._values[(kind, section_path, id(node))] = evaluation
        return evaluation

    def get_sequence(self, kind: str, section_path: str, cache_key: tuple[int, ...]):
        return self._values.get((kind, section_path, cache_key))

    def put_sequence(
        self, kind: str, section_path: str, cache_key: tuple[int, ...], evaluation: CommandEvaluation
    ) -> CommandEvaluation:
        self._values[(kind, section_path, cache_key)] = evaluation
        return evaluation


_ACTIVE_EVALUATION_CACHE: ContextVar[CommandEvaluationCache | None] = ContextVar(
    "fortigate_evaluation_cache",
    default=None,
)


@contextmanager
def use_evaluation_cache(cache: CommandEvaluationCache):
    token = _ACTIVE_EVALUATION_CACHE.set(cache)
    try:
        yield cache
    finally:
        _ACTIVE_EVALUATION_CACHE.reset(token)


def normalize_source_key(
    key: str,
) -> str:
    """
    Convert raw FortiGate CLI spelling to ordinary Python field spelling.

    This normalization is intentionally generic.

    Domain-specific mappings belong in the calling extractor through
    `field_map`.

    Examples:
        associated-interface -> associated_interface
        exclude-member       -> exclude_member

    The tokenizer, parser, nodes, section registry, and command evaluator
    retain the original FortiGate CLI spelling.
    """

    return key.replace("-", "_")


def _model_field_name(
    source_key: str,
    field_map: Mapping[str, str],
) -> str:
    """
    Resolve one raw FortiGate source key to its source-model field.

    `field_map` may use either raw FortiGate CLI spelling or the normally
    normalized Python spelling.

    Examples:

        field_map={
            "member": "members",
            "exclude-member": "exclude_members",
            "tacacs+-server": "tacacs_server",
        }
    """

    normalized = normalize_source_key(
        source_key
    )

    if not field_map:
        return normalized

    if source_key in field_map:
        return field_map[source_key]

    if normalized in field_map:
        return field_map[normalized]

    return normalized


def _record_raw_extra(
    raw_extra: dict[str, Any],
    key: str,
    value: Any,
) -> None:
    """
    Preserve source evidence without overwriting an earlier value.

    Raw-extra keys retain original FortiGate CLI spelling whenever
    possible.
    """

    if key not in raw_extra:
        raw_extra[key] = value
        return

    current = raw_extra[key]

    if not isinstance(current, list):
        current = [current]

    if isinstance(value, list):
        raw_extra[key] = [
            *current,
            *value,
        ]
    else:
        raw_extra[key] = [
            *current,
            value,
        ]


def _evaluate_section_commands(
    section_path: str,
    commands,
) -> CommandEvaluation:
    """
    Evaluate commands using primitive field metadata from the section
    registry.

    The registry supplies only primitive source shapes. No FortiGate
    semantic interpretation occurs here.
    """

    spec = get_section_spec(
        section_path
    )

    if spec is None:
        return evaluate_commands(
            commands
        )

    return evaluate_commands(
        commands,
        list_fields=spec.list_fields,
        integer_fields=spec.integer_fields,
        integer_list_fields=spec.integer_list_fields,
        scalar_fields=spec.scalar_fields,
        declared_fields=spec.declared_fields,
    )


def evaluate_edit(
    section_path: str,
    edit: EditNode,
) -> CommandEvaluation:
    """
    Evaluate explicit commands attached to one `edit ... next` block.

    This function does not:
        - normalize source keys
        - construct source models
        - apply FortiOS defaults
        - resolve references
        - derive topology
        - perform validation
    """

    cache = _ACTIVE_EVALUATION_CACHE.get()
    if cache is None:
        return _evaluate_section_commands(section_path, edit.commands)

    cached = cache.get("edit", section_path, edit)
    if cached is not None:
        return cached
    return cache.put(
        "edit",
        section_path,
        edit,
        _evaluate_section_commands(section_path, edit.commands),
    )


def evaluate_edit_sequence(
    section_path: str,
    edits: Iterable[EditNode],
) -> CommandEvaluation:
    """Evaluate repeated edits to one keyed source object in source order."""

    edits = tuple(edits)
    if len(edits) == 1:
        return evaluate_edit(section_path, edits[0])
    cache = _ACTIVE_EVALUATION_CACHE.get()
    cache_key = tuple(id(edit) for edit in edits)
    if cache is not None:
        cached = cache.get_sequence("edit_seq", section_path, cache_key)
        if cached is not None:
            return cached
    result = _evaluate_section_commands(section_path, [command for edit in edits for command in edit.commands])
    return cache.put_sequence("edit_seq", section_path, cache_key, result) if cache is not None else result


def iter_grouped_section_edits(
    index: SectionIndex,
    section_path: str,
) -> Iterator[tuple[SectionEdit, list[EditNode]]]:
    """Keep first occurrence order while collecting updates to native identities."""
    grouped: dict[tuple[str, str | None, str, int | None], tuple[SectionEdit, list[EditNode]]] = {}
    for source in index.iter_edits(section_path):
        # Policy edit 0 allocates. Keep route edit 0 separate until its
        # allocation semantics are verified.
        allocation = id(source.edit) if section_path in {"firewall policy", "firewall central-snat-map", "router static", "router static6"} and source.edit.name == "0" else None
        key = (source.cli_scope, source.vdom, source.edit.name, allocation)
        grouped.setdefault(key, (source, []))[1].append(source.edit)
    yield from grouped.values()



def combine_source_edits(edits: Iterable[EditNode]) -> EditNode:
    """Build an extraction-only view; keep the original evidence tree intact."""
    edits = tuple(edits)
    children: dict[str, list[ConfigNode]] = {}
    for edit in edits:
        for child in edit.children:
            children.setdefault(child.name, []).append(child)
    combined_children = []
    for name, blocks in children.items():
        nested: dict[str, list[EditNode]] = {}
        for block in blocks:
            for edit in block.edits:
                nested.setdefault(edit.name, []).append(edit)
        combined_children.append(ConfigNode(
            name=name,
            commands=[command for block in blocks for command in block.commands],
            edits=[combine_source_edits(group) for group in nested.values()],
        ))
    return EditNode(
        name=edits[0].name,
        commands=[command for edit in edits for command in edit.commands],
        children=combined_children,
    )

def evaluate_config(
    section_path: str,
    config: ConfigNode,
) -> CommandEvaluation:
    """
    Evaluate explicit commands attached directly to one config block.

    This is required for FortiGate sections such as:

        config system sdwan
            set status enable
            ...
        end

    and:

        config vpn ssl settings
            set status enable
            ...
        end
    """

    cache = _ACTIVE_EVALUATION_CACHE.get()
    if cache is None:
        return _evaluate_section_commands(section_path, config.commands)

    cached = cache.get("config", section_path, config)
    if cached is not None:
        return cached
    return cache.put(
        "config",
        section_path,
        config,
        _evaluate_section_commands(section_path, config.commands),
    )


def source_model_kwargs(
    evaluation: CommandEvaluation,
    *,
    model_type: type[BaseModel],
    name: str | None = None,
    vdom: str | None | object = _UNSPECIFIED_VDOM,
    source_scope: FGSourceScope | None = None,
    source_key: str | None = None,
    source_parents: tuple[str, ...] = (),
    field_map: Mapping[str, str] | None = None,
    secret_flags: Mapping[str, str] | None = None,
    review_keys: tuple[str, ...] = (),
) -> dict[str, Any]:
    """
    Convert evaluated FortiGate source state into source-model kwargs.

    Processing flow:

        raw FortiGate source key
            ↓
        generic Python-name normalization
            ↓
        optional extractor-specific field mapping
            ↓
        source-model field
            OR
        raw_extra

    Declared registry fields deliberately omitted from the small source
    model are retained in `raw_extra` instead of being silently dropped.

    Untyped, malformed, or unsupported source evidence from the command
    evaluator is also retained in `raw_extra`.

    Structural metadata such as `name` and `vdom` is not included in
    `explicit_fields`.
    """

    original_source_key = source_key
    field_map = field_map or _EMPTY_FIELD_MAP
    model_fields = _model_fields(model_type)
    internal_fields = _INTERNAL_FIELDS

    values: dict[str, Any] = {}

    raw_extra: dict[str, Any] = dict(evaluation.untyped_values)

    for raw_key, flag_field in (secret_flags or {}).items():
        values[flag_field] = (
            any(key in evaluation.values or key in evaluation.untyped_values
                for key in (raw_key, f"unparsed_{raw_key}", f"unsupported_append_{raw_key}"))
            and raw_key not in evaluation.unset_fields
        )
        raw_extra.pop(raw_key, None)
        raw_extra.pop(f"unparsed_{raw_key}", None)
        raw_extra.pop(f"unsupported_append_{raw_key}", None)

    explicit_fields: set[str] = set()
    resolved_fields: dict[str, str] = {}

    nullable_fields = _nullable_model_fields(model_type)
    for key in evaluation.untyped_values:
        if key.startswith("unparsed_"):
            target_key = _model_field_name(key.removeprefix("unparsed_"), field_map)
            if target_key in nullable_fields and target_key not in internal_fields:
                values[target_key] = None

    # --------------------------------------------------------------
    # Evaluated declared source fields
    # --------------------------------------------------------------

    for (
        source_key,
        value,
    ) in evaluation.values.items():
        target_key = resolved_fields[source_key] = _model_field_name(source_key, field_map)

        if target_key in model_fields and target_key not in internal_fields:
            values[target_key] = value
            # Existing conversion planners use the source keys to require manual review.
            if source_key in review_keys:
                _record_raw_extra(raw_extra, source_key, value)
            continue

        # The registry understands this source field, but the small
        # source model deliberately does not expose it.
        #
        # Preserve the original source key/value rather than allowing
        # Pydantic to silently discard it.
        _record_raw_extra(
            raw_extra,
            source_key,
            value,
        )

    # --------------------------------------------------------------
    # Explicit-field tracking
    # --------------------------------------------------------------

    for source_key in evaluation.explicit_fields:
        if source_key in resolved_fields:
            target_key = resolved_fields[source_key]
        else:
            target_key = resolved_fields[source_key] = _model_field_name(source_key, field_map)

        if target_key in model_fields and target_key not in internal_fields:
            explicit_fields.add(
                target_key
            )

    # --------------------------------------------------------------
    # Structural source identity/context
    # --------------------------------------------------------------

    if name is not None:
        if "name" not in model_fields:
            raise ValueError(
                f"{model_type.__name__} does not define "
                f"a 'name' field"
            )

        values["name"] = name

    if vdom is not _UNSPECIFIED_VDOM:
        if "vdom" not in model_fields:
            if vdom is not None:
                raise ValueError(
                    f"{model_type.__name__} does not define a 'vdom' field"
                )
        else:
            values.setdefault("vdom", vdom)

    # --------------------------------------------------------------
    # Source-preservation metadata
    # --------------------------------------------------------------

    if source_scope is not None and "source_scope" in model_fields:
        values["source_scope"] = source_scope
    if "source_key" in model_fields:
        if original_source_key is not None:
            values["source_key"] = original_source_key
        if source_parents:
            values["source_parents"] = source_parents
    if evaluation.unset_fields and "unset_fields" in model_fields:
        values["unset_fields"] = set(evaluation.unset_fields)

    if raw_extra:
        if "raw_extra" not in model_fields:
            raise ValueError(
                f"{model_type.__name__} cannot preserve "
                f"raw source fields because it does not define "
                f"'raw_extra'"
            )

        values["raw_extra"] = raw_extra

    elif "raw_extra" in model_fields:
        values["raw_extra"] = {}

    if raw_extra:
        values["raw_extra"] = sanitize_source_attributes(raw_extra, preserve_keys=True)

    if "explicit_fields" in model_fields:
        values["explicit_fields"] = (
            explicit_fields
        )

    return values


def get_child_config(
    parent: EditNode | ConfigNode,
    name: str,
) -> ConfigNode | None:
    """
    Return the first direct child config matching the requested
    structural name.

    Nested names are literal structural names.

    Example:

        config system sdwan
            config members
                ...
            end
        end

    The nested ConfigNode name is `members`, not
    `system sdwan members`.
    """

    for child in parent.children:
        if child.name == name:
            return child

    return None


def iter_section_edits(
    source: FortiGateConfigTree | SectionIndex,
    section_path: str,
) -> Iterator[SectionEdit]:
    """
    Yield edit blocks belonging to an exact structural config section.

    VDOM context is derived structurally from `config vdom`.

    `section_path` must correspond to an actual ConfigNode name.

    Semantic registry paths for nested configs, such as:

        system sdwan members

    are not structural ConfigNode names. Nested configs should be reached
    from their parent with `get_child_config()`.
    """

    index = (
        source
        if isinstance(source, SectionIndex)
        else SectionIndex.build(source)
    )
    yield from index.iter_edits(section_path)


def iter_section_configs(
    source: FortiGateConfigTree | SectionIndex,
    section_path: str,
) -> Iterator[SectionConfig]:
    """
    Yield config blocks matching an exact structural section name.

    Used for FortiGate sections whose source commands are attached
    directly to the ConfigNode rather than inside an edit block.
    """

    index = (
        source
        if isinstance(source, SectionIndex)
        else SectionIndex.build(source)
    )
    yield from index.iter_configs(section_path)

