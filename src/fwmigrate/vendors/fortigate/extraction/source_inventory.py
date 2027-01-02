from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes

from ..model.common.scope import source_scope
from ..model.common.source_identity import FGSourceIdentity
from ..nodes import (
    CommandNode,
    UnknownCommandNode,
)
from ..security.extraction import (
    SourceKeyClassification,
    classify_source_key,
    sanitize_source_value,
)
from .section_index import SectionIndex


@dataclass(frozen=True, slots=True)
class SourceCommandRecord:
    """One explicit source command retained for report traceability."""

    operation: str
    key: str
    values: tuple[str, ...]
    line_number: int | None


class SourceCommandStore:
    """One compact command sequence shared by all source object records."""

    __slots__ = ("_items",)

    def __init__(self) -> None:
        self._items: list[SourceCommandRecord] | tuple[SourceCommandRecord, ...] = []

    def append(self, command: SourceCommandRecord) -> None:
        if not isinstance(self._items, list):
            raise RuntimeError("Source command store is already sealed")
        self._items.append(command)

    def seal(self) -> None:
        if isinstance(self._items, list):
            self._items = tuple(self._items)

    def __getitem__(self, index: int) -> SourceCommandRecord:
        return self._items[index]


@dataclass(frozen=True, slots=True, eq=False)
class SourceCommandSlice(Sequence[SourceCommandRecord]):
    store: SourceCommandStore
    offset: int
    count: int

    def __len__(self) -> int:
        return self.count

    def __iter__(self) -> Iterator[SourceCommandRecord]:
        for index in range(self.offset, self.offset + self.count):
            yield self.store[index]

    def __getitem__(self, index: int | slice):
        if isinstance(index, slice):
            start, stop, step = index.indices(self.count)
            return tuple(self.store[self.offset + item] for item in range(start, stop, step))
        if index < 0:
            index += self.count
        if not 0 <= index < self.count:
            raise IndexError(index)
        return self.store[self.offset + index]

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Sequence):
            return NotImplemented
        if len(other) != self.count:
            return False
        return all(left == right for left, right in zip(self, other, strict=True))

    __hash__ = None


@dataclass(frozen=True, slots=True, init=False)
class SourceObjectRecord:
    """
    One evaluated FortiGate source block.

    This is extraction evidence only. It intentionally remains close to the
    FortiGate CLI and does not contain FortiOS defaults, relationship
    resolution, canonical normalization, or target-vendor semantics.
    """

    vdom: str | None
    source_path: str
    object_name: str | None
    parent_objects: tuple[str, ...]

    values: dict[str, Any]
    explicit_fields: tuple[str, ...]
    unset_fields: tuple[str, ...]

    _command_store: SourceCommandStore = field(repr=False, compare=False)
    _command_offset: int = field(repr=False, compare=False)
    _command_count: int = field(repr=False, compare=False)

    start_line_number: int | None
    end_line_number: int | None
    cli_scope: str = "vdom"
    cli_path: tuple[str, ...] = ()
    values_sanitized: bool = False

    def __init__(
        self,
        *,
        vdom: str | None,
        source_path: str,
        object_name: str | None,
        parent_objects: tuple[str, ...],
        values: dict[str, Any],
        explicit_fields: tuple[str, ...],
        unset_fields: tuple[str, ...],
        commands: Sequence[SourceCommandRecord],
        start_line_number: int | None,
        end_line_number: int | None,
        cli_scope: str = "vdom",
        cli_path: tuple[str, ...] = (),
        values_sanitized: bool = False,
        _command_store: SourceCommandStore | None = None,
    ) -> None:
        owns_store = _command_store is None
        store = _command_store if _command_store is not None else SourceCommandStore()
        offset = len(store._items)
        for command in commands:
            store.append(command)
        if owns_store:
            store.seal()
        for name, value in (
            ("vdom", vdom),
            ("source_path", source_path),
            ("object_name", object_name),
            ("parent_objects", parent_objects),
            ("values", values),
            ("explicit_fields", explicit_fields),
            ("unset_fields", unset_fields),
            ("_command_store", store),
            ("_command_offset", offset),
            ("_command_count", len(commands)),
            ("start_line_number", start_line_number),
            ("end_line_number", end_line_number),
            ("cli_scope", cli_scope),
            ("cli_path", cli_path),
            ("values_sanitized", values_sanitized),
        ):
            object.__setattr__(self, name, value)

    @property
    def commands(self) -> Sequence[SourceCommandRecord]:
        if self._command_count == 0:
            return ()
        return SourceCommandSlice(self._command_store, self._command_offset, self._command_count)

    @property
    def identity(self) -> FGSourceIdentity:
        return FGSourceIdentity(source_scope(self.cli_scope, self.vdom), self.source_path, self.object_name, self.parent_objects)


def capture_source_objects(
    index: SectionIndex,
) -> tuple[SourceObjectRecord, ...]:
    """
    Capture all explicit config/edit blocks, including sections without a
    dedicated typed model.

    The typed FortiGateConfig remains the source of truth for supported domains.
    These records exist so the report can retain complete FortiGate source
    evidence without reintroducing a vendor-neutral IR.
    """

    records: list[SourceObjectRecord] = []
    command_store = SourceCommandStore()

    for entry in index.entries:
        node = entry.node
        source_path = entry.source_path
        vdom = entry.vdom
        parent_objects = entry.parent_objects
        if node.commands or (not node.edits and not node.children):
            evaluation = evaluate_nodes(
                source_path,
                (node,),
            )
            records.append(
                _make_record(
                    vdom=vdom,
                    source_path=source_path,
                    object_name=None,
                    parent_objects=parent_objects,
                    commands=node.commands,
                    evaluation=evaluation,
                    start_line_number=node.start_line_number,
                    end_line_number=node.end_line_number,
                    cli_scope=entry.cli_scope,
                    cli_path=entry.cli_path,
                    command_store=command_store,
                )
            )

        for edit in node.edits:
            evaluation = evaluate_nodes(
                source_path,
                (edit,),
            )
            records.append(
                _make_record(
                    vdom=vdom,
                    source_path=source_path,
                    object_name=edit.name,
                    parent_objects=parent_objects,
                    commands=edit.commands,
                    evaluation=evaluation,
                    start_line_number=edit.start_line_number,
                    end_line_number=edit.end_line_number,
                    cli_scope=entry.cli_scope,
                    cli_path=(*entry.cli_path, edit.name),
                    command_store=command_store,
                )
            )

    command_store.seal()
    return tuple(records)


def _make_record(
    *,
    vdom: str | None,
    source_path: str,
    object_name: str | None,
    parent_objects: tuple[str, ...],
    commands: list[CommandNode | UnknownCommandNode],
    evaluation,
    start_line_number: int | None,
    end_line_number: int | None,
    cli_scope: str = "vdom",
    cli_path: tuple[str, ...] = (),
    command_store: SourceCommandStore | None = None,
) -> SourceObjectRecord:
    settings = dict(evaluation.values)

    for key, value in evaluation.untyped_values.items():
        if key not in settings:
            settings[key] = value
            continue

        current = settings[key]
        if not isinstance(current, list):
            current = [current]
        if isinstance(value, list):
            settings[key] = [*current, *value]
        else:
            settings[key] = [*current, value]

    return SourceObjectRecord(
        vdom=vdom,
        source_path=source_path,
        object_name=object_name,
        parent_objects=parent_objects,
        values={
            key: "[REDACTED]" if source_path == "system snmp community" and key == "name"
            else _safe_evidence_value(key, value, source_path=source_path)
            for key, value in settings.items()
        },
        explicit_fields=tuple(sorted(evaluation.explicit_fields)),
        unset_fields=tuple(sorted(evaluation.unset_fields)),
        commands=tuple(
            _command_record(command, source_path=source_path)
            for command in commands
        ),
        start_line_number=start_line_number,
        end_line_number=end_line_number,
        cli_scope=cli_scope,
        cli_path=cli_path,
        values_sanitized=True,
        _command_store=command_store,
    )


def _command_record(
    command: CommandNode | UnknownCommandNode,
    *,
    source_path: str = "",
) -> SourceCommandRecord:
    if isinstance(command, UnknownCommandNode):
        return SourceCommandRecord(
            operation="unknown",
            key=command.keyword,
            values=_safe_unknown_values(command.keyword, command.values, source_path=source_path),
            line_number=command.line_number,
        )

    return SourceCommandRecord(
        operation=command.operation,
        key=command.key,
        values=("[REDACTED]",) if source_path == "system snmp community" and command.key == "name"
        else _safe_command_values(command.key, command.values, source_path=source_path),
        line_number=command.line_number,
    )

def _safe_command_values(key: str, values: list[str], *, source_path: str = "") -> tuple[str, ...]:
    if source_path.startswith("system automation-action") and _automation_sensitive_key(key, source_path):
        return ("Configured" if values else "Not configured",)
    classification = classify_source_key(key)
    if classification is SourceKeyClassification.SAFE:
        return tuple(values)
    if classification is SourceKeyClassification.SENSITIVE:
        return ("[REDACTED]",)
    if all(type(item) is str and "ENC" not in item for item in values):
        return tuple(values)
    safe = sanitize_source_value(key, values)
    return (safe,) if isinstance(safe, str) else tuple(safe)


def _safe_evidence_value(key: str, value: Any, *, source_path: str = "") -> Any:
    if source_path.startswith("system automation-action") and _automation_sensitive_key(key, source_path):
        return "Configured" if value else "Not configured"
    if key.startswith("unknown_command:") and isinstance(value, list):
        return list(_safe_unknown_values(key.partition(":")[2], value, source_path=source_path))
    source_key = key.rsplit(":", 1)[-1]
    source_key = source_key.removeprefix("unparsed_").removeprefix("unsupported_append_")
    classification = classify_source_key(source_key)
    if classification is SourceKeyClassification.SAFE:
        return value
    if classification is SourceKeyClassification.SENSITIVE:
        return "[REDACTED]"
    if type(value) is str and "ENC" not in value:
        return value
    return sanitize_source_value(source_key, value)


def _safe_unknown_values(key: str, values: list[str], *, source_path: str = "") -> tuple[str, ...]:
    if source_path.startswith("system automation-action") and _automation_sensitive_key(key, source_path):
        return ("Configured" if values else "Not configured",)
    safe = sanitize_source_value(key, values)
    if isinstance(safe, str):
        return (safe,)
    if values:
        safe = sanitize_source_value(values[0], values[1:])
        if isinstance(safe, str):
            return (values[0], safe)
    return tuple(sanitize_raw_text(" ".join(values)).split())


_AUTOMATION_SENSITIVE_KEYS = frozenset({
        "script", "http-url", "http-headers", "http-body", "email-body", "email-from", "email-to", "email-subject",
        "uri", "message", "aws-api-key", "alicloud-access-key-secret",
})


def _automation_sensitive_key(key: str, source_path: str = "") -> bool:
    return (source_path != "system automation-action") or key.lower().replace("_", "-") in _AUTOMATION_SENSITIVE_KEYS or (source_path.endswith("http-headers") and key.lower() in {"key", "value"})
