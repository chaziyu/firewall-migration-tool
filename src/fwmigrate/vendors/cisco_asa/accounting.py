from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, Optional

from pydantic import BaseModel

from fwmigrate.extraction.models import (
    ExtractionStatus,
    SourceCommand,
    SourceInventoryItem,
    SourceSectionResult,
    UnsupportedItem,
)
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text


_SEVERITY = {
    ExtractionStatus.EXTRACTED: 0,
    ExtractionStatus.SOURCE_ONLY: 1,
    ExtractionStatus.PARTIAL: 2,
    ExtractionStatus.UNSUPPORTED: 3,
    ExtractionStatus.UNKNOWN: 3,
    ExtractionStatus.PARSE_ERROR: 4,
    ExtractionStatus.IGNORED: 0,
}


def _status(value: Any) -> Optional[ExtractionStatus]:
    if value is None:
        return None
    try:
        return ExtractionStatus(value)
    except (TypeError, ValueError):
        return None


def _walk_models(value: Any, seen: Optional[set[int]] = None) -> Iterable[BaseModel]:
    seen = seen or set()
    if isinstance(value, BaseModel):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        yield value
        for field_name in value.__class__.model_fields:
            yield from _walk_models(getattr(value, field_name, None), seen)
        return
    if isinstance(value, dict):
        for child in value.values():
            yield from _walk_models(child, seen)
        return
    if isinstance(value, (list, tuple, set)):
        for child in value:
            yield from _walk_models(child, seen)


def _record_line(record: BaseModel, source_positions: Dict[str, list[int]]) -> Optional[int]:
    for attribute in ("source_line_number", "line_number"):
        value = getattr(record, attribute, None)
        if isinstance(value, int) and value > 0:
            return value
    source_attributes = getattr(record, "source_attributes", None)
    if isinstance(source_attributes, dict):
        for key in ("source_line_number", "line_number"):
            value = source_attributes.get(key)
            if isinstance(value, int) and value > 0:
                return value
    raw_line = getattr(record, "raw_line", None)
    if raw_line:
        positions = source_positions.get(sanitize_raw_text(str(raw_line)).strip(), [])
        return positions[0] if len(positions) == 1 else None
    raw_lines = getattr(record, "raw_lines", None)
    if isinstance(raw_lines, list) and len(raw_lines) == 1:
        positions = source_positions.get(sanitize_raw_text(raw_lines[0]).strip(), [])
        return positions[0] if len(positions) == 1 else None
    return None


def _record_lines(record: BaseModel, source_positions: Dict[str, list[int]]) -> set[int]:
    lines = set()
    line = _record_line(record, source_positions)
    if line is not None:
        lines.add(line)
    for raw_line in getattr(record, "raw_lines", ()):
        positions = source_positions.get(sanitize_raw_text(str(raw_line)).strip(), ())
        lines.update(positions)
    source_attributes = getattr(record, "source_attributes", None)
    if isinstance(source_attributes, dict):
        for command in source_attributes.get("mtu_source_history", ()):
            if isinstance(command, dict):
                line_number = command.get("line_number")
                if isinstance(line_number, int) and line_number > 0:
                    lines.add(line_number)
    raw_extra = getattr(record, "raw_extra", {})
    if isinstance(raw_extra, dict):
        for raw_line in raw_extra.get("unmodeled_lines", ()):
            positions = source_positions.get(sanitize_raw_text(str(raw_line)).strip(), ())
            lines.update(positions)
    return lines


def _section_for_line(sections: list[SourceSectionResult], number: int) -> Optional[SourceSectionResult]:
    matching = [section for section in sections
                if (section.line_start or 0) <= number <= (section.line_end or section.line_start or 0)]
    return min(matching, key=lambda section: (section.line_end or 0) - (section.line_start or 0), default=None)


def _set_worst(mapping: Dict[int, ExtractionStatus], line: int, status: ExtractionStatus) -> None:
    previous = mapping.get(line)
    if previous is None or _SEVERITY[status] > _SEVERITY[previous]:
        mapping[line] = status


def build_asa_source_accounting(
    text: str,
    sections: list[SourceSectionResult],
    config: Any,
) -> tuple[list[SourceInventoryItem], list[UnsupportedItem]]:
    """Build line inventory from the parsed source model and diagnostics."""
    source_positions: Dict[str, list[int]] = defaultdict(list)
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line and not line.startswith(("!", ":")):
            source_positions[sanitize_raw_text(line)].append(number)

    actual_status_by_line: Dict[int, ExtractionStatus] = {}
    review_by_line: Dict[int, bool] = {}
    source_only_lines: set[int] = set()
    fallback_status_by_section = {id(section): section.status for section in sections}
    for record in _walk_models(config):
        record_status = _status(getattr(record, "extraction_status", None))
        record_lines = _record_lines(record, source_positions)
        raw_extra = getattr(record, "raw_extra", {})
        if isinstance(raw_extra, dict):
            for raw_line in raw_extra.get("unmodeled_lines", ()):
                source_only_lines.update(source_positions.get(sanitize_raw_text(str(raw_line)).strip(), ()))
        for line_number in record_lines:
            if record_status == ExtractionStatus.PARSE_ERROR and line_number != _record_line(record, source_positions):
                continue
            if record_status is not None:
                _set_worst(actual_status_by_line, line_number, record_status)
            if getattr(record, "requires_manual_review", False):
                review_by_line[line_number] = True

    diagnostics_by_line = {item.line_number: item for item in config.diagnostics}
    for diagnostic in config.diagnostics:
        diagnostic_status = _status(diagnostic.extraction_effect) or ExtractionStatus.PARSE_ERROR
        _set_worst(actual_status_by_line, diagnostic.line_number, diagnostic_status)
        review_by_line[diagnostic.line_number] = True

    for section in sections:
        actual = [
            status for number, status in actual_status_by_line.items()
            if (section.line_start or 0) <= number <= (section.line_end or section.line_start or 0)
        ]
        if actual:
            worst = max([section.status, *actual], key=lambda item: _SEVERITY[item])
            section.status = worst
            if worst == ExtractionStatus.PARSE_ERROR:
                section.notes.append("A recognized command in this section failed safe parsing.")

    inventory = []
    unsupported = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("!", ":")):
            continue
        source_section = _section_for_line(sections, number)
        actual = actual_status_by_line.get(number)
        if actual == ExtractionStatus.PARSE_ERROR:
            status = actual
        elif number in source_only_lines:
            status = ExtractionStatus.SOURCE_ONLY
        elif number in actual_status_by_line:
            status = actual
        elif source_section is not None:
            status = fallback_status_by_section[id(source_section)]
        else:
            status = ExtractionStatus.UNSUPPORTED
        safe_line = sanitize_raw_text(line)
        safe_parts = safe_line.split()
        requires_review = review_by_line.get(number, False) or status in {
            ExtractionStatus.PARTIAL,
            ExtractionStatus.SOURCE_ONLY,
            ExtractionStatus.UNSUPPORTED,
            ExtractionStatus.PARSE_ERROR,
            ExtractionStatus.UNKNOWN,
        }
        source_path = source_section.path if source_section is not None else "other"
        source_context = source_section.source_context if source_section is not None else None
        inventory.append(SourceInventoryItem(
            domain="cisco_asa",
            source_path=source_path,
            source_id=str(number),
            source_type="command",
            source_context=source_context,
            commands=[SourceCommand(
                operation=safe_parts[0].lower(),
                key=" ".join(safe_parts[:2]).lower(),
                values=safe_parts[2:],
                line_number=number,
                status=status,
                parser_handler="CiscoASAParser.parse_raw" if status != ExtractionStatus.UNSUPPORTED else None,
                requires_manual_review=requires_review,
                source_context=source_context,
            )],
            source_attributes={"line_number": number, "raw": safe_line},
            status=status,
            requires_manual_review=requires_review,
            notes=([diagnostics_by_line[number].reason] if number in diagnostics_by_line else []),
        ))
        if status == ExtractionStatus.UNSUPPORTED:
            unsupported.append(UnsupportedItem(
                source_path=source_path,
                reason="Cisco ASA command is preserved but not safely extracted.",
                raw_capture=safe_line,
                source_context=source_context,
            ))

    for item in config.unsupported_commands:
        unsupported.append(UnsupportedItem(
            source_path="other",
            source_name=f"line {item['line_number']}",
            reason=item["reason"],
            raw_capture=sanitize_raw_text(item["raw_line"]),
            source_context=item.get("source_context"),
        ))
    return inventory, unsupported


__all__ = ["build_asa_source_accounting"]

