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
    seen = seen if seen is not None else set()
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, BaseModel):
            identity = id(current)
            if identity in seen:
                continue
            seen.add(identity)
            yield current
            fields = current.__dict__
            for child in fields.values():
                if isinstance(child, (BaseModel, dict, list, tuple, set)):
                    stack.append(child)
        elif isinstance(current, dict):
            for child in current.values():
                if isinstance(child, (BaseModel, dict, list, tuple, set)):
                    stack.append(child)
        elif isinstance(current, (list, tuple, set)):
            for child in current:
                if isinstance(child, (BaseModel, dict, list, tuple, set)):
                    stack.append(child)


def _cached_sanitize(value: str, cache: Dict[str, str]) -> str:
    cached = cache.get(value)
    if cached is not None:
        return cached
    cleaned = sanitize_raw_text(value).strip()
    cache[value] = cleaned
    return cleaned


def _record_line(
    record: BaseModel,
    source_positions: Dict[str, list[int]],
    sanitize_cache: Dict[str, str],
) -> Optional[int]:
    data = record.__dict__
    for attribute in ("source_line_number", "line_number"):
        value = data.get(attribute)
        if isinstance(value, int) and value > 0:
            return value
    source_attributes = data.get("source_attributes")
    if isinstance(source_attributes, dict):
        for key in ("source_line_number", "line_number"):
            value = source_attributes.get(key)
            if isinstance(value, int) and value > 0:
                return value
    raw_line = data.get("raw_line")
    if raw_line:
        positions = source_positions.get(_cached_sanitize(str(raw_line), sanitize_cache), ())
        return positions[0] if len(positions) == 1 else None
    raw_lines = data.get("raw_lines")
    if isinstance(raw_lines, list) and len(raw_lines) == 1:
        positions = source_positions.get(_cached_sanitize(str(raw_lines[0]), sanitize_cache), ())
        return positions[0] if len(positions) == 1 else None
    return None


def _record_lines(
    record: BaseModel,
    source_positions: Dict[str, list[int]],
    sanitize_cache: Dict[str, str],
) -> tuple[Optional[int], set[int]]:
    lines: set[int] = set()
    primary_line = _record_line(record, source_positions, sanitize_cache)
    if primary_line is not None:
        lines.add(primary_line)
    data = record.__dict__
    raw_lines = data.get("raw_lines")
    if raw_lines:
        for raw_line in raw_lines:
            positions = source_positions.get(_cached_sanitize(str(raw_line), sanitize_cache), ())
            lines.update(positions)
    source_attributes = data.get("source_attributes")
    if isinstance(source_attributes, dict):
        history = source_attributes.get("mtu_source_history")
        if history:
            for command in history:
                if isinstance(command, dict):
                    line_number = command.get("line_number")
                    if isinstance(line_number, int) and line_number > 0:
                        lines.add(line_number)
    raw_extra = data.get("raw_extra")
    if isinstance(raw_extra, dict):
        unmodeled = raw_extra.get("unmodeled_lines")
        if unmodeled:
            for raw_line in unmodeled:
                positions = source_positions.get(_cached_sanitize(str(raw_line), sanitize_cache), ())
                lines.update(positions)
    return primary_line, lines


def _section_for_line(sections: list[SourceSectionResult], number: int) -> Optional[SourceSectionResult]:
    matching = [section for section in sections
                if (section.line_start or 0) <= number <= (section.line_end or section.line_start or 0)]
    return min(matching, key=lambda section: (section.line_end or 0) - (section.line_start or 0), default=None)


def _build_section_index(sections: list[SourceSectionResult]) -> dict[int, SourceSectionResult]:
    """Map each physical line number to its narrowest covering section."""
    index: dict[int, SourceSectionResult] = {}
    spans: dict[int, int] = {}
    for section in sections:
        start = section.line_start or 0
        end = section.line_end or start
        span = end - start
        for line_number in range(start, end + 1):
            previous_span = spans.get(line_number)
            if previous_span is None or span < previous_span:
                index[line_number] = section
                spans[line_number] = span
    return index


def _set_worst(mapping: Dict[int, ExtractionStatus], line: int, status: ExtractionStatus) -> None:
    previous = mapping.get(line)
    if previous is None or _SEVERITY[status] > _SEVERITY[previous]:
        mapping[line] = status


def build_asa_source_accounting(
    text: str,
    sections: list[SourceSectionResult],
    config: Any,
    *,
    lines: Optional[list[str]] = None,
    sanitized: bool = False,
) -> tuple[list[SourceInventoryItem], list[UnsupportedItem]]:
    """Build line inventory from the parsed source model and diagnostics."""
    source_lines = lines if lines is not None else text.splitlines()
    safe_lines: Dict[int, str] = {}
    source_positions: Dict[str, list[int]] = defaultdict(list)
    for number, raw in enumerate(source_lines, 1):
        line = raw.strip()
        if line and not line.startswith(("!", ":")):
            safe_line = line if sanitized else sanitize_raw_text(line)
            safe_lines[number] = safe_line
            source_positions[safe_line].append(number)

    section_index = _build_section_index(sections)
    actual_status_by_line: Dict[int, ExtractionStatus] = {}
    review_by_line: Dict[int, bool] = {}
    source_only_lines: set[int] = set()
    sanitize_cache: Dict[str, str] = {}
    fallback_status_by_section = {id(section): section.status for section in sections}
    for record in _walk_models(config):
        data = record.__dict__
        record_status = _status(data.get("extraction_status"))
        primary_line, record_lines = _record_lines(record, source_positions, sanitize_cache)
        raw_extra = data.get("raw_extra")
        if isinstance(raw_extra, dict):
            unmodeled = raw_extra.get("unmodeled_lines")
            if unmodeled:
                for raw_line in unmodeled:
                    source_only_lines.update(source_positions.get(_cached_sanitize(str(raw_line), sanitize_cache), ()))
        if record_status is not None:
            for line_number in record_lines:
                if record_status == ExtractionStatus.PARSE_ERROR and line_number != primary_line:
                    continue
                _set_worst(actual_status_by_line, line_number, record_status)
        if data.get("requires_manual_review"):
            for line_number in record_lines:
                review_by_line[line_number] = True

    diagnostics_by_line = {item.line_number: item for item in config.diagnostics}
    for diagnostic in config.diagnostics:
        diagnostic_status = _status(diagnostic.extraction_effect) or ExtractionStatus.PARSE_ERROR
        _set_worst(actual_status_by_line, diagnostic.line_number, diagnostic_status)
        review_by_line[diagnostic.line_number] = True

    section_statuses: Dict[int, list[ExtractionStatus]] = defaultdict(list)
    for line_number, line_status in actual_status_by_line.items():
        covering = section_index.get(line_number)
        if covering is not None:
            section_statuses[id(covering)].append(line_status)
    for section in sections:
        actual = section_statuses.get(id(section))
        if actual:
            worst = max([section.status, *actual], key=lambda item: _SEVERITY[item])
            section.status = worst
            if worst == ExtractionStatus.PARSE_ERROR:
                section.notes.append("A recognized command in this section failed safe parsing.")

    inventory = []
    unsupported = []
    for number, safe_line in safe_lines.items():
        source_section = section_index.get(number)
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

