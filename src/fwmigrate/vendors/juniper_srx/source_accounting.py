"""Juniper native command accounting for source reports."""

from fwmigrate.extraction.models import ExtractionStatus, SourceCommand, SourceInventoryItem, SourceSectionResult, UnsupportedItem
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from .tokenizer import JunosCommand, JunosOperation


def get_command_section_path(command: JunosCommand) -> str:
    """Return the native Junos hierarchy section for one source command."""
    if len(command.tokens) < 2:
        return "root"
    tokens = command.tokens[1:]
    first = tokens[0].lower()
    if first in {"logical-systems", "tenants"} and len(tokens) > 2:
        nested = JunosCommand(
            operation=command.operation,
            tokens=[command.tokens[0], *tokens[2:]],
            raw_sanitized=command.raw_sanitized,
            line_number=command.line_number,
        )
        return f"{first} {tokens[1]} {get_command_section_path(nested)}"
    if first == "security":
        return f"security {tokens[1].lower()}" if len(tokens) > 1 else "security"
    if first == "routing-options":
        return f"routing-options {tokens[1].lower()}" if len(tokens) > 1 else first
    if first == "routing-instances":
        return f"routing-instances {tokens[1]}" if len(tokens) > 2 else first
    return first


def _context_label(command: JunosCommand) -> str | None:
    if not command.context_type or command.context_type == "root":
        return None
    return f"{command.context_type} {command.context_name}"


def _section_status(statuses: list[ExtractionStatus]) -> ExtractionStatus:
    """Summarize mixed command coverage without overstating section failure."""
    distinct = set(statuses)
    if len(distinct) == 1:
        return statuses[0]
    if distinct & {ExtractionStatus.EXTRACTED, ExtractionStatus.PARTIAL, ExtractionStatus.SOURCE_ONLY}:
        return ExtractionStatus.PARTIAL
    for candidate in (
        ExtractionStatus.PARSE_ERROR,
        ExtractionStatus.UNSUPPORTED,
        ExtractionStatus.UNKNOWN,
        ExtractionStatus.IGNORED,
    ):
        if candidate in distinct:
            return candidate
    return ExtractionStatus.UNKNOWN


_REVIEW_STATUS_VALUES = frozenset({
    ExtractionStatus.SOURCE_ONLY,
    ExtractionStatus.PARTIAL,
    ExtractionStatus.UNSUPPORTED,
    ExtractionStatus.PARSE_ERROR,
    ExtractionStatus.UNKNOWN,
    ExtractionStatus.IGNORED,
})


def _account(commands: list[JunosCommand]) -> tuple[list[SourceSectionResult], list[SourceInventoryItem], list[UnsupportedItem]]:
    grouped: dict[str, list[JunosCommand]] = {}
    for command in commands:
        grouped.setdefault(get_command_section_path(command), []).append(command)
    sections, inventory, unsupported = [], [], []
    for path, items in grouped.items():
        statuses: list[ExtractionStatus] = []
        distinct_statuses: set[ExtractionStatus] = set()
        review_reason_set: set[str] = set()
        commands_out: list[SourceCommand] = []
        source_commands: list[str] = []
        first_context: str | None = None
        line_start = items[0].line_number
        line_end = items[0].line_number
        handler = items[0].handler
        any_review = False
        # Single pass per section: sanitize each command once and collect all
        # section/inventory/unsupported projections together.
        for item in items:
            safe = item.to_sanitized_copy()
            command_status = item.extraction_status or (ExtractionStatus.EXTRACTED if item.consumed else ExtractionStatus.UNSUPPORTED)
            statuses.append(command_status)
            distinct_statuses.add(command_status)
            if item.extraction_status in _REVIEW_STATUS_VALUES:
                review_reason_set.add(item.extraction_status.value)
            ctx = _context_label(item)
            if first_context is None and ctx is not None:
                first_context = ctx
            ln = item.line_number
            if ln < line_start:
                line_start = ln
            if ln > line_end:
                line_end = ln
            req_review = item.requires_manual_review or command_status != ExtractionStatus.EXTRACTED
            if req_review:
                any_review = True
            source_commands.append(safe.raw_sanitized)
            commands_out.append(SourceCommand(
                operation=item.operation.value if isinstance(item.operation, JunosOperation) else str(item.operation),
                key=" ".join(safe.tokens[1:3]),
                values=safe.tokens[3:],
                line_number=ln,
                status=command_status,
                parser_handler=item.handler,
                requires_manual_review=req_review,
                source_context=ctx,
            ))
            if command_status in (ExtractionStatus.UNSUPPORTED, ExtractionStatus.PARSE_ERROR):
                unsupported.append(UnsupportedItem(
                    source_path=path,
                    source_name=" ".join(safe.tokens),
                    reason=sanitize_raw_text(item.parse_error or f"Unsupported Junos command in {path}"),
                    raw_capture=safe.raw_sanitized,
                    source_context=ctx,
                ))
        status = _section_status(statuses)
        sections.append(SourceSectionResult(
            path=path,
            source_context=first_context,
            line_start=line_start,
            line_end=line_end,
            status=status,
            parser_handler=handler,
            source_commands=source_commands,
            review_reasons=sorted(review_reason_set),
        ))
        inventory.append(SourceInventoryItem(
            domain="juniper_srx",
            source_path=path,
            name=path,
            source_type="junos-hierarchy",
            source_context=first_context,
            commands=commands_out,
            status=status,
            requires_manual_review=any_review,
            notes=sorted(s.value for s in distinct_statuses if s != ExtractionStatus.EXTRACTED),
        ))
    return sections, inventory, unsupported


