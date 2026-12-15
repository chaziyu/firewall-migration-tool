"""Juniper source report analysis."""

from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import Any

from fwmigrate.extraction.models import SourceInventoryItem, SourceSectionResult, UnsupportedItem
from .derived import JuniperDerivedViews, build_juniper_derived_views
from .parser import JuniperSRXParser
from .source_accounting import _account
from .source_sanitization import _sanitize
from .validation import JuniperReviewItem, JuniperValidationResult, build_review_items, validate_juniper_config


def _section_leaf_path(path: str) -> str:
    """Normalize an accounted section path to its context-local Junos hierarchy."""
    parts = path.split()
    if len(parts) >= 3 and parts[0] in {"logical-systems", "tenants"}:
        return " ".join(parts[2:])
    return path


def _dependency_belongs_to_section(dependency: Any, section: SourceSectionResult) -> bool:
    if dependency.result not in {"UNRESOLVED", "AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"}:
        return False
    if (dependency.source_context or None) != (section.source_context or None):
        return False
    section_path = _section_leaf_path(section.path)
    dependency_path = dependency.source_path or ""
    return dependency_path == section_path or dependency_path.startswith(section_path + " ")


@dataclass(frozen=True)
class JuniperSourceResult:
    config: Any
    source_format: str
    source_sections: tuple[SourceSectionResult, ...]
    inventory_items: tuple[SourceInventoryItem, ...]
    unsupported_items: tuple[UnsupportedItem, ...]
    derived: JuniperDerivedViews
    validation: JuniperValidationResult
    review_required: tuple[JuniperReviewItem, ...] = ()


def extract_juniper_source(content: str, *, metrics=None) -> JuniperSourceResult:
    started_total = perf_counter() if metrics is not None else None

    def timed(stage, operation):
        if metrics is None:
            return operation()
        started = perf_counter()
        result = operation()
        metrics.add(stage, (perf_counter() - started) * 1000)
        return result

    if metrics is not None:
        metrics.set_metadata("input_bytes", len(content.encode("utf-8")))
        metrics.set_metadata("physical_line_count", content.count("\n") + (1 if content else 0))
    parser = timed("juniper_parse_setup", lambda: JuniperSRXParser(content, metrics=metrics))
    # The parser owns this newly built config. Sanitize it in place instead of
    # recursively cloning a model that has no other consumer.
    config = timed("juniper_extraction", lambda: _sanitize(parser.extract_source()))
    if metrics is not None:
        metrics.set_metadata("parsed_command_count", len(parser.commands))
    sections, inventory, unsupported = timed("juniper_source_accounting", lambda: _account(parser.commands))
    derived = timed("juniper_derived_views", lambda: build_juniper_derived_views(config, source_commands=parser.commands))
    unresolved_by_ctx: dict[str | None, list[str]] = {}
    for dependency in derived.dependencies:
        if dependency.result in {"UNRESOLVED", "AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"}:
            unresolved_by_ctx.setdefault(dependency.source_context or None, []).append(dependency.source_path or "")
    for section in sections:
        ctx_deps = unresolved_by_ctx.get(section.source_context or None)
        if not ctx_deps:
            section.unresolved_dependencies = 0
            continue
        section_path = _section_leaf_path(section.path)
        prefix = section_path + " "
        section.unresolved_dependencies = sum(
            1 for dep_path in ctx_deps if dep_path == section_path or dep_path.startswith(prefix)
        )
    validation = timed("juniper_validation", lambda: validate_juniper_config(config, derived))
    review = timed("juniper_review_projection", lambda: build_review_items(validation, sections, unsupported))
    if metrics is not None:
        metrics.set_metadata("source_inventory_count", len(inventory))
        metrics.set_metadata("source_section_count", len(sections))
        metrics.set_metadata("unsupported_item_count", len(unsupported))
        metrics.set_metadata("validation_issue_count", len(validation.issues))
        metrics.total_duration_ms = (perf_counter() - started_total) * 1000
    return JuniperSourceResult(config, parser.source_format, tuple(sections), tuple(inventory), tuple(unsupported),
                               derived, validation, review)


