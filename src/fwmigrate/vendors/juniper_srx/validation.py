"""Validation for Junos source reports."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from fwmigrate.extraction.models import ExtractionStatus
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

from .derived import JuniperDerivedViews
from .resolver import LEGACY_ADDRESS_COMPATIBILITY_REASON


@dataclass(frozen=True)
class JuniperValidationIssue:
    severity: str
    category: str
    message: str
    context: str | None = None
    object_name: str | None = None
    code: str = "JUNIPER_REVIEW"
    context_type: str | None = None
    context_name: str | None = None
    source_path: str | None = None
    object_type: str | None = None
    field: str | None = None
    reference: str | None = None
    expected_type: str | None = None
    resolution_status: str | None = None
    candidate_target_paths: tuple[str, ...] = ()
    source_resolution: str | None = None
    version_compatibility: str | None = None


@dataclass(frozen=True)
class JuniperReviewItem:
    severity: str
    category: str
    message: str
    context: str | None = None
    source_path: str | None = None
    object_name: str | None = None
    field: str | None = None
    code: str = "JUNIPER_REVIEW"


@dataclass(frozen=True)
class JuniperValidationResult:
    issues: tuple[JuniperValidationIssue, ...] = ()

    @property
    def errors(self) -> tuple[JuniperValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == "error")

    @property
    def warnings(self) -> tuple[JuniperValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == "warning")


def _context_parts(context: str | None) -> tuple[str | None, str | None]:
    if not context:
        return None, None
    kind, _, name = context.partition(" ")
    return (kind, name) if name else ("root", "root")


def _legacy_compatibility(version: str | None) -> str:
    # Recorded config version is not a live observation; older versions
    # remain unverified rather than asserting universal platform support.
    match = re.fullmatch(r"(\d+)\.(\d+)(?:[A-Za-z0-9.\-]+)?", version or "")
    if match and tuple(map(int, match.groups())) >= (12, 1):
        return "UNSUPPORTED"
    return "UNKNOWN"


def validate_juniper_config(config: Any, derived: JuniperDerivedViews) -> JuniperValidationResult:
    """Report source/derived issues without changing either input."""
    issues: list[JuniperValidationIssue] = []
    legacy_compatibility = _legacy_compatibility(getattr(config, "version", None))
    for item in derived.dependencies:
        if item.result not in {"UNRESOLVED", "AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"}:
            continue
        context_type, context_name = _context_parts(item.source_context)
        uncertain = item.result in {"AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"}
        reason_code = {
            "AMBIGUOUS": "AMBIGUOUS_REFERENCE",
            "UNVERIFIED": "UNVERIFIED_REFERENCE",
            "VERSION_UNSUPPORTED": "VERSION_UNSUPPORTED_REFERENCE",
        }.get(item.result, "UNRESOLVED_REFERENCE")
        legacy_match = (item.result == "UNVERIFIED" and item.reason == LEGACY_ADDRESS_COMPATIBILITY_REASON
                        and len(item.candidate_target_paths) == 1)
        message = item.reason or item.notes or f"Unresolved {item.expected_type}: {item.reference}"
        if legacy_match:
            reason_code = "LEGACY_ADDRESS_BOOK_COMPATIBILITY"
            message = ("Address target identified in the source; legacy syntax is unsupported for the recorded Junos release."
                       if legacy_compatibility == "UNSUPPORTED" else
                       "Address target identified in the source; legacy syntax requires release compatibility verification.")
        issues.append(JuniperValidationIssue(
            severity="warning" if uncertain else "error", category="compatibility" if legacy_match else "reference",
            message=message,
            context=item.source_context, object_name=item.source_object, code=reason_code,
            context_type=context_type, context_name=context_name, source_path=item.source_path,
            object_type=item.source_path.rsplit(" ", 1)[-1], field=item.source_field,
            reference=item.reference, expected_type=item.expected_type,
            resolution_status=item.result, candidate_target_paths=tuple(item.candidate_target_paths),
            source_resolution="RESOLVED_IN_SOURCE" if legacy_match else item.result,
            version_compatibility=legacy_compatibility if legacy_match else None,
        ))
    for item in derived.inheritance_view.get("issues", ()):
        status = str(item.get("status", "INHERITANCE_REVIEW")).upper()
        context_type, context_name = _context_parts(item.get("context"))
        is_cluster_macro = status == "CLUSTER_DYNAMIC_GROUP"
        issues.append(JuniperValidationIssue(
            severity="warning" if is_cluster_macro else "error", category="inheritance",
            message=(
                "Dynamic chassis-cluster group '${node}' resolves to node0/node1 at runtime"
                if is_cluster_macro
                else status.replace("_", " ").title()
            ),
            context=item.get("context"), object_name=" ".join(item.get("target_path") or ()),
            code=status, context_type=context_type, context_name=context_name,
            source_path=" ".join(item.get("target_path") or ()), object_type="configuration-group",
        ))
    for context in config.iter_contexts():
        context_label = None if context.context_type == "root" else f"{context.context_type} {context.name}"
        context_type, context_name = _context_parts(context_label)
        for book in context.address_books.values():
            collisions = set(book.addresses).intersection(book.address_sets)
            for name in sorted(collisions):
                issues.append(JuniperValidationIssue(
                    "error", "address-book",
                    f"Address and address-set names collide in address book {book.name}: {name}",
                    context_label, name, "ADDRESS_BOOK_NAME_COLLISION", context_type, context_name,
                    f"security address-book {book.name}", "address-book", "name", name,
                ))
            for name in sorted((set(book.addresses) | set(book.address_sets)) & {"any", "any-ipv4", "any-ipv6"}):
                issues.append(JuniperValidationIssue(
                    "error", "address-book",
                    f"Reserved predefined address name cannot be defined: {name}",
                    context_label, name, "RESERVED_ADDRESS_NAME", context_type, context_name,
                    f"security address-book {book.name}", "address-book", "name", name,
                ))
            for start_name in book.address_sets:
                active: set[str] = set()
                visited: set[str] = set()

                def visit(set_name: str) -> bool:
                    if set_name in active:
                        return True
                    if set_name in visited:
                        return False
                    active.add(set_name)
                    cycle_found = any(
                        member.member_type == "address-set" and member.name in book.address_sets
                        and visit(member.name)
                        for member in book.address_sets[set_name].members
                    )
                    active.remove(set_name)
                    visited.add(set_name)
                    return cycle_found

                if visit(start_name):
                    issues.append(JuniperValidationIssue(
                        "warning", "address-book",
                        f"Nested address-set cycle detected in address book {book.name}",
                        context_label, start_name, "ADDRESS_SET_CYCLE", context_type, context_name,
                        f"security address-book {book.name} address-set", "address-set", "members",
                    ))
        attached_books_by_zone: dict[str, list[str]] = {}
        for book in context.address_books.values():
            if book.source_attributes.get("legacy_zone_local"):
                continue
            for zone in book.attached_zones:
                attached_books_by_zone.setdefault(zone, []).append(book.name)
        for zone, books in attached_books_by_zone.items():
            if len(books) > 1:
                issues.append(JuniperValidationIssue(
                    "error", "address-book",
                    f"Zone {zone} is attached to multiple address books: {', '.join(sorted(books))}",
                    context_label, zone, "MULTIPLE_ADDRESS_BOOK_ATTACHMENTS", context_type, context_name,
                    "security address-book", "security-zone", "attach zone", zone,
                    expected_type="one user-defined address book",
                ))
    for command in config.unsupported_commands:
        status = command.extraction_status or ExtractionStatus.UNSUPPORTED
        if status not in (ExtractionStatus.UNSUPPORTED, ExtractionStatus.PARTIAL, ExtractionStatus.SOURCE_ONLY,
                          ExtractionStatus.PARSE_ERROR, ExtractionStatus.UNKNOWN, ExtractionStatus.IGNORED):
            continue
        severity = "info" if status in (ExtractionStatus.SOURCE_ONLY, ExtractionStatus.IGNORED) else "warning"
        code = {ExtractionStatus.UNSUPPORTED: "UNSUPPORTED_SOURCE", ExtractionStatus.PARTIAL: "PARTIAL_EXTRACTION",
                ExtractionStatus.SOURCE_ONLY: "SOURCE_ONLY", ExtractionStatus.PARSE_ERROR: "PARSE_ERROR",
                ExtractionStatus.UNKNOWN: "UNKNOWN_SOURCE", ExtractionStatus.IGNORED: "IGNORED_SOURCE"}[status]
        issues.append(JuniperValidationIssue(
            severity, "extraction-coverage", sanitize_raw_text(command.parse_error or
                f"{status.value.replace('_', ' ').title()} source requires review"),
            command.context_name, object_name=" ".join(command.tokens[1:3]) or None, code=code,
            context_type=command.context_type, context_name=command.context_name,
            source_path=" ".join(command.tokens[1:2]) or None,
        ))
    unique: dict[tuple[Any, ...], JuniperValidationIssue] = {}
    for issue in issues:
        key = (issue.code, issue.context_type, issue.context_name, issue.source_path, issue.object_name,
               issue.field, issue.reference, issue.expected_type)
        unique.setdefault(key, issue)
    return JuniperValidationResult(tuple(unique.values()))


def build_review_items(validation: JuniperValidationResult, sections=(), unsupported=()) -> tuple[JuniperReviewItem, ...]:
    """Combine validation and extraction evidence into a stable review projection."""
    items = [JuniperReviewItem(issue.severity, issue.category, issue.message, issue.context,
                               issue.source_path, issue.object_name, issue.field, issue.code)
             for issue in validation.issues]
    for section in sections:
        if section.status == ExtractionStatus.EXTRACTED:
            continue
        for status in section.review_reasons or [section.status.value]:
            code = status if status in {"SOURCE_ONLY", "PARTIAL", "UNSUPPORTED", "PARSE_ERROR", "UNKNOWN", "IGNORED"} else section.status.value
            items.append(JuniperReviewItem("info" if code == "SOURCE_ONLY" else "warning", "extraction-coverage",
                                           f"{code.replace('_', ' ').title()} source in {section.path}",
                                           section.source_context, section.path, code=code))
    for item in unsupported:
        items.append(JuniperReviewItem("warning", "unsupported", item.reason, item.source_context,
                                       item.source_path, item.source_name, code="UNSUPPORTED_SOURCE"))
    unique: dict[tuple[Any, ...], JuniperReviewItem] = {}
    for item in items:
        unique.setdefault((item.code, item.context, item.source_path, item.object_name, item.field), item)
    return tuple(unique.values())


class JuniperValidationIssueIndex:
    """Read-only lookup for report annotation by context, object, path, or category."""

    def __init__(self, issues: tuple[JuniperValidationIssue, ...]):
        self.by_context = _index(issues, lambda issue: issue.context)
        self.by_object = _index(issues, lambda issue: (issue.context, issue.object_type, issue.object_name))
        self.by_path = _index(issues, lambda issue: issue.source_path)
        self.by_category = _index(issues, lambda issue: issue.category)


def _index(issues, key):
    result: dict[Any, list[JuniperValidationIssue]] = {}
    for issue in issues:
        value = key(issue)
        if value is not None:
            result.setdefault(value, []).append(issue)
    return {value: tuple(items) for value, items in result.items()}


__all__ = ["JuniperValidationIssue", "JuniperValidationResult", "JuniperReviewItem",
           "JuniperValidationIssueIndex", "validate_juniper_config", "build_review_items"]
