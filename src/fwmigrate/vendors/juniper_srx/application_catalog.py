"""Offline import of evidence returned by Junos ``junos-defaults`` displays."""

from __future__ import annotations

import hashlib
import shlex
from dataclasses import dataclass
from typing import Literal

from .hierarchy_parser import hierarchy_commands, looks_hierarchical
from .model import JuniperApplication, JuniperApplicationSet
from .parser import JuniperSRXParser
from .tokenizer import JuniperSetTokenizer


CatalogCompleteness = Literal["complete", "partial", "unknown"]


@dataclass(frozen=True, slots=True)
class JunosDefaultsCatalog:
    """Parsed application evidence with its source scope and completeness."""

    applications: tuple[JuniperApplication, ...]
    application_sets: tuple[JuniperApplicationSet, ...]
    source_version: str | None
    platform: str | None
    source_label: str | None
    source_format: str
    source_sha256: str
    completeness: CatalogCompleteness
    completeness_reasons: tuple[str, ...]
    unsupported_statement_count: int
    partial_statement_count: int
    activation_directives: tuple[object, ...]

    def get_application(self, name: str) -> JuniperApplication | None:
        """Return an exact-name match; Junos names are case-sensitive identifiers."""

        return next((item for item in self.applications if item.name == name), None)


def _application_paths(
    text: str, *, scoped_applications_input: bool = False,
) -> tuple[str, tuple[tuple[str, ...], ...], tuple[str, ...]]:
    """Select only the documented Junos-defaults applications subtree."""

    hierarchical = looks_hierarchical(text)
    errors: list[str] = []
    paths: list[tuple[str, ...]] = []
    if hierarchical:
        try:
            for command in hierarchy_commands(text):
                if command.operation not in {"set", "activate", "deactivate"}:
                    continue
                path = tuple(token.value for token in command.path)
                selected = _strip_catalog_scope(path, scoped_applications_input=scoped_applications_input)
                if selected is not None:
                    paths.append((command.operation, *selected))
        except ValueError as exc:
            errors.append(f"hierarchical parse failed: {exc}")
        return "junos_hierarchical", tuple(paths), tuple(errors)

    for command in JuniperSetTokenizer().tokenize(text):
        if command.parse_error:
            errors.append(f"line {command.line_number}: parse error")
            continue
        tokens = command.tokens
        if not tokens:
            continue
        selected = _strip_catalog_scope(tuple(tokens[1:]), scoped_applications_input=scoped_applications_input)
        if selected is not None and command.operation.value in {"set", "activate", "deactivate"}:
            paths.append((command.operation.value, *selected))
    return "junos_display_set", tuple(paths), tuple(errors)


def _strip_catalog_scope(
    path: tuple[str, ...], *, scoped_applications_input: bool = False,
) -> tuple[str, ...] | None:
    if path[:3] == ("groups", "junos-defaults", "applications"):
        return ("applications", *path[3:])
    if scoped_applications_input and path[:1] == ("applications",):
        return path
    # The scoped CLI command may omit the applications wrapper and display
    # ``application <name> { ... }`` directly.
    if scoped_applications_input and path[:1] in {("application",), ("application-set",)}:
        return ("applications", *path)
    return None


def ingest_junos_defaults_catalog(
    text: str,
    *,
    source_version: str | None = None,
    platform: str | None = None,
    source_label: str | None = None,
    source_complete: bool | None = None,
    source_scope: Literal["junos-defaults-applications"] | None = None,
) -> JunosDefaultsCatalog:
    """Parse a ``show groups junos-defaults`` application export.

    ``source_complete`` is an explicit assertion by the caller. A file that
    parses cleanly is still ``unknown`` unless its collector says the export is
    complete. This importer does not resolve dynamic signatures, prove release
    applicability, or enable policy/packet evaluation.
    """

    scoped_input = source_scope == "junos-defaults-applications"
    source_format, selected_paths, parse_errors = _application_paths(text, scoped_applications_input=scoped_input)
    normalized = "\n".join(
        " ".join((operation, *(shlex.quote(token) for token in path)))
        for operation, *path in selected_paths
    )
    parser = JuniperSRXParser(normalized)
    config = parser.extract_source()
    root = config.get_context()
    apps = tuple(item.model_copy(deep=True) for item in root.applications.values())
    sets = tuple(item.model_copy(deep=True) for item in root.application_sets.values())

    statuses = [command.extraction_status.value if command.extraction_status else None
                for command in parser.commands]
    unsupported = sum(
        1 for command in parser.commands
        if command.extraction_status is None
        or command.extraction_status.value in {"SOURCE_ONLY", "UNSUPPORTED", "PARSE_ERROR"}
    )
    partially_normalized = statuses.count("PARTIAL")
    reasons = list(parse_errors)
    if not selected_paths:
        reasons.append("No Junos-defaults application statements were found in the supplied scope.")
    if unsupported:
        reasons.append(f"{unsupported} selected application statement(s) were not fully extracted.")
    if partially_normalized:
        reasons.append(f"{partially_normalized} statement(s) retain partially normalized semantics.")

    if unsupported or parse_errors or not selected_paths:
        completeness: CatalogCompleteness = "partial"
    elif source_complete is True:
        completeness = "complete"
    elif source_complete is False:
        completeness = "partial"
        reasons.append("The source provider marked the catalog export incomplete.")
    else:
        completeness = "unknown"
        reasons.append("Export completeness was not asserted by the source provider.")

    return JunosDefaultsCatalog(
        applications=apps,
        application_sets=sets,
        source_version=source_version,
        platform=platform,
        source_label=source_label,
        source_format=source_format,
        source_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        completeness=completeness,
        completeness_reasons=tuple(reasons),
        unsupported_statement_count=unsupported,
        partial_statement_count=partially_normalized,
        activation_directives=tuple(config.activation_directives),
    )


__all__ = ["CatalogCompleteness", "JunosDefaultsCatalog", "ingest_junos_defaults_catalog"]
