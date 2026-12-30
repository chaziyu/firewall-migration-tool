"""Structured validation finding collector with deterministic deduplication."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ..identity import source_identity
from .models import PANOSValidationIssue, ValidationCategory


class PANValidationCollector:
    """Collects and deduplicates validation findings by code, identity, field, and evidence."""

    def __init__(self) -> None:
        self._issues: list[PANOSValidationIssue] = []
        self._seen: set[tuple] = set()

    def add(
        self,
        severity: str,
        domain: str,
        message: str,
        item=None,
        field: str | None = None,
        *,
        code: str = "",
        category: ValidationCategory = "configuration",
        scope=None,
        object_type: str | None = None,
        source_name: str | None = None,
        source_path: str | None = None,
        identity: tuple | None = None,
        evidence: str = "",
        related_identities: tuple[tuple, ...] = (),
    ) -> None:
        resolved_scope = scope or getattr(item, "scope", None)
        resolved_path = source_path if source_path is not None else getattr(item, "source_path", None)
        resolved_name = source_name if source_name is not None else getattr(item, "name", None)
        resolved_identity = identity if identity is not None else source_identity(item)
        issue = PANOSValidationIssue(
            severity=severity,
            domain=domain,
            message=message,
            source_path=resolved_path,
            source_name=resolved_name,
            field=field,
            source_scope=resolved_scope,
            scope_identity=pan_scope_identity(resolved_scope) if resolved_scope else None,
            object_type=object_type or domain,
            source_identity=resolved_identity,
            code=code,
            category=category,
            evidence=evidence,
            related_identities=related_identities,
        )
        dedupe_key = (code or domain, resolved_identity, field, evidence or message)
        if dedupe_key in self._seen:
            return
        self._seen.add(dedupe_key)
        self._issues.append(issue)

    @property
    def issues(self) -> tuple[PANOSValidationIssue, ...]:
        return tuple(self._issues)


__all__ = ["PANValidationCollector"]
