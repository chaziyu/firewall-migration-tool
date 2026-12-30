"""Canonical validation finding contracts and stable diagnostic rule identifiers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope

ValidationSeverity = Literal["error", "warning", "info"]
ValidationCategory = Literal["configuration", "extraction", "relationship", "security"]


@dataclass(frozen=True, slots=True)
class PANOSValidationIssue:
    severity: str
    domain: str
    message: str
    source_path: str | None = None
    source_name: str | None = None
    field: str | None = None
    source_scope: PANSourceScope | None = None
    scope_identity: str | None = None
    object_type: str | None = None
    source_identity: tuple = ()
    code: str = ""
    category: ValidationCategory = "configuration"
    evidence: str = ""
    related_identities: tuple[tuple, ...] = ()


@dataclass(frozen=True, slots=True)
class PANOSValidationResult:
    issues: tuple[PANOSValidationIssue, ...] = ()

    @property
    def errors(self) -> tuple[PANOSValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == "error")

    @property
    def warnings(self) -> tuple[PANOSValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == "warning")

    @property
    def infos(self) -> tuple[PANOSValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == "info")

    @property
    def security_findings(self) -> tuple[PANOSValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.category == "security")


__all__ = [
    "PANOSValidationIssue",
    "PANOSValidationResult",
    "ValidationCategory",
    "ValidationSeverity",
]
