from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, StrEnum

from ..model.common.scope import FGSourceScope
from ..model.common.source_identity import FGSourceIdentity


class ValidationSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class FindingCode(StrEnum):
    CLI_BOUND = 'FG-CLI-BOUND'
    CLI_DAY = 'FG-CLI-DAY'
    INTERFACE_IP = 'FG-INTERFACE-IP-INVALID'
    INTERFACE_SCOPE = 'FG-INTERFACE-SCOPE-UNKNOWN'
    INTERFACE_EXPOSURE = 'FG-INTERFACE-MANAGEMENT-REVIEW'
    POLICY_MATCH = 'FG-POLICY-MATCH-REVIEW'
    VPN_REMOTE_ACCESS = 'FG-VPN-REMOTE-ACCESS-REVIEW'
    SOURCE_IDENTITY = 'FG-SOURCE-IDENTITY-DUPLICATE'
    SOURCE_MALFORMED = 'FG-SOURCE-MALFORMED'
    REF_DUPLICATE = 'FG-REF-DUPLICATE'
    REF_MISSING = 'FG-REF-MISSING'
    REF_AMBIGUOUS = 'FG-REF-AMBIGUOUS'
    REF_UNVERIFIED = 'FG-REF-UNVERIFIED'
    ADMIN_GROUP_MISSING = 'FG-ADMIN-GROUP-MISSING'
    INTERFACE_TOPOLOGY = 'FG-INTERFACE-TOPOLOGY'
    SWITCH_TOPOLOGY = 'FG-SWITCH-TOPOLOGY'
    FORTILINK_IDENTITY = 'FG-FORTILINK-INTERFACE-IDENTITY-AMBIGUOUS'
    LAG_MIN_LINKS = 'FG-LAG-MIN-LINKS-EXCEEDS-MEMBERS'
    FORTILINK_SPLIT_UNKNOWN = 'FG-FORTILINK-SPLIT-UNKNOWN'
    FORTILINK_VERSION = 'FG-FORTILINK-SPLIT-VERSION-UNKNOWN'
    FORTILINK_TYPE = 'FG-FORTILINK-SPLIT-NONAGGREGATE'
    FORTILINK_COUNT = 'FG-FORTILINK-SPLIT-MEMBER-COUNT'
    FORTILINK_MEMBER = 'FG-FORTILINK-SPLIT-MEMBER-UNRESOLVED'
    VPN_TOPOLOGY = 'FG-VPN-TOPOLOGY'
    SERVICE = 'FG-SERVICE-SEMANTICS'
    NAT = 'FG-NAT-SEMANTICS'
    VIP_BACKEND = 'FG-VIP-BACKEND-MISSING'
    VPN_SELECTOR = 'FG-VPN-SELECTOR'


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """
    One validation finding.

    Validation reports problems only. It never modifies extracted
    FortiGate source data or derived views.
    """

    severity: ValidationSeverity

    domain: str
    vdom: str | None

    object_name: str | None = None
    field: str | None = None

    message: str = ""


@dataclass(frozen=True, slots=True)
class ValidationEvidence:
    source_identity: FGSourceIdentity | None = None
    source_scope: FGSourceScope | None = None
    native_field: str | None = None
    source_occurrence: int | None = None
    upstream_code: str | None = None
    resolution: str | None = None
    documentation: str | None = None
    version: str | None = None


@dataclass(frozen=True, slots=True)
class ValidationFinding:
    code: FindingCode
    issue: ValidationIssue
    evidence: ValidationEvidence = field(default_factory=ValidationEvidence)


def make_finding(code: FindingCode, issue: ValidationIssue, *, evidence: ValidationEvidence | None = None) -> ValidationFinding:
    return ValidationFinding(code, issue, evidence or ValidationEvidence())


class _FindingOwner:
    __slots__ = ('_findings',)

    @property
    def findings(self) -> tuple[ValidationFinding, ...]:
        return getattr(self, '_findings', ())


@dataclass(slots=True)
class ValidationResult(_FindingOwner):
    """Aggregate validation result."""

    issues: list[ValidationIssue] = field(
        default_factory=list
    )

    @property
    def errors(
        self,
    ) -> list[ValidationIssue]:
        return [
            issue
            for issue in self.issues
            if issue.severity
            == ValidationSeverity.ERROR
        ]

    @property
    def warnings(
        self,
    ) -> list[ValidationIssue]:
        return [
            issue
            for issue in self.issues
            if issue.severity
            == ValidationSeverity.WARNING
        ]

    @property
    def has_errors(self) -> bool:
        return any(issue.severity == ValidationSeverity.ERROR for issue in self.issues)

    @property
    def error_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == ValidationSeverity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == ValidationSeverity.WARNING)
