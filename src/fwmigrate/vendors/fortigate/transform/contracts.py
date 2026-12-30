"""Small internal contracts for evidence-backed FortiGate semantics."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..model.common.source_identity import FGSourceIdentity


class EvidenceOrigin(str, Enum):
    EXPLICIT = "explicit"
    DOCUMENTED_DEFAULT = "documented-default"
    DERIVED = "derived"
    UNSET = "unset"
    MALFORMED = "malformed"
    UNKNOWN = "unknown"
    RUNTIME_DEPENDENT = "runtime-dependent"


class SemanticStatus(str, Enum):
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    AMBIGUOUS = "ambiguous"
    UNSUPPORTED = "unsupported"
    RUNTIME_DEPENDENT = "runtime-dependent"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not-applicable"


@dataclass(frozen=True, slots=True)
class FieldEvidence:
    source_identity: FGSourceIdentity | None
    field: str
    origin: EvidenceOrigin
    firmware_version: str | None = None
    reference: str | None = None
    reason: str | None = None
    status: SemanticStatus = SemanticStatus.UNKNOWN


__all__ = ["EvidenceOrigin", "SemanticStatus", "FieldEvidence"]
