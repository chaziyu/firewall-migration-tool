from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..contracts import FieldEvidence


class NATDiagnosticCode(StrEnum):
    UNSUPPORTED_TRANSLATION_MODE = "UNSUPPORTED_TRANSLATION_MODE"
    POOL_INACTIVE = "POOL_INACTIVE"
    POOL_ACTIVATION_UNKNOWN = "POOL_ACTIVATION_UNKNOWN"
    CENTRAL_NAT_INACTIVE = "CENTRAL_NAT_INACTIVE"
    NAT_MODE_UNKNOWN = "NAT_MODE_UNKNOWN"
    DENY_POLICY_INACTIVE = "DENY_POLICY_INACTIVE"
    POLICY_DISABLED = "POLICY_DISABLED"
    POOL_NAME_MISSING = "POOL_NAME_MISSING"
    POOL_MISSING = "POOL_MISSING"
    POOL_TYPE_UNKNOWN = "POOL_TYPE_UNKNOWN"
    POOL_TYPE_UNSUPPORTED = "POOL_TYPE_UNSUPPORTED"
    UNSUPPORTED_TRANSLATION_SETTINGS = "UNSUPPORTED_TRANSLATION_SETTINGS"
    POOL_NAT64_DISABLED = "POOL_NAT64_DISABLED"
    POOL_RANGE_INCOMPLETE = "POOL_RANGE_INCOMPLETE"
    POOL_RANGE_INVALID = "POOL_RANGE_INVALID"
    NAT64_UNRESOLVED = "NAT64_UNRESOLVED"
    EGRESS_MISSING = "EGRESS_MISSING"
    RUNTIME_NONSPECIFIC_EGRESS = "RUNTIME_NONSPECIFIC_EGRESS"
    RUNTIME_DYNAMIC_ADDRESS = "RUNTIME_DYNAMIC_ADDRESS"
    RUNTIME_MULTIPLE_EGRESS = "RUNTIME_MULTIPLE_EGRESS"
    EGRESS_IP_MISSING = "EGRESS_IP_MISSING"
    EGRESS_IP_UNUSABLE = "EGRESS_IP_UNUSABLE"
    EGRESS_IP_INVALID = "EGRESS_IP_INVALID"
    CENTRAL_UNSUPPORTED_SETTINGS = "CENTRAL_UNSUPPORTED_SETTINGS"
    CENTRAL_MISSING_STATE_OR_FAMILY = "CENTRAL_MISSING_STATE_OR_FAMILY"
    CENTRAL_MISSING_IDENTITY = "CENTRAL_MISSING_IDENTITY"
    CENTRAL_TRANSLATION_MODE_UNKNOWN = "CENTRAL_TRANSLATION_MODE_UNKNOWN"


@dataclass(frozen=True, slots=True)
class NATDiagnostic:
    code: NATDiagnosticCode
    message: str
    field: str | None = None
    target: str | None = None
    evidence: FieldEvidence | None = None


class _NATDiagnosticOwner:
    __slots__ = ("_diagnostics",)

    @property
    def diagnostics(self) -> tuple[NATDiagnostic, ...]:
        return getattr(self, "_diagnostics", ())


def with_diagnostics(record: _NATDiagnosticOwner, diagnostics: tuple[NATDiagnostic, ...]):
    object.__setattr__(record, "_diagnostics", diagnostics)
    return record


@dataclass(frozen=True, slots=True)
class NormalizedSourceNAT(_NATDiagnosticOwner):
    vdom: str

    policy_id: int | None
    policy_name: str | None

    translation_type: str

    # Preserve FortiGate pool reference names.
    pool_names: tuple[str, ...]

    # Interface or pool addresses/ranges.
    translated_addresses: tuple[
        str,
        ...
    ]

    egress_interfaces: tuple[
        str,
        ...
    ]

    issues: tuple[
        str,
        ...
    ]
    policy_disabled: bool = False
    pool_types: tuple[str | None, ...] = ()
    fixedport: str | None = None
    port_preserve: str | None = None
    # Report-only candidates: never use these as deterministic migration addresses.
    interface_address_candidates: tuple[str, ...] = ()
    applicability: str = "Mode unverified"

    @property
    def source_address_display(self) -> str:
        if self.translation_type == "interface_address":
            return "; ".join(self.interface_address_candidates) or "Egress IP (runtime-dependent)"
        return ", ".join(self.translated_addresses) or "Not resolved"


@dataclass(frozen=True, slots=True)
class NormalizedCentralSNAT(_NATDiagnosticOwner):
    vdom: str | None
    policy_id: int | None
    source_order: int
    translation_type: str | None
    pool_names: tuple[str, ...]
    original_port: str | None
    translated_port: str | None
    port_preserve: str | None
    issues: tuple[str, ...]
    applicability: str = "Mode unverified"


@dataclass(frozen=True, slots=True)
class _InterfaceAddressResult:
    address: str | None
    diagnostic: NATDiagnostic | None

    @property
    def issue(self) -> str | None:
        return self.diagnostic.message if self.diagnostic is not None else None
