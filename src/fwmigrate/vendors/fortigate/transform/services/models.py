from __future__ import annotations

from dataclasses import dataclass, field

@dataclass(frozen=True, slots=True)
class NormalizedService:
    name: str
    vdom: str

    protocol: str

    # Destination port/range.
    port: str | None = None

    # FortiGate can optionally constrain source ports.
    source_port: str | None = None

    protocol_number: int | None = None

    icmp_type: int | None = None
    icmp_code: int | None = None

    comment: str | None = None

    source_name: str | None = None

    generated: bool = False

@dataclass(frozen=True, slots=True)
class NormalizedServiceGroup:
    name: str
    vdom: str

    members: tuple[str, ...] | None

    comment: str | None = None

    generated: bool = False


@dataclass(frozen=True, slots=True)
class ServiceDefinition:
    name: str
    vdom: str
    transports: tuple[NormalizedService, ...]
    comment: str | None = None

@dataclass(frozen=True, slots=True)
class ServiceTransformIssue:
    vdom: str
    service: str
    message: str
    code: str | None = field(default=None, metadata={"snapshot": False})


def make_service_issue(vdom: str, service: str, message: str, *, code: str | None = None) -> ServiceTransformIssue:
    return ServiceTransformIssue(vdom=vdom, service=service, message=message, code=code)

@dataclass(slots=True)
class ServiceTransformResult:
    definitions: list[ServiceDefinition] = field(default_factory=list)

    groups: list[
        NormalizedServiceGroup
    ] = field(default_factory=list)

    issues: list[
        ServiceTransformIssue
    ] = field(default_factory=list)
