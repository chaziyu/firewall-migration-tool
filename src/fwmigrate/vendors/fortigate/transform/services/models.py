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

class _ServiceIssueCodeOwner:
    __slots__ = ("_code",)

    @property
    def code(self) -> str | None:
        return getattr(self, "_code", None)


@dataclass(frozen=True, slots=True)
class ServiceTransformIssue(_ServiceIssueCodeOwner):
    vdom: str
    service: str
    message: str


def make_service_issue(vdom: str, service: str, message: str, *, code: str | None = None) -> ServiceTransformIssue:
    issue = ServiceTransformIssue(vdom=vdom, service=service, message=message)
    if code is not None:
        object.__setattr__(issue, "_code", code)
    return issue

@dataclass(slots=True)
class ServiceTransformResult:
    services: list[
        NormalizedService
    ] = field(default_factory=list)

    groups: list[
        NormalizedServiceGroup
    ] = field(default_factory=list)

    issues: list[
        ServiceTransformIssue
    ] = field(default_factory=list)
