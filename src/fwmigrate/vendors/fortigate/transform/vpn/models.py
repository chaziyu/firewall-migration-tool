from __future__ import annotations

from dataclasses import dataclass, field

@dataclass(frozen=True, slots=True)
class NormalizedVPNPhase2:
    name: str
    vdom: str

    phase1name: str | None

    proposal: tuple[str, ...]
    pfs: str | None
    dhgrp: tuple[int, ...] | None

    keylifeseconds: int | None
    keylifekbs: int | None

    source_range: str | None
    destination_range: str | None
    source_range6: str | None
    destination_range6: str | None
    vpn_type: str = "route-based"
    # Preserve the old scalar contract for single ranges. A set of disjoint
    # ranges is never collapsed into a synthetic supernet.
    source_ranges: tuple[str, ...] = ()
    destination_ranges: tuple[str, ...] = ()
    source_ranges6: tuple[str, ...] = ()
    destination_ranges6: tuple[str, ...] = ()

class _VPNIssueCodeOwner:
    __slots__ = ("_code",)

    @property
    def code(self) -> str | None:
        return getattr(self, "_code", None)


@dataclass(frozen=True, slots=True)
class VPNSelectorIssue(_VPNIssueCodeOwner):
    vdom: str
    phase2: str
    selector: str
    message: str
    vpn_type: str = "route-based"


def make_vpn_selector_issue(
    vdom: str, phase2: str, selector: str, message: str, vpn_type: str = "route-based", *, code: str | None = None,
) -> VPNSelectorIssue:
    issue = VPNSelectorIssue(vdom=vdom, phase2=phase2, selector=selector, message=message, vpn_type=vpn_type)
    if code is not None:
        object.__setattr__(issue, "_code", code)
    return issue

@dataclass(slots=True)
class VPNTransformResult:
    phase2: list[
        NormalizedVPNPhase2
    ] = field(default_factory=list)

    issues: list[
        VPNSelectorIssue
    ] = field(default_factory=list)
