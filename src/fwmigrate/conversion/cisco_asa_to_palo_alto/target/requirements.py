"""PAN-OS 11.1 target preflight verification (standalone VSYS; Panorama blocked)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..models import MigrationDecision, stable_id
from ..options import ASAPAMigrationOptions


@dataclass(frozen=True, slots=True)
class TargetRequirementCheck:
    target_version: str
    target_vsys: str
    virtual_router: str
    management_mode: str
    snapshot_present: bool
    version_verified: bool
    standalone_verified: bool
    vsys_verified: bool
    status: str  # "VERIFIED" | "UNVERIFIED_TARGET_REQUIREMENT" | "BLOCKED_TARGET_REQUIREMENT"
    blockers: tuple[str, ...] = ()
    decisions: tuple[MigrationDecision, ...] = ()

    @property
    def satisfied(self) -> bool:
        return self.status == "VERIFIED" and not self.blockers

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_version": self.target_version,
            "target_vsys": self.target_vsys,
            "virtual_router": self.virtual_router,
            "management_mode": self.management_mode,
            "snapshot_present": self.snapshot_present,
            "version_verified": self.version_verified,
            "standalone_verified": self.standalone_verified,
            "vsys_verified": self.vsys_verified,
            "status": self.status,
            "blockers": list(self.blockers),
            "satisfied": self.satisfied,
        }


def verify_offline_constraints(
    options: ASAPAMigrationOptions,
) -> TargetRequirementCheck:
    """Validate source-only PAN-OS 11.1 target intent without claiming destination verification."""
    decisions: list[MigrationDecision] = []
    blockers: list[str] = []

    if options.management_mode != "standalone":
        msg = "Panorama Device Group / Template managed configuration is not supported; standalone VSYS only."
        blockers.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "panorama-blocked", options.management_mode),
                code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker",
                source_context=options.source_context,
                source_reference="management_mode",
                reason=msg,
                required_action="Target standalone PAN-OS 11.1 VSYS.",
            )
        )

    if options.target_version != "11.1":
        msg = f"Target version '{options.target_version}' is unverified; only PAN-OS 11.1 is supported."
        blockers.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-ver", options.target_version),
                code="UNVERIFIED_TARGET_CAPABILITY",
                severity="blocker",
                source_context=options.source_context,
                source_reference="target_version",
                reason=msg,
                required_action="Target PAN-OS 11.1.",
            )
        )

    status = "BLOCKED_TARGET_REQUIREMENT" if blockers else "UNVERIFIED_OFFLINE"
    return TargetRequirementCheck(
        target_version=options.target_version,
        target_vsys=options.target_vsys,
        virtual_router=options.virtual_router,
        management_mode=options.management_mode,
        snapshot_present=False,
        version_verified=False,
        standalone_verified=False,
        vsys_verified=False,
        status=status,
        blockers=tuple(blockers),
        decisions=tuple(decisions),
    )
