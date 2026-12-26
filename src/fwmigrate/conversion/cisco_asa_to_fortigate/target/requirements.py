"""Target preflight requirements verification for FortiOS 7.4.6 (fail-closed)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..models import MigrationDecision, stable_id
from ..options import ASAFGMigrationOptions


@dataclass(frozen=True, slots=True)
class TargetRequirementCheck:
    target_version: str
    target_vdom: str
    vdom_mode: str
    snapshot_present: bool
    version_verified: bool
    firewall_mode_verified: bool
    vdom_mode_verified: bool
    central_nat_verified: bool
    policy_mode_verified: bool
    status: str  # "VERIFIED" | "UNVERIFIED_TARGET_REQUIREMENT" | "BLOCKED_TARGET_REQUIREMENT"
    blockers: tuple[str, ...] = ()
    decisions: tuple[MigrationDecision, ...] = ()

    @property
    def satisfied(self) -> bool:
        return self.status == "VERIFIED" and not self.blockers

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_version": self.target_version,
            "target_vdom": self.target_vdom,
            "vdom_mode": self.vdom_mode,
            "snapshot_present": self.snapshot_present,
            "version_verified": self.version_verified,
            "firewall_mode_verified": self.firewall_mode_verified,
            "vdom_mode_verified": self.vdom_mode_verified,
            "central_nat_verified": self.central_nat_verified,
            "policy_mode_verified": self.policy_mode_verified,
            "status": self.status,
            "blockers": list(self.blockers),
            "satisfied": self.satisfied,
        }


def verify_offline_constraints(
    options: ASAFGMigrationOptions,
    *,
    requires_central_nat: bool = True,
) -> TargetRequirementCheck:
    """Validate source-only FortiOS 7.4.6 target intent without claiming destination verification."""
    decisions: list[MigrationDecision] = []
    blockers: list[str] = []

    if options.target_version != "7.4.6":
        msg = f"Target version '{options.target_version}' is not supported; only FortiOS 7.4.6 is verified."
        blockers.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "version", options.target_version),
                code="UNVERIFIED_TARGET_CAPABILITY",
                severity="blocker",
                source_context=options.source_context,
                source_reference="target_version",
                reason=msg,
                required_action="Target FortiOS 7.4.6 or verify capabilities before applying offline export.",
            )
        )

    if options.vdom_mode == "single" and options.target_vdom != "root":
        msg = "Single-VDOM FortiOS mode requires target_vdom='root'."
        blockers.append(msg)

    if requires_central_nat and not options.central_nat_mode:
        msg = "ASA NAT rules require Central NAT mode (central_nat_mode=True) for offline FortiOS export."
        blockers.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "central-nat-req", options.target_vdom),
                code="CENTRAL_NAT_REQUIRED",
                severity="blocker",
                source_context=options.source_context,
                source_reference=f"vdom:{options.target_vdom}",
                reason=msg,
                required_action="Enable Central NAT mode on the target VDOM before applying exported NAT rules.",
            )
        )

    status = "BLOCKED_TARGET_REQUIREMENT" if blockers else "UNVERIFIED_OFFLINE"
    return TargetRequirementCheck(
        target_version=options.target_version,
        target_vdom=options.target_vdom,
        vdom_mode=options.vdom_mode,
        snapshot_present=False,
        version_verified=False,
        firewall_mode_verified=False,
        vdom_mode_verified=False,
        central_nat_verified=False,
        policy_mode_verified=False,
        status=status,
        blockers=tuple(blockers),
        decisions=tuple(decisions),
    )
