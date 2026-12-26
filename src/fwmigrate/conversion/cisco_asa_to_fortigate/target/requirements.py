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


def verify_target_requirements(
    options: ASAFGMigrationOptions,
    snapshot: Any | None,
    *,
    requires_central_nat: bool = True,
) -> TargetRequirementCheck:
    """Verify FortiOS 7.4.6 target preflight requirements without mutating target mode."""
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
                required_action="Target FortiOS 7.4.6 or verify capabilities before deployment.",
            )
        )

    if options.vdom_mode == "single" and options.target_vdom != "root":
        msg = "Single-VDOM FortiOS mode requires target_vdom='root'."
        blockers.append(msg)

    if snapshot is None:
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "snapshot-missing", options.target_vdom),
                code="TARGET_SNAPSHOT_REQUIRED",
                severity="blocker",
                source_context=options.source_context,
                source_reference="target_snapshot",
                reason="Target FortiGate snapshot is missing; target version, Central NAT mode, interfaces, and conflicts cannot be verified.",
                required_action="Supply a complete FortiOS 7.4.6 target configuration snapshot to unlock deployable CLI output.",
            )
        )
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
            status="UNVERIFIED_TARGET_REQUIREMENT",
            blockers=tuple(blockers),
            decisions=tuple(decisions),
        )

    version_ok = snapshot.version == "7.4.6"
    if not version_ok:
        msg = f"Target snapshot FortiOS version is '{snapshot.version or 'unknown'}', expected '7.4.6'."
        blockers.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "snapshot-version", snapshot.version),
                code="UNVERIFIED_TARGET_CAPABILITY",
                severity="blocker",
                source_context=options.source_context,
                source_reference="target_snapshot.version",
                reason=msg,
                required_action="Verify target device runs FortiOS 7.4.6.",
            )
        )

    if snapshot.validation_errors:
        msg = "Target FortiGate snapshot contains source validation errors."
        blockers.append(msg)

    expected_vdom_mode = "multi-vdom" if options.vdom_mode == "multi" else "no-vdom"
    vdom_mode_ok = snapshot.vdom_mode == expected_vdom_mode
    if not vdom_mode_ok:
        msg = f"Target VDOM mode '{snapshot.vdom_mode}' does not match requested '{expected_vdom_mode}'."
        blockers.append(msg)

    vdom_settings = snapshot.system_settings.get(options.target_vdom, {})
    opmode = vdom_settings.get("opmode")
    ngfw_mode = vdom_settings.get("ngfw-mode")
    central_nat = vdom_settings.get("central-nat")

    fw_mode_ok = opmode == "nat"
    if not fw_mode_ok:
        msg = f"Target VDOM '{options.target_vdom}' opmode is '{opmode or 'unknown'}'; NAT/Route mode ('nat') is required."
        blockers.append(msg)

    policy_mode_ok = ngfw_mode in {"profile-based", None} if opmode == "nat" else False
    if ngfw_mode not in {"profile-based", None}:
        msg = f"Target VDOM '{options.target_vdom}' ngfw-mode is '{ngfw_mode}'; profile-based mode is required."
        blockers.append(msg)

    central_nat_ok = (central_nat == "enable") if requires_central_nat else True
    if requires_central_nat and central_nat != "enable":
        msg = (
            f"Target VDOM '{options.target_vdom}' has central-nat='{central_nat or 'unknown'}'. "
            "Central NAT must be pre-enabled on target; migration never auto-toggles central-nat."
        )
        blockers.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "central-nat-req", options.target_vdom),
                code="CENTRAL_NAT_REQUIRED",
                severity="blocker",
                source_context=options.source_context,
                source_reference=f"vdom:{options.target_vdom}",
                reason=msg,
                required_action="Enable Central NAT on the target VDOM through an approved change before running migration.",
            )
        )

    status = "BLOCKED_TARGET_REQUIREMENT" if blockers else "VERIFIED"
    return TargetRequirementCheck(
        target_version=options.target_version,
        target_vdom=options.target_vdom,
        vdom_mode=options.vdom_mode,
        snapshot_present=True,
        version_verified=version_ok,
        firewall_mode_verified=fw_mode_ok,
        vdom_mode_verified=vdom_mode_ok,
        central_nat_verified=central_nat_ok,
        policy_mode_verified=policy_mode_ok,
        status=status,
        blockers=tuple(blockers),
        decisions=tuple(decisions),
    )
