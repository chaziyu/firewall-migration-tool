"""Cisco ASA Interface & VLAN Subinterface Topology Planning for FortiOS 7.4.6."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_network
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..semantics.address_space import AddressSpace
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig


@dataclass(frozen=True, slots=True)
class InterfaceBinding:
    source_nameif: str
    source_hardware_name: str
    target_interface: str
    target_policy_interface: str
    target_scope: str
    target_routing_domain: str
    security_level: int | None
    management_only: bool
    is_shutdown: bool
    connected_network: AddressSpace | None
    item_id: str


@dataclass
class TopologyPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    bindings_by_nameif: dict[str, InterfaceBinding] = field(default_factory=dict)
    bindings_by_hw: dict[str, InterfaceBinding] = field(default_factory=dict)
    zones: list[PlannedItem] = field(default_factory=list)


def plan_topology(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    options: ASAFGMigrationOptions,
) -> TopologyPlanResult:
    """Plan physical interfaces, VLAN subinterfaces, and optional zones from ASA topology."""
    result = TopologyPlanResult()
    ctx = scoped.scope.selected_context
    iface_map = options.normalized_interface_mapping()
    zone_map = options.normalized_zone_mapping()

    # Build lookup allowing mapping by hardware name or nameif
    def _lookup_target_iface(iface: Any) -> str | None:
        hw = getattr(iface, "name", "")
        nif = getattr(iface, "nameif", None)
        if hw in iface_map:
            return iface_map[hw]
        if nif and nif in iface_map:
            return iface_map[nif]
        # Subinterface auto-derivation if parent is mapped and vlan_id is known
        parent = getattr(iface, "parent_interface", None)
        vlan_id = getattr(iface, "vlan_id", None)
        if parent and vlan_id is not None and parent in iface_map:
            return f"{iface_map[parent]}.{vlan_id}"
        return None

    # First physical/parent interfaces, then subinterfaces so parents exist
    ordered_ifaces = sorted(
        scoped.interfaces,
        key=lambda i: (bool(getattr(i, "parent_interface", None)), getattr(i, "name", "")),
    )

    vlan_seen: dict[tuple[str, int], str] = {}

    for iface in ordered_ifaces:
        hw_name = getattr(iface, "name", "")
        nameif = getattr(iface, "nameif", None)
        if getattr(iface, "interface_type", None) == "tunnel":
            # Tunnel interfaces are handled in VPN planning
            continue
        if not nameif and not getattr(iface, "ip", None) and not getattr(iface, "parent_interface", None):
            # Unconfigured spare physical port on ASA
            continue

        item_id = stable_id("iface", ctx, hw_name)
        target_if = _lookup_target_iface(iface)
        is_sub = bool(getattr(iface, "parent_interface", None) and getattr(iface, "vlan_id", None) is not None)
        is_shutdown = bool(getattr(iface, "shutdown", False)) or (getattr(iface, "administrative_state", "") or "").lower() == "down"

        if not target_if:
            reason = f"ASA interface '{hw_name}' (nameif={nameif or 'none'}) lacks an explicit target FortiGate interface mapping."
            item = PlannedItem(
                item_id=item_id,
                family="interface",
                section="system interface",
                source_references=(nameif or hw_name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("MISSING_INTERFACE_MAPPING",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "ifmap", ctx, hw_name),
                    code="MISSING_INTERFACE_MAPPING",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=nameif or hw_name,
                    affected_items=(item_id,),
                    reason=reason,
                    required_action=f"Add interface_mapping entry for '{hw_name}' or '{nameif}'.",
                )
            )
            continue

        # Validate naming capability (15 chars max for FortiOS interface)
        alloc = naming.allocate(
            source_context=ctx,
            source_kind="interface",
            raw_name=hw_name,
            object_type="interface",
            exact_target_name=target_if,
        )
        if alloc.target_name != target_if or alloc.was_sanitized:
            reason = f"Target interface name '{target_if}' exceeds FortiOS 7.4.6 15-character limit or uses invalid characters."
            item = PlannedItem(
                item_id=item_id,
                family="interface",
                section="system interface",
                source_references=(nameif or hw_name,),
                source_context=ctx,
                target_name=target_if,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNVERIFIED_TARGET_CAPABILITY",),
                reasons=(reason,),
            )
            result.items.append(item)
            continue

        settings: list[tuple[str, tuple[str, ...]]] = [("vdom", (options.target_vdom,))]
        deps: list[str] = []
        parent_target: str | None = None

        if is_sub:
            parent_hw = getattr(iface, "parent_interface", "")
            parent_binding = result.bindings_by_hw.get(parent_hw)
            parent_target = parent_binding.target_interface if parent_binding else iface_map.get(parent_hw)
            vlan_id = int(getattr(iface, "vlan_id"))
            if not parent_target:
                reason = f"VLAN subinterface '{hw_name}' parent '{parent_hw}' has no mapped target physical interface."
                item = PlannedItem(
                    item_id=item_id,
                    family="interface",
                    section="system interface",
                    source_references=(nameif or hw_name,),
                    source_context=ctx,
                    target_name=target_if,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("MISSING_INTERFACE_MAPPING",),
                    reasons=(reason,),
                )
                result.items.append(item)
                continue
            vlan_key = (parent_target, vlan_id)
            if vlan_key in vlan_seen:
                reason = f"Duplicate VLAN ID {vlan_id} on target parent '{parent_target}' ({vlan_seen[vlan_key]} vs {hw_name})."
                item = PlannedItem(
                    item_id=item_id,
                    family="interface",
                    section="system interface",
                    source_references=(nameif or hw_name,),
                    source_context=ctx,
                    target_name=target_if,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.UNSUPPORTED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.CONFLICT,
                    decision_codes=("TARGET_INTERFACE_CONFLICT",),
                    reasons=(reason,),
                )
                result.items.append(item)
                continue
            vlan_seen[vlan_key] = hw_name
            if parent_binding:
                deps.append(parent_binding.item_id)
            settings.extend((("type", ("vlan",)), ("interface", (parent_target,)), ("vlanid", (str(vlan_id),))))
        else:
            settings.append(("type", ("physical",)))

        connected_space: AddressSpace | None = None
        ip_str = getattr(iface, "ip", None)
        mask_str = getattr(iface, "mask", None)
        if ip_str and mask_str:
            try:
                net = ip_network(f"{ip_str}/{mask_str}", strict=False)
                connected_space = AddressSpace.from_cidr(str(net))
                settings.append(("ip", (ip_str, mask_str)))
            except ValueError:
                pass

        if nameif:
            settings.append(("alias", (nameif,)))
        if getattr(iface, "description", None):
            settings.append(("description", (str(iface.description)[:255],)))
        # Preserve shutdown state faithfully; never auto-enable shutdown interfaces
        if is_shutdown:
            settings.append(("status", ("down",)))

        # Never auto-convert ASA management access to allowaccess unless explicitly authorized
        if target_if in options.allow_management_allowaccess:
            settings.append(("allowaccess", tuple(options.allow_management_allowaccess[target_if])))

        zone_name = zone_map.get(nameif or "") or zone_map.get(hw_name)
        policy_iface = zone_name or target_if

        item = PlannedItem(
            item_id=item_id,
            family="interface",
            section="system interface",
            source_references=(nameif or hw_name,),
            source_context=ctx,
            target_name=target_if,
            target_vdom=options.target_vdom,
            settings=tuple(settings),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE if is_sub else TargetAction.CONFIGURE,
            validation_status=ValidationStatus.VERIFIED,
            dependencies=tuple(deps),
            metadata=(("source_hw", hw_name), ("nameif", nameif or ""), ("security_level", getattr(iface, "security_level", None))),
        )
        result.items.append(item)

        binding = InterfaceBinding(
            source_nameif=nameif or hw_name,
            source_hardware_name=hw_name,
            target_interface=target_if,
            target_policy_interface=policy_iface,
            target_scope=options.target_vdom,
            target_routing_domain=getattr(iface, "vrf", None) or "0",
            security_level=getattr(iface, "security_level", None),
            management_only=bool(getattr(iface, "management_only", False)),
            is_shutdown=is_shutdown,
            connected_network=connected_space,
            item_id=item_id,
        )
        if nameif:
            result.bindings_by_nameif[nameif] = binding
        result.bindings_by_hw[hw_name] = binding

    # Optional explicit Zone planning
    zone_members: dict[str, list[InterfaceBinding]] = {}
    for b in result.bindings_by_nameif.values():
        if b.target_policy_interface != b.target_interface:
            zone_members.setdefault(b.target_policy_interface, []).append(b)
    for zname, members in sorted(zone_members.items()):
        z_item = PlannedItem(
            item_id=stable_id("zone", ctx, zname),
            family="zone",
            section="system zone",
            source_references=tuple(m.source_nameif for m in members),
            source_context=ctx,
            target_name=zname,
            target_vdom=options.target_vdom,
            settings=(("interface", tuple(m.target_interface for m in members)),),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.VERIFIED,
            dependencies=tuple(m.item_id for m in members),
        )
        result.items.append(z_item)
        result.zones.append(z_item)

    return result
