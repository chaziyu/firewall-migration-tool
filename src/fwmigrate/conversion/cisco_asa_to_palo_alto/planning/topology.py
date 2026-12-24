"""Cisco ASA Interfaces, VLANs, Zones, and Virtual Router Planning for PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_network
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from ..semantics.address_space import AddressSpace
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig


@dataclass(frozen=True, slots=True)
class PANInterfaceBinding:
    source_nameif: str
    source_hardware_name: str
    target_interface: str
    target_zone: str
    security_level: int | None
    management_only: bool
    is_shutdown: bool
    connected_network: AddressSpace | None
    item_id: str


@dataclass
class TopologyPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    bindings_by_nameif: dict[str, PANInterfaceBinding] = field(default_factory=dict)
    bindings_by_hw: dict[str, PANInterfaceBinding] = field(default_factory=dict)
    zone_security_collapse_blocked: set[str] = field(default_factory=set)


def plan_topology(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    options: ASAPAMigrationOptions,
) -> TopologyPlanResult:
    result = TopologyPlanResult()
    ctx = scoped.scope.selected_context
    iface_map = options.normalized_interface_mapping()
    zone_map = options.normalized_zone_mapping()

    def _lookup_iface(iface: Any) -> str | None:
        hw = getattr(iface, "name", "")
        nif = getattr(iface, "nameif", None)
        if hw in iface_map:
            return iface_map[hw]
        if nif and nif in iface_map:
            return iface_map[nif]
        parent = getattr(iface, "parent_interface", None)
        vid = getattr(iface, "vlan_id", None)
        if parent and vid is not None and parent in iface_map:
            return f"{iface_map[parent]}.{vid}"
        return None

    ordered = sorted(scoped.interfaces, key=lambda i: (bool(getattr(i, "parent_interface", None)), getattr(i, "name", "")))
    zone_members: dict[str, list[PANInterfaceBinding]] = {}

    for iface in ordered:
        hw = getattr(iface, "name", "")
        nameif = getattr(iface, "nameif", None)
        if getattr(iface, "interface_type", None) == "tunnel" or (not nameif and not getattr(iface, "ip", None) and not getattr(iface, "parent_interface", None)):
            continue

        iid = stable_id("pan_if", ctx, hw)
        t_if = _lookup_iface(iface)
        t_zone = zone_map.get(nameif or "") or zone_map.get(hw) or nameif
        is_sub = bool(getattr(iface, "parent_interface", None) and getattr(iface, "vlan_id", None) is not None)
        is_shut = bool(getattr(iface, "shutdown", False)) or (getattr(iface, "administrative_state", "") or "").lower() == "down"

        if not t_if or not t_zone:
            reason = f"ASA interface '{hw}' (nameif={nameif or 'none'}) lacks explicit target PAN-OS interface/zone mapping."
            it = PlannedItem(
                item_id=iid, family="interface", section="interface", source_references=(nameif or hw,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("MISSING_INTERFACE_MAPPING",), reasons=(reason,),
            )
            result.items.append(it)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-ifmap", ctx, hw),
                    code="MISSING_INTERFACE_MAPPING", severity="blocker", source_context=ctx,
                    source_reference=nameif or hw, affected_items=(iid,), reason=reason,
                    required_action="Provide interface_mapping and zone_mapping for this interface.",
                )
            )
            continue

        naming.allocate(source_context=ctx, source_kind="interface", raw_name=hw, object_type="interface", exact_target_name=t_if)
        paths: list[tuple[str, ...]] = []
        fields: dict[str, Any] = {}
        deps: list[str] = []
        conn_sp: AddressSpace | None = None

        if is_sub:
            parent_hw = getattr(iface, "parent_interface", "")
            parent_b = result.bindings_by_hw.get(parent_hw)
            parent_t = parent_b.target_interface if parent_b else iface_map.get(parent_hw)
            vid = int(getattr(iface, "vlan_id"))
            if not parent_t:
                continue
            if parent_b:
                deps.append(parent_b.item_id)
            prefix = ("network", "interface", "ethernet", parent_t, "layer3", "units", t_if)
            paths.append((*prefix, "tag", str(vid)))
            fields["tag"] = str(vid)
        else:
            prefix = ("network", "interface", "ethernet", t_if, "layer3")
            fields["type"] = "layer3"

        ip_s, mask_s = getattr(iface, "ip", None), getattr(iface, "mask", None)
        if ip_s and mask_s:
            try:
                net = ip_network(f"{ip_s}/{mask_s}", strict=False)
                cidr = f"{ip_s}/{net.prefixlen}"
                conn_sp = AddressSpace.from_cidr(str(net))
                paths.append((*prefix, "ip", cidr))
                fields["ip"] = cidr
            except ValueError:
                pass
        sub_shut_reason: str | None = None
        if is_shut:
            if not is_sub:
                paths.append(("network", "interface", "ethernet", t_if, "link-state", "down"))
                fields["link-state"] = "down"
            else:
                sub_shut_reason = (
                    f"ASA VLAN subinterface '{hw}' ({t_if}) is shutdown, and PAN-OS 11.1 layer3 subinterfaces "
                    "have no independent admin-down link-state."
                )
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-sub-shut", ctx, hw),
                        code="UNSUPPORTED_SOURCE_FEATURE",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=nameif or hw,
                        affected_items=(iid,),
                        reason=sub_shut_reason,
                        required_action="Remove or intentionally omit the disabled ASA subinterface on PAN-OS.",
                    )
                )
        if nameif:
            paths.append((*prefix, "comment", nameif))

        # Import into VSYS and Virtual Router
        paths.append(("import", "network", "interface", t_if))
        paths.append(("network", "virtual-router", options.virtual_router, "interface", t_if))

        if sub_shut_reason:
            it = PlannedItem(
                item_id=iid, family="interface", section="interface", source_references=(nameif or hw,),
                source_context=ctx, target_name=t_if, target_vsys=options.target_vsys,
                set_paths=(), canonical_fields=tuple(sorted(fields.items())),
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(deps),
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(sub_shut_reason,),
            )
        else:
            it = PlannedItem(
                item_id=iid, family="interface", section="interface", source_references=(nameif or hw,),
                source_context=ctx, target_name=t_if, target_vsys=options.target_vsys,
                set_paths=tuple(paths), canonical_fields=tuple(sorted(fields.items())),
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE if is_sub else TargetAction.CONFIGURE,
                validation_status=ValidationStatus.VERIFIED, dependencies=tuple(deps),
            )
        result.items.append(it)
        b = PANInterfaceBinding(
            source_nameif=nameif or hw, source_hardware_name=hw, target_interface=t_if, target_zone=t_zone,
            security_level=getattr(iface, "security_level", None),
            management_only=bool(getattr(iface, "management_only", False)),
            is_shutdown=is_shut, connected_network=conn_sp, item_id=iid,
        )
        if nameif:
            result.bindings_by_nameif[nameif] = b
        result.bindings_by_hw[hw] = b
        zone_members.setdefault(t_zone, []).append(b)

    # Create Zones & detect security-level collapse (PAN-OS default intrazone allow!)
    for zname, members in sorted(zone_members.items()):
        sec_levels = {m.security_level for m in members if m.security_level is not None}
        if len(members) > 1 and (len(sec_levels) > 1 or not scoped.same_security_inter) and not options.allow_same_zone_security_collapse:
            msg = (
                f"Multiple ASA interfaces ({', '.join(m.source_nameif for m in members)}) map to PAN-OS zone '{zname}'. "
                "PAN-OS defaults to allowing intrazone traffic, which can expand permissions beyond ASA security-levels."
            )
            result.zone_security_collapse_blocked.add(zname)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-intrazone", ctx, zname),
                    code="POLICY_MATCH_EXPANSION", severity="blocker", source_context=ctx,
                    source_reference=zname, reason=msg,
                    required_action="Map each ASA interface to a distinct PAN-OS zone or add explicit intrazone deny rules and set allow_same_zone_security_collapse=True.",
                )
            )
        ifaces_tuple = tuple(m.target_interface for m in members)
        z_alloc = naming.allocate(source_context=ctx, source_kind="zone", raw_name=zname, object_type="zone", exact_target_name=zname)
        zid = stable_id("pan_zone", ctx, zname)
        z_paths = tuple(("zone", z_alloc.target_name, "network", "layer3", iface) for iface in ifaces_tuple)
        result.items.append(
            PlannedItem(
                item_id=zid, family="zone", section="zone", source_references=tuple(m.source_nameif for m in members),
                source_context=ctx, target_name=z_alloc.target_name, target_vsys=options.target_vsys,
                set_paths=z_paths, canonical_fields=(("interfaces", ifaces_tuple),),
                planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.VERIFIED, dependencies=tuple(m.item_id for m in members),
            )
        )

    return result
