"""Effective, scoped FortiGate to PAN-OS mappings."""

from dataclasses import dataclass, replace
from enum import Enum
import json
import re
from typing import Any

from .options import InterfaceMapping, PANMigrationOptions, VDOMMapping, ZoneMapping
from .target.name_validation import zone_name_issue
from .target.profile import MODEL_PORTS


class PANDecisionMode(str, Enum):
    RESOLVED = "RESOLVED"
    REQUIRED = "REQUIRED"
    UNSUPPORTED = "UNSUPPORTED"


def make_decision_key(source_vdom: str, source_kind: str, source_name: str, target_field: str) -> str:
    return json.dumps([source_vdom, source_kind, source_name, target_field], ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class PANMigrationDecision:
    source_vdom: str
    source_kind: str
    source_name: str
    target_field: str
    value: Any = None
    mode: PANDecisionMode = PANDecisionMode.REQUIRED
    reason: str = ""
    affected_count: int = 0
    affected_by: dict[str, int] | None = None
    evidence_source: str | None = None
    evidence_type: str | None = None
    evidence_value: Any = None
    target_object: str | None = None

    def __post_init__(self) -> None:
        if not all(isinstance(value, str) and value for value in (self.source_vdom, self.source_kind, self.source_name, self.target_field)):
            raise ValueError("decision identity fields must be non-empty strings")
        allowed = {"vdom": {"vsys", "virtual_router"}, "interface": {"target_interface", "target_zone"}, "zone": {"target_zone"}}
        if self.source_kind not in allowed or self.target_field not in allowed[self.source_kind]:
            raise ValueError("decision source kind and target field are incompatible")
        if self.value is not None and not isinstance(self.value, str):
            raise ValueError("value must be a string or null")
        if not isinstance(self.mode, PANDecisionMode):
            raise ValueError("decision mode is invalid")
        if not isinstance(self.affected_count, int) or self.affected_count < 0:
            raise ValueError("affected_count must be a non-negative integer")
        if self.affected_by is not None and any(
            not isinstance(category, str) or not isinstance(count, int) or count < 0
            for category, count in self.affected_by.items()
        ):
            raise ValueError("affected_by must contain non-negative integer counts")
        if self.evidence_source is not None and self.evidence_source not in {"SOURCE", "TARGET", "ENGINEER", "DERIVED"}:
            raise ValueError("evidence_source must be SOURCE, TARGET, ENGINEER, DERIVED, or null")
        if self.evidence_type is not None and not isinstance(self.evidence_type, str):
            raise ValueError("evidence_type must be a string or null")
        if self.target_object is not None and not isinstance(self.target_object, str):
            raise ValueError("target_object must be a string or null")

    @property
    def key(self) -> str:
        return make_decision_key(self.source_vdom, self.source_kind, self.source_name, self.target_field)


@dataclass(frozen=True, slots=True)
class PANMigrationDecisionSet:
    decisions: tuple[PANMigrationDecision, ...] = ()

    def __post_init__(self) -> None:
        if len({decision.key for decision in self.decisions}) != len(self.decisions):
            raise ValueError("decision keys must be unique")

    def to_options(self) -> PANMigrationOptions:
        vdoms: dict[str, dict[str, str]] = {}
        interfaces: dict[str, dict[str, dict[str, str]]] = {}
        zones: dict[str, dict[str, dict[str, str]]] = {}
        for decision in self.decisions:
            if decision.mode == PANDecisionMode.UNSUPPORTED or not decision.value:
                continue
            if decision.source_kind == "vdom":
                vdoms.setdefault(decision.source_vdom, {})[decision.target_field] = decision.value
            elif decision.source_kind == "zone":
                zones.setdefault(decision.source_vdom, {}).setdefault(decision.source_name, {})[decision.target_field] = decision.value
            else:
                interfaces.setdefault(decision.source_vdom, {}).setdefault(decision.source_name, {})[decision.target_field] = decision.value
        return PANMigrationOptions(
            vdoms={name: VDOMMapping(**values) for name, values in vdoms.items()},
            interfaces={vdom: {name: InterfaceMapping(**values) for name, values in items.items()} for vdom, items in interfaces.items()},
            zones={vdom: {name: ZoneMapping(**values) for name, values in items.items()} for vdom, items in zones.items()},
        )


def build_decision_set(config, derived, requirements, *, mappings=None) -> PANMigrationDecisionSet:
    """Resolve scoped suggestions and explicit overrides through one decision path."""
    from .requirements import build_mapping_requirements

    requirements = requirements or build_mapping_requirements(config, derived)
    mappings = mappings or {}
    memberships_by_interface: dict[tuple[str, str], set[str]] = {}
    source_interfaces = {}
    if requirements.get("interfaces"):
        source_interfaces = {(item.vdom or "root", item.name): item
                             for item in getattr(config, "interfaces", ()) if item.name}
        for zone in getattr(config, "zones", ()):
            if zone.name:
                for member in zone.members or ():
                    memberships_by_interface.setdefault((zone.vdom or "root", member), set()).add(zone.name)
    decisions = []

    def add(vdom, kind, name, field, *, suggestion=None, mode=PANDecisionMode.REQUIRED, reason="", impact=None,
            evidence_source=None, evidence_type=None, evidence_value=None, target_object=None):
        decision = PANMigrationDecision(
            source_vdom=vdom, source_kind=kind, source_name=name, target_field=field,
            value=suggestion,
            mode=mode, reason=reason, affected_count=(impact or {}).get("affected_count", 0),
            affected_by=(impact or {}).get("affected_by", {}),
            evidence_source=evidence_source, evidence_type=evidence_type,
            evidence_value=evidence_value, target_object=target_object,
        )
        if decision.key in mappings:
            raw = mappings[decision.key]
            if raw is None or (isinstance(raw, str) and not raw.strip()):
                decision = replace(decision, value=None)
            else:
                value = raw.strip() if isinstance(raw, str) else str(raw)
                decision = replace(
                    decision, value=value, mode=PANDecisionMode.RESOLVED,
                    evidence_source="ENGINEER", evidence_type="EXPLICIT_MAPPING",
                    evidence_value=value, target_object=value,
                )
        decisions.append(decision)

    vdom_requirements = requirements.get("vdoms", ())
    for item in vdom_requirements:
        vdom = item["source_vdom"]
        for field in item.get("requires", ()):
            suggestion = {"vsys": "vsys1", "virtual_router": "default"}.get(field) if len(vdom_requirements) == 1 else None
            add(vdom, "vdom", vdom, field, suggestion=suggestion,
                mode=PANDecisionMode.RESOLVED if suggestion else PANDecisionMode.REQUIRED,
                reason="Assumed target default; verify on the destination" if suggestion else "explicit target mapping required")
    for item in requirements.get("interfaces", ()):
        vdom, name, kind = item["source_vdom"], item["source_name"], item["kind"]
        fields = item.get("requires", ())
        for field in fields:
            suggestion, mode = None, PANDecisionMode.REQUIRED
            reason = "explicit target mapping required"
            evidence_source = evidence_type = evidence_value = None
            if field == "target_zone" and kind == "zone":
                suggestion, mode = name, PANDecisionMode.RESOLVED
                reason = "same-name FortiGate zone suggestion"
                evidence_source, evidence_type, evidence_value = "SOURCE", "SOURCE_ZONE_NAME", name
            elif field == "target_zone" and kind == "interface":
                memberships = sorted(memberships_by_interface.get((vdom, name), ()))
                if len(memberships) == 1:
                    suggestion, mode = memberships[0], PANDecisionMode.RESOLVED
                    reason = "interface belongs to one explicit FortiGate zone"
                    evidence_source, evidence_type, evidence_value = "SOURCE", "SOURCE_ZONE_MEMBERSHIP", memberships[0]
            elif field == "target_interface" and kind == "interface":
                source = source_interfaces.get((vdom, name))
                port = re.fullmatch(r"port([1-9][0-9]*)", name or "")
                if (source is not None and port and (source.type or "").casefold() in {"physical", "ethernet"}
                        and not source.interface and source.vlanid is None):
                    suggestion, mode = f"ethernet1/{port[1]}", PANDecisionMode.RESOLVED
                    reason = "Assumed same-number physical port; verify target hardware and cabling"
            impact = item
            add(vdom, kind, name, field, suggestion=suggestion, mode=mode, reason=reason, impact=impact,
                evidence_source=evidence_source, evidence_type=evidence_type, evidence_value=evidence_value)
    # Resolve dependent values only after all explicit overrides and basic
    # physical mappings are known. Never infer a target parent from its name.
    by_key = {d.key: d for d in decisions}
    reserved_interfaces = {d.value for d in decisions if d.target_field == "target_interface" and d.value}
    # Reserve whole physical ports, including explicit subinterface parents.
    # Hardware is unknown by default: a bounded candidate namespace is an
    # assumption, not proof of installed ports or cabling.
    settings = mappings.get("conversion_settings", {})
    model = settings.get("target_model") if isinstance(settings, dict) else None
    pool = MODEL_PORTS.get(model, ()) if isinstance(model, str) and model else tuple(
        f"ethernet1/{number}" for number in range(1, 25))
    reserved_ports = {target.split(".", 1)[0] for target in reserved_interfaces}
    free_ports = iter(port for port in pool if port not in reserved_ports)
    for d in sorted(decisions, key=lambda item: item.key):
        if d.target_field != "target_interface" or d.value or d.key in mappings:
            continue
        source = source_interfaces.get((d.source_vdom, d.source_name))
        if (source is None or (source.type or "").casefold() not in {"physical", "ethernet"}
                or source.interface or source.vlanid is not None or source.members
                or (source.fortilink or "").casefold() == "enable"):
            continue
        target = next(free_ports, None)
        if target is None:
            break
        by_key[d.key] = replace(d, value=target, mode=PANDecisionMode.RESOLVED,
            reason="Provisional unused physical port; verify hardware, cabling and existing target allocation",
            evidence_source="TARGET", evidence_type="PROVISIONAL_PORT_ALLOCATION", evidence_value=target)
        reserved_interfaces.add(target)

    # Allocate only VPN tunnel requirements that passed source preflight.
    vpn_keys = {(item["source_vdom"], item["source_name"]) for item in requirements.get("interfaces", ())
                if "vpn_tunnel" in item.get("reasons", ())}
    free_tunnels = iter(f"tunnel.{number}" for number in range(1, 10000)
                        if f"tunnel.{number}" not in reserved_interfaces)
    for d in sorted(decisions, key=lambda item: item.key):
        if (d.target_field == "target_interface" and not by_key[d.key].value and d.key not in mappings
                and (d.source_vdom, d.source_name) in vpn_keys):
            target = next(free_tunnels, None)
            if target is None:
                break
            by_key[d.key] = replace(d, value=target, mode=PANDecisionMode.RESOLVED,
                reason="Provisional unique tunnel unit; verify destination allocation before enabling",
                evidence_source="TARGET", evidence_type="PROVISIONAL_TUNNEL_ALLOCATION", evidence_value=target)
            reserved_interfaces.add(target)

    vlan_proposals = {}
    for d in decisions:
        if d.target_field != "target_interface" or d.value or d.key in mappings:
            continue
        source = source_interfaces.get((d.source_vdom, d.source_name))
        if source is None or not source.interface or not isinstance(source.vlanid, int) or not 1 <= source.vlanid <= 4094:
            continue
        parent = by_key.get(make_decision_key(d.source_vdom, "interface", source.interface, "target_interface"))
        if parent is None or not parent.value or not re.fullmatch(r"(?:ethernet[0-9]+/[0-9]+|ae[0-9]+)", parent.value):
            continue
        target = f"{parent.value}.{source.vlanid}"
        vlan_proposals.setdefault(target, []).append(d)
    for target, owners in vlan_proposals.items():
        if len(owners) != 1 or target in reserved_interfaces:
            continue
        d = owners[0]
        by_key[d.key] = replace(d, value=target, mode=PANDecisionMode.RESOLVED,
            reason="Derived from mapped parent and explicit VLAN tag; verify destination allocation",
            evidence_source="DERIVED", evidence_type="SOURCE_VLAN_PARENT", evidence_value=target)
        reserved_interfaces.add(target)

    # Preserve explicit source-zone ownership, including a user-renamed zone.
    # A separate zone per standalone interface avoids merging security domains.
    occupied = {(d.source_vdom, d.value) for d in by_key.values()
                if d.target_field == "target_zone" and d.value}
    occupied.update((z.vdom or "root", z.name) for z in getattr(config, "zones", ()))
    standalone = {}
    for d in decisions:
        if d.source_kind != "interface" or d.target_field != "target_zone" or d.key in mappings:
            continue
        scope = (d.source_vdom, d.source_name)
        memberships = memberships_by_interface.get(scope, set())
        if len(memberships) == 1:
            source_zone = next(iter(memberships))
            zone = by_key.get(make_decision_key(d.source_vdom, "zone", source_zone, "target_zone"))
            if zone is not None:
                by_key[d.key] = replace(d, value=zone.value,
                    mode=PANDecisionMode.RESOLVED if zone.value else PANDecisionMode.REQUIRED,
                    reason="Inherited effective mapping of the explicit source zone",
                    evidence_source="DERIVED", evidence_type="SOURCE_ZONE_MEMBERSHIP", evidence_value=source_zone)
            continue
        if memberships or d.value or scope not in source_interfaces:
            continue
        target_if = by_key.get(make_decision_key(d.source_vdom, "interface", d.source_name, "target_interface"))
        if target_if is None or not target_if.value:
            continue
        name = d.source_name
        if name.casefold() == "any" or zone_name_issue(name) or (d.source_vdom, name) in occupied:
            continue
        standalone.setdefault((d.source_vdom, name), []).append(d)
    for (_, name), owners in standalone.items():
        if len(owners) != 1:
            continue
        d = owners[0]
        by_key[d.key] = replace(d, value=name, mode=PANDecisionMode.RESOLVED,
            reason="Dedicated target zone for one source interface; no source zones are merged",
            evidence_source="DERIVED", evidence_type="SOURCE_INTERFACE_IDENTITY", evidence_value=name)

    return PANMigrationDecisionSet(tuple(sorted(by_key.values(), key=lambda item: item.key)))
