"""Pair-specific engineer review state for FortiGate to PAN-OS mappings."""

from dataclasses import asdict, dataclass, replace
from enum import Enum
import json
import re
from typing import Any

from .options import InterfaceMapping, PANMigrationOptions, VDOMMapping, ZoneMapping


class PANDecisionMode(str, Enum):
    AUTO = "AUTO"
    SUGGESTED = "SUGGESTED"
    REQUIRED = "REQUIRED"
    UNSUPPORTED = "UNSUPPORTED"


class PANDecisionReviewState(str, Enum):
    PENDING = "PENDING"
    CONFIRMED = "CONFIRMED"


def make_decision_key(source_vdom: str, source_kind: str, source_name: str, target_field: str) -> str:
    return json.dumps([source_vdom, source_kind, source_name, target_field], ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class PANMigrationDecision:
    source_vdom: str
    source_kind: str
    source_name: str
    target_field: str
    suggested_value: Any = None
    value: Any = None
    mode: PANDecisionMode = PANDecisionMode.REQUIRED
    review_state: PANDecisionReviewState = PANDecisionReviewState.PENDING
    reason: str = ""
    affected_count: int = 0
    affected_by: dict[str, int] | None = None
    evidence_source: str | None = None
    evidence_type: str | None = None
    evidence_value: Any = None
    target_object: str | None = None
    evidence_target_digest: str | None = None
    evidence_target_device: str | None = None
    approved_operation: str | None = None
    approval_context: dict | None = None

    def __post_init__(self) -> None:
        if self.approved_operation not in {None, "CREATE", "REUSE", "CONFIGURE"}:
            raise ValueError("invalid approved operation")
        if self.approval_context is not None and not isinstance(self.approval_context, dict):
            raise ValueError("approval_context must be an object or null")
        if not all(isinstance(value, str) and value for value in (self.source_vdom, self.source_kind, self.source_name, self.target_field)):
            raise ValueError("decision identity fields must be non-empty strings")
        allowed = {"vdom": {"vsys", "virtual_router"}, "interface": {"target_interface", "target_zone"}, "zone": {"target_zone"}}
        if self.source_kind not in allowed or self.target_field not in allowed[self.source_kind]:
            raise ValueError("decision source kind and target field are incompatible")
        if self.suggested_value is not None and not isinstance(self.suggested_value, str):
            raise ValueError("suggested_value must be a string or null")
        if self.value is not None and not isinstance(self.value, str):
            raise ValueError("value must be a string or null")
        if not isinstance(self.mode, PANDecisionMode) or not isinstance(self.review_state, PANDecisionReviewState):
            raise ValueError("decision mode or review state is invalid")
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
        if (self.evidence_target_digest is None) != (self.evidence_target_device is None):
            raise ValueError("target evidence digest and device must be set together")
        if self.evidence_target_digest is not None and (
            not isinstance(self.evidence_target_digest, str) or not self.evidence_target_digest
        ):
            raise ValueError("evidence_target_digest must be a non-empty string or null")
        if self.evidence_target_device is not None and (
            not isinstance(self.evidence_target_device, str) or not self.evidence_target_device
        ):
            raise ValueError("evidence_target_device must be a non-empty string or null")

    @property
    def key(self) -> str:
        return make_decision_key(self.source_vdom, self.source_kind, self.source_name, self.target_field)

    def confirm(self, value: Any = None) -> "PANMigrationDecision":
        return replace(self, value=self.value if value is None else value, review_state=PANDecisionReviewState.CONFIRMED)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["mode"] = self.mode.value
        result["review_state"] = self.review_state.value
        result["key"] = self.key
        result["affected_by"] = dict(self.affected_by or {})
        return result

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "PANMigrationDecision":
        if not isinstance(value, dict):
            raise ValueError("each decision must be an object")
        data = {key: item for key, item in value.items() if key != "key"}
        data["mode"] = PANDecisionMode(data.get("mode", PANDecisionMode.REQUIRED))
        data["review_state"] = PANDecisionReviewState(data.get("review_state", PANDecisionReviewState.PENDING))
        data["affected_by"] = dict(data.get("affected_by") or {})
        decision = cls(**data)
        if value.get("key", decision.key) != decision.key:
            raise ValueError("decision key does not match its identity")
        return decision


@dataclass(frozen=True, slots=True)
class PANMigrationDecisionSet:
    decisions: tuple[PANMigrationDecision, ...] = ()

    def __post_init__(self) -> None:
        if len({decision.key for decision in self.decisions}) != len(self.decisions):
            raise ValueError("decision keys must be unique")

    def to_dict(self) -> dict[str, Any]:
        return {"decisions": [decision.to_dict() for decision in self.decisions]}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "PANMigrationDecisionSet":
        if not isinstance(value, dict) or not isinstance(value.get("decisions", ()), list):
            raise ValueError("decisions must be an array")
        return cls(tuple(PANMigrationDecision.from_dict(item) for item in value.get("decisions", ())))

    def to_options(self) -> PANMigrationOptions:
        vdoms: dict[str, dict[str, str]] = {}
        interfaces: dict[str, dict[str, dict[str, str]]] = {}
        zones: dict[str, dict[str, dict[str, str]]] = {}
        for decision in self.decisions:
            usable = decision.mode == PANDecisionMode.AUTO or decision.review_state == PANDecisionReviewState.CONFIRMED
            if not usable or decision.mode == PANDecisionMode.UNSUPPORTED or not decision.value:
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


def build_decision_set(config, derived, requirements, previous=None, *, mappings=None) -> PANMigrationDecisionSet:
    """Resolve scoped suggestions and explicit overrides through one decision path."""
    from .requirements import build_mapping_requirements

    requirements = requirements or build_mapping_requirements(config, derived)
    previous_by_key = {item.key: item for item in getattr(previous, "decisions", ())}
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
            suggested_value=suggestion, value=suggestion if mode == PANDecisionMode.AUTO else None,
            mode=mode, reason=reason, affected_count=(impact or {}).get("affected_count", 0),
            affected_by=(impact or {}).get("affected_by", {}),
            evidence_source=evidence_source, evidence_type=evidence_type,
            evidence_value=evidence_value, target_object=target_object,
        )
        old = previous_by_key.get(decision.key)
        if old and old.review_state == PANDecisionReviewState.CONFIRMED:
            # Preserve only the explicit confirmation and its provenance. Fresh
            # requirements remain authoritative for suggestion/mode/reason/impact.
            decision = replace(
                decision,
                value=old.value,
                review_state=old.review_state,
                evidence_source=old.evidence_source,
                evidence_type=old.evidence_type,
                evidence_value=old.evidence_value,
                target_object=old.target_object,
                evidence_target_digest=old.evidence_target_digest,
                evidence_target_device=old.evidence_target_device,
                approved_operation=old.approved_operation,
                approval_context=old.approval_context,
            )
        if decision.key in mappings:
            raw = mappings[decision.key]
            if raw is None or (isinstance(raw, str) and not raw.strip()):
                decision = replace(decision, value=None, review_state=PANDecisionReviewState.PENDING)
            else:
                value = raw.strip() if isinstance(raw, str) else str(raw)
                decision = replace(
                    decision, value=value, review_state=PANDecisionReviewState.CONFIRMED,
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
                mode=PANDecisionMode.SUGGESTED if suggestion else PANDecisionMode.REQUIRED,
                reason="Suggested target default; verify before applying" if suggestion else "explicit target mapping required")
    for item in requirements.get("interfaces", ()):
        vdom, name, kind = item["source_vdom"], item["source_name"], item["kind"]
        fields = item.get("requires", ())
        for field in fields:
            suggestion, mode = None, PANDecisionMode.REQUIRED
            reason = "explicit target mapping required"
            evidence_source = evidence_type = evidence_value = None
            if field == "target_zone" and kind == "zone":
                suggestion, mode = name, PANDecisionMode.SUGGESTED
                reason = "same-name FortiGate zone suggestion"
                evidence_source, evidence_type, evidence_value = "SOURCE", "SOURCE_ZONE_NAME", name
            elif field == "target_zone" and kind == "interface":
                memberships = sorted(memberships_by_interface.get((vdom, name), ()))
                if len(memberships) == 1:
                    suggestion, mode = memberships[0], PANDecisionMode.SUGGESTED
                    reason = "interface belongs to one explicit FortiGate zone"
                    evidence_source, evidence_type, evidence_value = "SOURCE", "SOURCE_ZONE_MEMBERSHIP", memberships[0]
            elif field == "target_interface" and kind == "interface":
                source = source_interfaces.get((vdom, name))
                port = re.fullmatch(r"port([1-9][0-9]*)", name or "")
                if (source is not None and port and (source.type or "").casefold() in {"physical", "ethernet"}
                        and not source.interface and source.vlanid is None):
                    suggestion, mode = f"ethernet1/{port[1]}", PANDecisionMode.SUGGESTED
                    reason = "Assumed same-number physical port; verify target hardware and cabling"
            impact = item
            add(vdom, kind, name, field, suggestion=suggestion, mode=mode, reason=reason, impact=impact,
                evidence_source=evidence_source, evidence_type=evidence_type, evidence_value=evidence_value)
    return PANMigrationDecisionSet(tuple(sorted(decisions, key=lambda item: item.key)))


def decision_value(decisions: PANMigrationDecisionSet | None, key: str | None) -> str | None:
    if not decisions or not key:
        return None
    for item in decisions.decisions:
        if item.key == key and item.mode.value != "UNSUPPORTED" and item.value and (
            item.mode.value == "AUTO" or item.review_state is PANDecisionReviewState.CONFIRMED
        ):
            return item.value
    return None
