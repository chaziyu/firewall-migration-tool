from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable, Type

from ..model.common import CheckPointSourceObject
from ..model.policy import (
    CPAccessLayer, CPAccessRule, CPAccessSection, CPNATRule, CPNATSection,
)
from ..model.security_policy import CPImpliedRule, CPMobileAccessRule
from ..model.threat import CPHTTPSInspectionRule, CPThreatLayer, CPThreatRule, CPThreatRuleException, CPThreatSection
from ..models import CheckPointResponse
from .common import build_source_inventory, build_typed_object
from ..policy_context import CPPolicyContextRecord


def extract_access_rulebase(response: CheckPointResponse):
    return _extract_structured(response, CPAccessSection, CPAccessRule, "access_sections", "access_rules")


def extract_nat_rulebase(response: CheckPointResponse):
    return _extract_structured(response, CPNATSection, _nat_rule, "nat_sections", "nat_rules")


def extract_threat_rulebase(response: CheckPointResponse):
    return _extract_structured(response, CPThreatSection, _threat_rule, "threat_sections", "threat_rules")


def extract_https_rulebase(response: CheckPointResponse):
    return _extract_structured(response, None, CPHTTPSInspectionRule, None, "https_inspection_rules")


def extract_implied_rulebase(response: CheckPointResponse):
    return _extract_structured(response, None, CPImpliedRule, None, "implied_rules")


def extract_mobile_rulebase(response: CheckPointResponse):
    return _extract_structured(response, None, CPMobileAccessRule, None, "mobile_access_rules")


_SECTION_PATH_BUCKETS = {"https_inspection_rules", "implied_rules", "mobile_access_rules"}


def _extract_structured(
    response: CheckPointResponse,
    section_model: Type[CheckPointSourceObject] | None,
    rule_model: Type[CheckPointSourceObject] | Callable[[dict[str, Any]], Type[CheckPointSourceObject] | None],
    section_bucket: str | None,
    rule_bucket: str,
):
    payload = response.data.get("rulebase", [])
    if not isinstance(payload, list):
        return []

    results = []
    section_order = 0
    rule_orders: defaultdict[str, int] = defaultdict(int)
    root_layer_uid = response.layer_uid or response.data.get("uid")
    root_response = response.model_copy(update={
        "layer": response.layer or response.data.get("name"),
        "layer_uid": root_layer_uid,
        "parent_layer_uid": response.parent_layer_uid or response.data.get("parent-layer-uid"),
        "parent_rule_uid": response.parent_rule_uid or response.data.get("parent-rule-uid"),
    })
    if response.command.lower() == "show-access-rulebase" and response.data.get("uid"):
        root_layer = {"uid": response.data.get("uid"), "name": response.data.get("name"), "type": "access-layer"}
        for key in (
            "package", "package-uid", "parent-layer-uid", "parent-rule-uid",
            "implicit-cleanup-action", "shared", "firewall",
            "applications-and-url-filtering", "add-default-rule",
            "backup-layer-order", "backup-ordering",
        ):
            if key in response.data:
                root_layer[key] = response.data[key]
        if any(key.startswith("backup-") for key in response.data):
            for key in ("comments", "backup-source-fields"):
                if key in response.data:
                    root_layer[key] = response.data[key]
        layer_response = root_response.model_copy(update={"parent_layer_uid": None, "parent_rule_uid": None})
        results.append(("access_layers", build_typed_object(
            layer_response,
            root_layer,
            CPAccessLayer,
        )))

    def walk(
        entries: list[Any],
        current_response: CheckPointResponse,
        path: tuple[str, ...] = (),
        current_layer_uid: str | None = root_layer_uid,
        parent_rule_uid: str | None = None,
        section_uids: tuple[str, ...] = (),
    ) -> None:
        nonlocal section_order
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            kind = str(entry.get("type") or "").lower()
            nested = entry.get("rulebase")
            if (section_model is not None or rule_bucket in _SECTION_PATH_BUCKETS) and (
                kind.endswith("-section") or kind == "section"
            ):
                section_order += 1
                section_path = (*path, str(entry.get("name") or ""))
                if section_model is not None:
                    # Children are represented by the separately extracted rules and sections.
                    # Keep malformed/non-list values as source evidence.
                    section_value = ({k: v for k, v in entry.items() if k != "rulebase"}
                                     if isinstance(nested, list) else entry)
                    section = build_typed_object(current_response, section_value, section_model, section_order)
                    results.append((section_bucket, section))
                    results.append(("policy_context", CPPolicyContextRecord(
                        section, tuple(part for part in section_path if part)
                    )))
                if isinstance(nested, list):
                    uid = entry.get("uid")
                    walk(nested, current_response, section_path, current_layer_uid, parent_rule_uid,
                         (*section_uids, str(uid)) if uid else section_uids)
                continue
            if isinstance(nested, list) and kind not in {"access-rule", "nat-rule", "threat-rule", "https-rule"}:
                layer_uid = str(entry.get("uid") or "") or None
                layer_response = current_response.model_copy(update={
                    "layer": entry.get("name") or current_response.layer,
                    "layer_uid": layer_uid,
                    "parent_layer_uid": current_layer_uid,
                    "parent_rule_uid": parent_rule_uid,
                })
                if section_model is not None and kind in {"access-layer", "threat-layer", "threat-protection-layer"}:
                    layer_model = CPAccessLayer if kind == "access-layer" else CPThreatLayer
                    source_layer_response = layer_response.model_copy(update={"parent_layer_uid": None, "parent_rule_uid": None})
                    layer_value = {k: v for k, v in entry.items() if k != "rulebase"}
                    results.append(("access_layers" if kind == "access-layer" else "threat_layers", build_typed_object(source_layer_response, layer_value, layer_model, None)))
                walk(nested, layer_response, path, layer_uid, parent_rule_uid, section_uids)
                continue
            rule_orders[str(current_layer_uid or "root")] += 1
            model = rule_model(entry) if not isinstance(rule_model, type) else rule_model
            order = rule_orders[str(current_layer_uid or "root")]
            if model is None:
                results.append(("source_inventory", build_source_inventory(current_response, entry, order)))
                continue
            bucket = "threat_rule_exceptions" if model is CPThreatRuleException else rule_bucket
            if rule_bucket in _SECTION_PATH_BUCKETS and path:
                entry = {**entry, "section-path": [part for part in path if part], "section-uids": list(section_uids)}
            rule = build_typed_object(current_response, entry, model, order)
            results.append((bucket, rule))
            results.append(("policy_context", CPPolicyContextRecord(
                rule, tuple(part for part in path if part)
            )))

    walk(payload, root_response)
    return results


def _nat_rule(value: dict[str, Any]):
    return CPNATRule


def _threat_rule(value: dict[str, Any]):
    return CPThreatRuleException if "exception" in str(value.get("type") or "").lower() else CPThreatRule
