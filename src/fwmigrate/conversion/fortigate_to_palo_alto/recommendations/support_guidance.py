"""Actionable, report-only guidance for blocked pair-specific migration items."""

from dataclasses import dataclass
import json
import re
import hashlib

from fwmigrate.conversion.fortigate_to_palo_alto.decisions import make_decision_key


@dataclass(frozen=True, slots=True)
class PANSupportGuidance:
    source_vdom: str | None
    source_kind: str | None
    source_name: str | None
    source_policy_id: int | None
    status: str
    code: str
    resolution_type: str
    title: str
    why: str
    next_action: str
    becomes_supported_when: str
    decision_key: str | None = None

    def to_dict(self) -> dict:
        automation = {'MISSING_MAPPING': 'TARGET_CHOICE', 'MANUAL_TARGET_DESIGN': 'TARGET_CHOICE',
            'SOURCE_CORRECTION': 'SOURCE_CORRECTION', 'SOURCE_ONLY': 'SOURCE_ONLY',
            'TARGET_CONFLICT': 'TARGET_CONFLICT', 'DEPENDENCY': 'DEPENDENCY'}.get(self.resolution_type, 'CONVERTER_REQUIRED')
        source_match = re.search(r"(?:Outgoing interface|for interface) ['\"]([^'\"]+)", self.why)
        source_identity = source_match.group(1) if source_match else self.source_name
        return {
            'automation_category': automation,
            'action_group': json.dumps([self.source_vdom, self.code, self.decision_key,
                source_identity if automation == 'SOURCE_CORRECTION' else None], separators=(',', ':')),
            "source_vdom": self.source_vdom, "source_kind": self.source_kind,
            "source_name": self.source_name, "source_policy_id": self.source_policy_id,
            "status": self.status, "code": self.code, "resolution_type": self.resolution_type,
            "title": self.title, "why": self.why, "next_action": self.next_action,
            "becomes_supported_when": self.becomes_supported_when,
            "decision_key": self.decision_key,
            "id": hashlib.sha256(json.dumps([self.source_vdom, self.source_kind, self.source_name,
                                              self.code, self.decision_key]).encode()).hexdigest(),
            "category": "CHOICE" if self.resolution_type == "MISSING_MAPPING" and self.decision_key else
                        "CONFLICT" if self.resolution_type == "TARGET_CONFLICT" else "MANUAL",
            "action": {"kind": "EDIT_MAPPING", "decision_key": self.decision_key} if self.decision_key else None,
        }


def _decision_key(keys, vdom, name, field, kinds=("interface", "zone")):
    if not name:
        return None
    return next((make_decision_key(vdom or "root", kind, name, field) for kind in kinds
                 if make_decision_key(vdom or "root", kind, name, field) in keys), None)


def _guidance(item, code, resolution_type, title, why, next_action, becomes, decision_key=None):
    return PANSupportGuidance(
        getattr(item, "source_vdom", None), getattr(item, "source_kind", None),
        getattr(item, "source_name", None), getattr(item, "source_policy_id", None),
        getattr(getattr(item, "status", None), "value", getattr(item, "status", "MANUAL_REVIEW")),
        code, resolution_type, title, why, next_action, becomes, decision_key,
    )


def _warning_guidance(item, warning, decision_keys):
    lower = warning.lower()
    vdom = getattr(item, "source_vdom", None) or "root"
    match = re.search(r"for ['\"]([^'\"]+)", warning)
    name = match.group(1) if match else None
    for needle, code, resolution, title, action in (
        ('could not be parsed', 'SOURCE_VALUE_INVALID', 'SOURCE_CORRECTION', 'Correct source data', 'Upload a corrected source export; explicit malformed data cannot be inferred.'),
        ('source administrative access omitted', 'MANAGEMENT_ACCESS_OMITTED', 'MANUAL_TARGET_DESIGN', 'Complete management access', 'Review source protocols and explicitly restrict permitted management networks before assigning a target profile.'),
        ('source interface telemetry omitted', 'TELEMETRY_OMITTED', 'MANUAL_TARGET_DESIGN', 'Complete monitoring', 'Configure equivalent target NetFlow or other monitoring; verify collector and sampling settings.'),
        ('management-profile decision', 'MANAGEMENT_PROFILE_REQUIRED', 'MANUAL_TARGET_DESIGN', 'Review management profiles', 'Generate reviewed profiles or assign existing profiles once per protocol group.'),
        ('ssl/ssh inspection', 'DECRYPTION_DESIGN_REQUIRED', 'MANUAL_TARGET_DESIGN', 'Review inspection and decryption', 'Review the source SSL/SSH profile and its target decryption/certificate prerequisites.'),
        ('source-only', 'SOURCE_ONLY_EVIDENCE', 'SOURCE_ONLY', 'Preserved source evidence', 'Source-only metadata remains in the report.'),
    ):
        if needle in lower:
            return _guidance(item, code, resolution, title, warning, action, 'the required source evidence or reviewed target design is resolved')
    if "missing target zone mapping" in lower:
        return _guidance(item, "MISSING_TARGET_ZONE", "MISSING_MAPPING", "Missing target zone",
                         warning, f"Confirm a target zone for {name or 'the referenced interface'}.",
                         "the target zone decision is confirmed", _decision_key(decision_keys, vdom, name, "target_zone"))
    if "missing target interface mapping" in lower:
        return _guidance(item, "MISSING_TARGET_INTERFACE", "MISSING_MAPPING", "Missing target interface",
                         warning, f"Confirm a target interface for {name or 'the referenced interface'}.",
                         "the target interface decision is confirmed", _decision_key(decision_keys, vdom, name, "target_interface", ("interface",)))
    if "missing target virtual-router mapping" in lower or "missing palo alto virtual-router mapping" in lower:
        return _guidance(item, "MISSING_VIRTUAL_ROUTER", "MISSING_MAPPING", "Missing virtual router",
                         warning, f"Confirm a virtual router for VDOM {vdom}.",
                         "the VDOM virtual-router decision is confirmed",
                         _decision_key(decision_keys, vdom, vdom, "virtual_router", ("vdom",)))
    if "missing target vsys mapping" in lower or "missing palo alto vsys mapping" in lower:
        return _guidance(item, "MISSING_VSYS", "MISSING_MAPPING", "Missing target VSYS",
                         warning, f"Confirm a target VSYS for VDOM {vdom}.",
                         "the VDOM VSYS decision is confirmed",
                         _decision_key(decision_keys, vdom, vdom, "vsys", ("vdom",)))
    if "multiple possible egress interfaces" in lower:
        return _guidance(item, "AMBIGUOUS_NAT_EGRESS", "AMBIGUOUS_SOURCE", "Ambiguous NAT egress",
                         warning, "Determine the intended egress interface before rendering NAT.",
                         "one deterministic egress interface is selected")
    feature_map = (
        ("internet service", "INTERNET_SERVICE_UNSUPPORTED", "Converter feature", "Provide an explicit PAN-OS representation for Internet Service matching."),
        ("schedule group", "SCHEDULE_GROUP_UNSUPPORTED", "Converter feature", "Implement verified schedule-group translation or redesign it manually."),
        ("service negation", "SERVICE_NEGATION_UNSUPPORTED", "Converter feature", "Redesign the negated service match as explicit PAN-OS rules."),
        ("user and group", "USER_GROUP_UNSUPPORTED", "Manual target design", "Define the PAN-OS user/group representation and matching behavior."),
        ("inspection settings", "INSPECTION_UNSUPPORTED", "Manual target design", "Define equivalent PAN-OS security profiles and attach them explicitly."),
        ("unsupported service protocol", "SERVICE_UNSUPPORTED", "Converter feature", "Use a supported service protocol/port or create the target service manually."),
        ("unsupported source or dynamic routing", "ROUTE_SEMANTICS_UNSUPPORTED", "Converter feature", "Redesign the route using supported static-route semantics."),
        ("vip load-balancing", "VIP_SEMANTICS_UNSUPPORTED", "Manual target design", "Resolve the target NAT/load-balancing design manually."),
        ("vip requires", "VIP_MAPPING_REQUIRED", "MISSING_MAPPING", "Confirm one external and one mapped address for the VIP."),
    )
    for needle, code, resolution, action in feature_map:
        if needle in lower:
            resolution_type = "CONVERTER_FEATURE" if resolution == "Converter feature" else "MANUAL_TARGET_DESIGN"
            if resolution == "MISSING_MAPPING":
                resolution_type = "MISSING_MAPPING"
            return _guidance(item, code, resolution_type, resolution, warning, action,
                             "the required target semantics are explicitly supported or redesigned")
    return _guidance(item, "MIGRATION_REVIEW", "CONVERTER_FEATURE", "Migration review required",
                     warning, "Review the item and choose an explicit supported target design.",
                     "the item has deterministic supported target semantics")


def build_support_guidance(plan, validation, decisions, target_findings=()):
    result = []
    items = tuple(_items(plan))
    by_source = {}
    decision_keys = frozenset(item.key for item in decisions.decisions if item.mode.value != "UNSUPPORTED")
    known_whys = set()
    for item in items:
        by_source.setdefault((item.source_vdom, item.source_kind, item.source_name, item.source_policy_id), item)
        for warning in getattr(item, "warnings", ()):
            result.append(_warning_guidance(item, warning, decision_keys))
            known_whys.add((item.source_vdom, item.source_kind, item.source_name, item.source_policy_id, warning))
    for issue in getattr(validation, "issues", ()) if validation else ():
        ref = issue.source
        if issue.code.startswith("VPN_") or issue.code == "invalid_vpn_candidate":
            action = {
                "VPN_AUTHENTICATION_REQUIRED": "Configure the pre-shared key securely on the target, then verify peer identity and routing before enabling forwarding.",
                "VPN_SOURCE_DEFAULT_UNVERIFIED": "Provide explicit source settings or independently complete, version-matched source evidence.",
                "VPN_ORPHAN_PHASE2": "Verify the Phase 1 parent and Phase 2 ownership in the same VDOM.",
                "VPN_SOURCE_AMBIGUOUS": "Resolve duplicate source identities or target interface and gateway allocations.",
                "VPN_LOCAL_ENDPOINT_UNRESOLVED": "Verify the source endpoint and its mapped target interface and routing ownership.",
                "VPN_PEER_UNRESOLVED": "Verify the explicit peer address or FQDN in the source.",
                "VPN_PHASE2_CRYPTO_CONFLICT": "Review the incompatible Phase 2 settings and forwarding design before splitting tunnels.",
                "VPN_SELECTOR_OVERLAP": "Review overlapping selectors and preserve the intended security association boundaries.",
                "VPN_SELECTOR_LIMIT_EXCEEDED": "Review selector cardinality and target limits before designing the tunnel.",
            }.get(issue.code, "Review the affected VPN setting and design an explicitly supported target equivalent.")
            result.append(_guidance(ref, issue.code, "MANUAL_TARGET_DESIGN", "Review site-to-site VPN",
                                    issue.message, action, "the VPN semantics and target prerequisites are verified"))
            continue
        identity = (ref.source_vdom, ref.source_kind, ref.source_name, ref.source_policy_id)
        item = by_source.get(identity)
        if item is None:
            continue
        evidence_key = (*identity, issue.message)
        if evidence_key not in known_whys:
            result.append(_warning_guidance(item, issue.message, decision_keys))
            known_whys.add(evidence_key)
    for finding in target_findings:
        try:
            source_vdom, source_kind, source_name, _ = json.loads(finding.decision_key)
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        item = by_source.get((source_vdom, source_kind, source_name, None))
        if item is None:
            continue
        result.append(_guidance(item, finding.code, "TARGET_CONFLICT", "Target evidence conflict", finding.message,
                                "Review the confirmed mapping against the selected target evidence.",
                                "the confirmed value matches the selected target or the target design is intentionally changed",
                                finding.decision_key if finding.decision_key in decision_keys else None))
    unique = {}
    for entry in result:
        unique[(entry.source_vdom, entry.source_kind, entry.source_name, entry.source_policy_id, entry.code, entry.decision_key, entry.why)] = entry
    return tuple(unique.values())


def _items(plan):
    if plan is None:
        return
    for name in ("addresses", "address_groups", "services", "service_groups", "schedules", "interfaces", "zones", "static_routes", "dhcp_servers", "security_rules", "nat_rules", 'management_profiles'):
        yield from getattr(plan, name)


def shared_action_groups(configuration):
    groups = {}
    for row in configuration:
        if row['status'] == 'READY':
            continue
        for cause in row.get('causes', ()):
            if cause['automation_category'] == 'SOURCE_ONLY':
                continue
            group = groups.setdefault(cause['action_group'], {'code': 'SHARED_ACTION',
                'identity': cause['action_group'], 'source_vdom': row['source_vdom'],
                'automation_category': cause['automation_category'], 'message': cause['next_action'], 'member_keys': []})
            if row['group_key'] not in group['member_keys']:
                group['member_keys'].append(row['group_key'])
    return list(groups.values())


__all__ = ["PANSupportGuidance", "build_support_guidance"]
